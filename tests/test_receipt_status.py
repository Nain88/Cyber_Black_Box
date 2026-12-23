"""Receipt polling contract, cross-collector scoping and local spool safety."""
import json

import httpx
import pytest

from cbb.agent import Agent
from cbb.receipt_status import RECEIPT_BATCH_LIMIT
from test_agents import config_for
from test_api import app_client
from test_core import wire

STATUS = "/api/v1/receipts/status"


def enroll(client, name):
    invite = client.post("/api/v1/enrollments", json={"name": name, "os": "Windows"}).json()
    cred = client.post("/api/v1/collectors/enroll", json={"token": invite["token"]}).json()
    return cred, {"authorization": "Bearer " + cred["token"]}


def test_status_scoped_and_revoked(app_client):
    app, client = app_client
    first, a = enroll(client, "first")
    _, b = enroll(client, "second")
    assert client.post(STATUS, json={"ids": ["missing"]}).status_code == 401
    capability = client.post("/api/v1/collectors/heartbeat", headers=a, json={})
    assert capability.json()["receipt_batch_limit"] == RECEIPT_BATCH_LIMIT
    sent = client.post("/api/v1/ingest/events", json={"events": [wire()]}, headers=a).json()["items"][0]
    rid = sent["receipt_id"]
    request = {"ids": [rid, "unknown"]}
    own = client.post(STATUS, json=request, headers=a).json()["items"]
    assert own[0]["state"] == "STAGED"
    assert own[0]["evidence_id"] == sent["evidence_id"]
    assert client.post(STATUS, json=request, headers=b).json()["items"] == [
        {"id": rid, "state": "MISSING"}, {"id": "unknown", "state": "MISSING"}
    ]
    app.state.service.seal_pending()
    assert client.post(STATUS, json=request, headers=a).json()["items"][0]["state"] == "SEALED"
    for invalid in [[], ["r", "r"], ["x" * 65], ["abc/def"], list(map(str, range(257)))]:
        assert client.post(STATUS, json={"ids": invalid}, headers=a).status_code == 422
    client.post("/api/v1/collectors/" + first["collector_id"] + "/revoke").raise_for_status()
    assert client.post(STATUS, json=request, headers=a).status_code == 401


@pytest.fixture
def pending_agent(tmp_path):
    clients = []

    def start(transport, count=2):
        client = httpx.Client(base_url="http://127.0.0.1", transport=httpx.MockTransport(transport))
        agent = Agent(config_for(tmp_path), client=client)
        clients.append(agent)
        agent.receipt_batch_limit = RECEIPT_BATCH_LIMIT
        for n in range(count):
            agent.spool.enqueue(str(n).encode(), "linux.journal", "journal.entry")
        with agent.spool.db:
            agent.spool.db.execute("UPDATE events SET state='STAGED',receipt='r'||id,evidence='e'||id")
        return agent

    yield start
    for agent in clients:
        agent.close()


def test_large_queue_bounded_requests_and_order(pending_agent):
    requests = []

    def transport(request):
        assert request.method == "POST" and request.url.path == STATUS
        ids = json.loads(request.content)["ids"]
        requests.append(ids)
        return httpx.Response(200, json={"items": [
            {"id": rid, "evidence_id": "e" + rid[1:], "state": "SEALED"} for rid in ids
        ]})

    agent = pending_agent(transport, 300)
    agent.flush()
    agent.flush()
    assert len(requests) == 2
    assert all(len(page) <= RECEIPT_BATCH_LIMIT for page in requests)
    assert requests[0] + requests[1] == ["r" + str(n) for n in range(1, 301)]
    assert agent.spool.status()["bytes"] == 0


def test_missing_staged_only_replays_original(pending_agent):
    def transport(request):
        return httpx.Response(200, json={"items": [
            {"id": "r1", "state": "MISSING"}, {"id": "r2", "state": "MISSING"}
        ]})

    agent = pending_agent(transport)
    with agent.spool.db:
        agent.spool.db.execute("UPDATE events SET state='QUARANTINED' WHERE id=2")
    before = agent.spool.db.execute("SELECT body FROM events WHERE id=1").fetchone()[0]
    agent.flush()
    assert agent.spool.batch()[0]["body"] == before
    assert agent.spool.status()["quarantined"] == 1


@pytest.mark.parametrize("bad_item", [None, {"id": "r1", "state": "MISSING"},
    {"id": "r2", "state": "SEALED", "evidence_id": "wrong"}, {"id": "r2", "state": "UNKNOWN"}])
def test_untrusted_response_retains_entire_page(pending_agent, bad_item):
    def transport(request):
        items = [{"id": "r1", "state": "SEALED", "evidence_id": "e1"}]
        if bad_item:
            items.append(bad_item)
        return httpx.Response(200, json={"items": items})

    agent = pending_agent(transport)
    with pytest.raises(ValueError):
        agent.flush()
    assert agent.spool.status()["awaiting_seal"] == 2


@pytest.mark.parametrize("status", [404, 405, 401, 503])
def test_downgrade_only_when_endpoint_unavailable(pending_agent, status):
    def transport(request):
        if request.method == "POST":
            return httpx.Response(status)
        rid = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, json={"id": rid, "evidence_id": "e" + rid[1:], "state": "SEALED"})

    agent = pending_agent(transport)
    if status in (404, 405):
        agent.flush()
        assert agent.spool.status()["bytes"] == 0
        assert agent.spool.status()["last_delivery_errors"] == {}
    else:
        with pytest.raises(httpx.HTTPStatusError):
            agent.flush()
        assert agent.spool.status()["awaiting_seal"] == 2


def test_real_heartbeat_enables_batched_acknowledgements(app_client, tmp_path):
    from fastapi.testclient import TestClient

    app, admin = app_client
    cred, headers = enroll(admin, "sensor")
    with TestClient(app, headers=headers) as client:
        paths = []
        client.event_hooks["request"].append(lambda request: paths.append(request.url.path))
        agent = Agent({**config_for(tmp_path), **cred}, client=client)
        try:
            agent.heartbeat()
            assert agent.receipt_batch_limit == RECEIPT_BATCH_LIMIT
            for i in range(3):
                agent.spool.enqueue(str(i).encode(), "linux.journal", "journal.entry")
            agent.flush()
            assert agent.spool.status()["awaiting_seal"] == 3
            app.state.service.seal_pending()
            agent.flush()
            assert agent.spool.status()["bytes"] == 0
            assert paths == ["/api/v1/collectors/heartbeat", "/api/v1/ingest/events", STATUS, STATUS]
        finally:
            agent.spool.close()
