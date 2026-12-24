"""Check the operator's review and the sealed cutoff before a model worker starts."""
from sqlalchemy import select, update

from cbb import db as D
from cbb.crypto import loads, now
from test_api import app_client

BASELINE = {"start": "2026-01-01T00:00:00Z", "end": "2026-01-02T00:00:00Z", "confirm_benign": True}


def test_invalid_model_requests_never_enter_queue(app_client):
    app, client = app_client
    for changes in ({"confirm_benign": "false"}, {"confirm_benign": 1}, {"start": "2026-01-01"},
                    {"end": BASELINE["start"]}, {"asset_id": []}, {"review_note": "x" * 2001},
                    {"end": "2027-01-01T00:00:00Z"}):
        assert client.post("/api/v1/models/train", json={**BASELINE, **changes}).status_code == 422
    assert client.post("/api/v1/models/score", json={}).status_code == 422
    with app.state.service.db.read() as c:
        assert c.scalar(select(D.jobs.c.id)) is None


def test_delayed_training_rechecks_permissions_and_server_cutoff(app_client):
    app, client = app_client
    service = app.state.service
    body = {**BASELINE, "actor_id": "other", "snapshot_sequence": 9000}
    response = client.post("/api/v1/models/train", json=body)
    assert response.status_code == 202
    query = select(D.jobs).where(D.jobs.c.id == response.json()["job_id"])
    with service.db.tx() as c:
        job = c.execute(query).mappings().one()
        payload = loads(job["payload"])
        assert payload["actor_id"] == job["actor_id"] != "other"
        assert payload["snapshot_sequence"] == 0
        c.execute(update(D.users).where(D.users.c.id == job["actor_id"]).values(active=False))
    service.tick(background=True)
    with service.db.read() as c:
        job = c.execute(query).mappings().one()
        assert job["state"] == "FAILED" and "active administrator" in job["error"]


def test_score_request_pins_active_version(app_client):
    app, client = app_client
    service = app.state.service
    with service.db.tx() as c:
        c.execute(D.models.insert().values(id="v1", active=True, created_at=now(), manifest="{}"))
    response = client.post("/api/v1/models/score", json={})
    assert response.status_code == 202
    with service.db.read() as c:
        payload = loads(c.scalar(select(D.jobs.c.payload)))
    assert payload["model_id"] == "v1" and payload["snapshot_sequence"] == 0
    assert payload["end"].endswith("Z")
