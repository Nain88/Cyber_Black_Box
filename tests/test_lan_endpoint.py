"""Exercise two independent identities against disposable loopback servers."""

import ipaddress
import json
import secrets
import socket
import threading
import time
from contextlib import contextmanager

import httpx
import pytest
import uvicorn

from cbb.api import create_app
from cbb.endpoint import Endpoint, connect, parse_profile, register
from cbb.lan_receiver import allowed, gateway, prepare
from scripts._isolated_runtime import isolated_settings


@contextmanager
def serve(app, listener, **options):
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=listener.getsockname()[1],
        access_log=False,
        log_level="error",
        proxy_headers=False,
        **options,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(
        target=server.run, kwargs={"sockets": [listener]}, daemon=True
    )
    thread.start()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.05)
        assert server.started
        yield
    finally:
        server.should_exit = True
        thread.join(15)
        assert not thread.is_alive()


@pytest.mark.parametrize(
    "url",
    [
        "http://192.168.1.2:9443",
        "https://0.0.0.0:9443",
        "https://10.1.2.3:9443/admin",
        "https://user@10.1.2.3:9443",
        "https://8.8.8.8:9443",
        "https://127.0.0.1:9443?param=1",
    ],
)
def test_reject_unsafe_profiles(url):
    with pytest.raises(ValueError):
        parse_profile({"format": "cbb-lan-1", "server": url})


@pytest.mark.parametrize(
    "route",
    [
        "cases",
        "users",
        "admin/setup",
        "lab/runs",
        "collector-jobs",
        "evidence",
        "receipts/../cases",
        "enrollments",
        "collectors",
    ],
)
def test_private_routes_excluded(route):
    assert not allowed("GET", route)
    assert not allowed("POST", route)


def test_two_endpoints(tmp_path):
    app = create_app(isolated_settings(tmp_path / "central", workers=False))
    try:
        with socket.socket() as a, socket.socket() as b:
            a.bind(("127.0.0.1", 0))
            b.bind(("127.0.0.1", 0))
            url = f"http://127.0.0.1:{a.getsockname()[1]}"
            with (
                serve(app, a),
                httpx.Client(base_url=url, trust_env=False, timeout=15) as admin,
            ):
                credentials = {
                    "username": "qa-owner",
                    "password": "Qa!" + secrets.token_hex(20),
                }
                admin.post(
                    "/api/v1/admin/setup",
                    json={
                        **credentials,
                        "token": app.state.service.bootstrap_file.read_text(),
                    },
                ).raise_for_status()
                admin.headers["x-csrf-token"] = admin.post(
                    "/api/v1/auth/session", json=credentials
                ).json()["csrf"]
                status = admin.get("/api/v1/status").json()
                args = (
                    tmp_path / "tls",
                    ipaddress.ip_address("127.0.0.1"),
                    b.getsockname()[1],
                    status,
                )
                profile_path, cert, key = prepare(*args)
                profile = json.loads(profile_path.read_text())
                assert prepare(*args)[0].read_bytes() == profile_path.read_bytes()
                with pytest.raises(ValueError):
                    prepare(*args[:-1], dict(status, deployment_id="other"))
                proxy = gateway(ipaddress.ip_network("127.0.0.1/32"), url)
                with serve(proxy, b, ssl_certfile=str(cert), ssl_keyfile=str(key)):
                    with connect(profile) as client:
                        assert client.get("/api/v1/cases").status_code == 404
                        assert (
                            client.get(
                                "/api/v1/status", headers={"Origin": url}
                            ).status_code
                            == 403
                        )
                        assert (
                            client.post(
                                "/api/v1/collectors/heartbeat", json={}
                            ).status_code
                            == 401
                        )
                    verify_endpoints(tmp_path, app, admin, profile)
    finally:
        app.state.service.db.engine.dispose()


def verify_endpoints(root, app, admin, profile):
    reader = {"username": "qa-reader", "password": secrets.token_hex(24)}
    admin.post(
        "/api/v1/users", json=dict(reader, role="investigator")
    ).raise_for_status()
    with httpx.Client(
        base_url=admin.base_url, trust_env=False, timeout=15
    ) as investigator:
        investigator.post("/api/v1/auth/session", json=reader).raise_for_status()
        check_delivery(root, app, admin, profile, investigator)


def check_delivery(root, app, admin, profile, investigator):
    configs = []
    for name in ("Finance", "Support"):
        token = admin.post(
            "/api/v1/enrollments", json={"os": "Windows", "name": name}
        ).json()["token"]
        with pytest.raises(ValueError):
            register(dict(profile, deployment_id="wrong"), token, name, "PC")
        cfg = register(profile, token, name, "PC")
        with pytest.raises(httpx.HTTPStatusError):
            register(profile, token, name, "PC")
        log = root / (name + ".json")
        log.write_text(json.dumps({"event_type": "flow", "flow_id": 123}) + "\n")
        cfg.update(
            profile=profile,
            hostname="PC",
            label=name,
            enable_events=False,
            allowed_channels=["System"],
            eve_files=[str(log)],
        )
        configs.append(cfg)
        agent = Endpoint(cfg, root / name)
        try:
            agent.tail_log(log, "suricata.eve")
            assert agent.spool.status()["queued"] == 1
        finally:
            agent.close()
        # Restart from the durable queue before delivering the identical fixture.
        agent = Endpoint(cfg, root / name)
        try:
            assert not agent.cycle()["errors"]
            assert agent.spool.status()["awaiting_seal"] == 1
            app.state.service.seal_pending()
            agent.flush()
            assert agent.spool.status()["bytes"] == 0
        finally:
            agent.close()
    assert configs[0]["collector_id"] != configs[1]["collector_id"]
    assert configs[0]["asset_id"] != configs[1]["asset_id"]
    entries = admin.get("/api/v1/collectors").json()
    for cfg in configs:
        entry = next(e for e in entries if e["id"] == cfg["collector_id"])
        assert (
            entry["online"]
            and entry["health"]["endpoint"]["organization_label"] == cfg["label"]
        )
        assert not admin.get("/api/v1/evidence").json()["items"]
        items = investigator.get(
            "/api/v1/evidence", params={"asset": cfg["asset_id"]}
        ).json()["items"]
        assert len(items) == 1
        detail = investigator.get("/api/v1/evidence/" + items[0]["id"]).json()
        assert (
            detail["collector_id"] == cfg["collector_id"]
            and detail["asset_id"] == cfg["asset_id"]
        )
    first, second = configs
    admin.post(
        "/api/v1/collectors/" + first["collector_id"] + "/revoke"
    ).raise_for_status()
    for cfg in (first, second):
        agent = Endpoint(cfg, root / cfg["label"])
        try:
            agent.cycle()
            expected_denial = cfg is first
            assert agent.denied == expected_denial
        finally:
            agent.close()
