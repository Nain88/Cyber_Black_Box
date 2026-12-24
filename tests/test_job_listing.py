from fastapi.testclient import TestClient

from test_features import PASSWORD, feature_app


def test_queue_summaries_exclude_payloads_and_enforce_detail_visibility(feature_app):
    app, service, client, _, _ = feature_app
    account = {"username": "job-viewer", "password": PASSWORD}
    uid = client.post("/api/v1/users", json={**account, "role": "reviewer"}).json()["id"]
    with service.db.tx() as c:
        internal = service.create_job(c, "analyze", uid, {"evidence_id": "internal"})
        other = service.create_job(c, "verify", "system", {"private": True})
        own = service.create_job(c, "export", uid, {"note": "x" * 50000})
    assert client.get("/api/v1/jobs/" + internal).status_code == 404
    assert client.get("/api/v1/jobs/" + other).status_code == 200
    assert {j["id"] for j in client.get("/api/v1/jobs?exports_only=true").json()} == {own}
    with TestClient(app) as viewer:
        assert viewer.post("/api/v1/auth/session", json=account).status_code == 200
        compact = viewer.get("/api/v1/jobs?summary=true")
        assert len(compact.content) < 1024
        summary, = compact.json()
        assert summary["id"] == own and not {"result", "payload", "operation_key"} & summary.keys()
        for jid in (other, internal, "missing"):
            assert viewer.get("/api/v1/jobs/" + jid).status_code == 404
        full = viewer.get("/api/v1/jobs/" + own).json()
        assert len(full["payload"]["note"]) == 50000
        assert viewer.get("/api/v1/jobs").json() == [full]
