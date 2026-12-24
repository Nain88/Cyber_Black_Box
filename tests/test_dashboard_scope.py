from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from cbb import db as D
from cbb.api import collector_online
from cbb.crypto import dumps, now
from test_features import PASSWORD, feature_app


def test_heartbeat_threshold_and_timezone():
    clock = datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp()
    def online(stamp, state="ACTIVE"):
        return collector_online({"state": state, "last_heartbeat": stamp}, clock)

    assert online("2026-01-01T05:00:00+05:00")
    assert online("2025-12-31T23:58:30.001Z")
    assert not online("2025-12-31T23:58:30Z")
    assert not online("2026-01-01T00:00:00Z", "REVOKED")
    for stamp in (None, {}, "unknown", "2026-01-01T00:00:00", "2026-01-01T00:00:01Z"):
        assert not online(stamp)


@pytest.mark.parametrize("role", ["reviewer", "auditor"])
def test_unassigned_user_cannot_see_endpoint_or_training_records(feature_app, role):
    app, service, admin, _, enrollment = feature_app
    with service.db.tx() as c:
        manifest = dict(algorithm="IsolationForest", training_evidence_ids=["private-id"],
                        training_review={"note": "sensitive"}, asset_id="private-asset",
                        holdout_evidence_ids=["another-id"], training_windows=90)
        c.execute(D.models.insert().values(id="demo", name="Demo", manifest=dumps(manifest),
                                           sha256="a"*64, active=True, created_at=now()))
    assert admin.get("/api/v1/models").json()[0]["manifest"] == manifest
    assert admin.get("/api/v1/overview").json()["collectors"][0]["id"] == enrollment["collector_id"]
    account = {"username": "restricted", "password": PASSWORD}
    assert admin.post("/api/v1/users", json={**account, "role": role}).status_code == 200
    with TestClient(app) as client:
        assert client.post("/api/v1/auth/session", json=account).status_code == 200
        overview = client.get("/api/v1/overview").json()
        assert overview["collectors"] == client.get("/api/v1/collectors").json() == []
        assert overview["pending"] is None and overview["receipts"] == []
        assert "lanes" not in overview["worker"]
        assert client.get("/api/v1/models").json()[0]["manifest"] == {
            "algorithm": "IsolationForest", "training_windows": 90, "visibility": "summary"}
