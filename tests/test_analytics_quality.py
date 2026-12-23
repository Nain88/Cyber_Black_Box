"""Boundary and integrity tests for the local anomaly pipeline."""
import pytest
from sqlalchemy import select, update

from cbb import analytics as ml, db as D
from cbb.crypto import dumps
from cbb.service import DomainError
from test_core import ingest, service

START = "2026-01-01T00:00:00Z"
END = "2026-01-01T03:20:01Z"


def windows(count=30):
    return [
        {"ids": [str(i)], "start": ml.iso(ml.time_number(START) + i * 300),
         "counts": [i % 3 + 1] + [0] * 9, "asset_id": "a"}
        for i in range(count)
    ]


def test_split_keeps_simultaneous_assets_together():
    data = windows()
    for w in data[20:]:
        w["start"] = data[20]["start"]
    training, holdout = ml.split_baseline(data)
    assert len(training) == 20 and len(holdout) == 10
    assert training[-1]["start"] < holdout[0]["start"]
    for w in data:
        w["start"] = START
    with pytest.raises(DomainError, match="later windows"):
        ml.split_baseline(data)


def test_holdout_variation_cannot_mask_constant_training():
    data = windows()
    for w in data[:21]:
        w["counts"] = data[0]["counts"]
    with pytest.raises(DomainError, match="identical features"):
        ml.split_baseline(data)


def test_snapshot_limit_before_decoding_and_frozen_order(service, monkeypatch):
    ingest(service, 3)
    with service.db.read() as c:
        records = c.execute(select(D.evidence).order_by(D.evidence.c.sequence)).mappings().all()
    a = ml.iso(ml.time_number(records[0]["received_at"]) - 60)
    b = ml.iso(ml.time_number(records[-1]["received_at"]) + 60)
    result, snapshot = ml.select_windows(service, a, b, snapshot="2")
    assert snapshot == 2
    assert [eid for w in result for eid in w["ids"]] == [r["id"] for r in records[:2]]
    for value in (-1, 4, True, "1.5", 1.5):
        with pytest.raises(DomainError, match="sealed evidence sequence"):
            ml.select_windows(service, a, b, snapshot=value)
    monkeypatch.setattr(ml, "MAX_RECORDS", 2)
    monkeypatch.setattr(ml, "group_windows", lambda *a, **kw: pytest.fail("Range check came too late"))
    with pytest.raises(DomainError, match="Narrow the range"):
        ml.select_windows(service, a, b)


def test_asset_scope_clock_guard_and_missing_duplicate(service, monkeypatch):
    data = windows()
    monkeypatch.setattr(ml, "select_windows", lambda *args: (data, 30))
    payload = {"start": START, "end": END, "confirm_benign": True, "asset_id": "a"}
    trained = ml.train(service, payload)
    ident = trained["model_id"]
    with pytest.raises(DomainError, match="Choose the asset"):
        ml.score(service, {"asset_id": "b"})
    with pytest.raises(DomainError, match="avoid evaluation leakage"):
        ml.score(service, {"start": END})

    def empty(service, start, end, asset, snapshot):
        assert asset == "a"
        assert start == "2026-01-01T03:25:00.000Z"
        return [], 30

    with monkeypatch.context() as scoped:
        scoped.setattr(ml, "select_windows", empty)
        assert ml.score(service, {})["windows_scored"] == 0
    (service.root / trained["manifest"]["path"]).unlink()
    with pytest.raises(DomainError, match="file is unavailable"):
        ml.train(service, payload)
    with service.db.tx() as c:
        changed = {**trained["manifest"], "features": list(reversed(ml.FEATURES))}
        c.execute(update(D.models).where(D.models.c.id == ident).values(manifest=dumps(changed)))
    with pytest.raises(DomainError, match="incompatible"):
        ml.score(service, {})
