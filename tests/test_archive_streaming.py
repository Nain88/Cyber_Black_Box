"""Regression coverage for the streaming archive and evidence readers."""
import gzip
import json

import pytest
from sqlalchemy import select

from cbb import cloud, db as D
from cbb.crypto import canon
from test_core import ingest, service, wire


def _two_segments(service):
    empty = service.checkpoint()
    ingest(service, 2)
    first = service.checkpoint()
    service.accept(service.test_collector, [wire("3"), wire("4")])
    service.seal_pending()
    service.checkpoint()
    return empty, first


def _watch_readers(service, monkeypatch):
    handles = []
    read = service._read_wrapper

    def read_and_track(handle, item):
        if not handles or handle is not handles[-1]:
            assert all(previous.closed for previous in handles)
            handles.append(handle)
        return read(handle, item)

    monkeypatch.setattr(service, "_read_wrapper", read_and_track)
    return handles


def test_segment_reuse_and_historical_checkpoints(service, monkeypatch):
    empty, first = _two_segments(service)
    handles = _watch_readers(service, monkeypatch)
    for checkpoint in (empty, first, None):
        result = service.verify(checkpoint)
        assert result["status"] == "VALID" and result["checked"] == 4
        assert len(handles) == 2
        assert handles[0].name != handles[1].name
        assert all(reader.closed for reader in handles)
        handles.clear()


def test_budget_interruption_closes_current_reader(service, monkeypatch):
    ingest(service, 2)
    service.checkpoint()
    handles = _watch_readers(service, monkeypatch)

    def check_budget():
        if handles:
            raise TimeoutError("test interruption")

    with pytest.raises(TimeoutError, match="test interruption"):
        service.verify(check_budget=check_budget)
    assert len(handles) == 1 and handles[0].closed
    assert service.verify()["status"] == "VALID"


def test_missing_first_segment_still_checks_next_segment(service, monkeypatch):
    _two_segments(service)
    with service.db.read() as c:
        paths = c.scalars(select(D.segments.c.path).join(
            D.evidence, D.evidence.c.segment_id == D.segments.c.id
        ).order_by(D.evidence.c.sequence)).all()
    (service.root / paths[0]).unlink()
    handles = _watch_readers(service, monkeypatch)
    result = service.verify()
    assert result["status"] == "INVALID"
    assert result["checked"] == 4 and result["unavailable"] == 2
    assert "SEGMENT_UNAVAILABLE" in {failure["code"] for failure in result["failures"]}
    assert len(handles) == 1 and handles[0].closed
    assert handles[0].name == str(service.root / paths[-1])


def test_canonical_snapshot_across_batches_uses_one_read_transaction(service, monkeypatch):
    with service.db.tx() as c:
        for i in range(515):
            service.audit(c, "fixture", "BATCH", str(i), reason="Café, line\n2")
    with service.db.read() as c:
        expected = [
            {"sequence": str(r["sequence"]), "envelope": json.loads(r["envelope"]),
             "previous_hash": r["previous_hash"], "entry_hash": r["entry_hash"]}
            for r in c.execute(select(D.custody).order_by(D.custody.c.sequence)).mappings()
        ]
    inserted = False

    def add_after_first_read(value):
        nonlocal inserted
        # The preceding tables have already fixed the database snapshot.
        if value == "custody" and not inserted:
            with service.db.tx() as c:
                service.audit(c, "fixture", "LATER", "new-entry")
            inserted = True
        return canon(value)

    monkeypatch.setattr(cloud, "canon", add_after_first_read)
    path = service.root / "snapshots" / "test.json.gz"
    cloud.write_metadata_snapshot(service, path)
    raw = gzip.decompress(path.read_bytes())
    data = json.loads(raw)
    assert inserted and data["custody"] == expected
    assert raw == canon(data)
    cloud.write_metadata_snapshot(service, path)
    latest = json.loads(gzip.decompress(path.read_bytes()))
    assert latest["custody"][-1]["envelope"]["action"] == "LATER"


def test_snapshot_failure_keeps_previous_file_and_cleans_temp(service, monkeypatch):
    path = service.root / "snapshots" / "existing.json.gz"
    cloud.write_metadata_snapshot(service, path)
    previous = path.read_bytes()

    def fail_during_stream(value):
        if value == "custody":
            raise OSError("write interrupted")
        return canon(value)

    monkeypatch.setattr(cloud, "canon", fail_during_stream)
    with pytest.raises(OSError, match="write interrupted"):
        cloud.write_metadata_snapshot(service, path)
    assert path.read_bytes() == previous
    assert list(path.parent.iterdir()) == [path]


@pytest.mark.parametrize("bad", [[], {"raw_base64": 12}])
def test_bad_record_shape_does_not_skip_later_evidence(service, bad):
    ingest(service, 2)
    service.checkpoint()
    with service.db.read() as c:
        first = c.execute(select(D.evidence).order_by(D.evidence.c.sequence)).mappings().first()
        path = c.scalar(select(D.segments.c.path).where(D.segments.c.id == first["segment_id"]))
    if isinstance(bad, dict):
        bad = {**bad, "evidence_id": first["id"]}
    with (service.root / path).open("r+b") as stream:
        stream.write(canon(bad).ljust(first["raw_length"]))
    report = service.verify()
    assert report["status"] == "INVALID"
    assert report["checked"] == 2 and report["unavailable"] == 1
    assert {"code": "RAW_UNAVAILABLE", "target": first["id"]} in report["failures"]
