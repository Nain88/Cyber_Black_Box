from sqlalchemy import select, update

from cbb import db as D
from cbb.crypto import loads
from cbb.service import DomainError
from test_core import service, wire


def test_retry_rolls_back_only_the_failing_detector(service, monkeypatch):
    response = service.accept(service.test_collector, [
        wire(str(i), event_type="demo.marker", raw=b'{"severity":1}') for i in range(3)])
    service.seal_pending()
    target = response[1]["evidence_id"]
    analyze = service._analyze_evidence

    def intermittent(c, eid):
        analyze(c, eid)
        service.audit(c, "test", "CHECKED", eid)
        if eid == target:
            raise RuntimeError("temporary")

    monkeypatch.setattr(service, "_analyze_evidence", intermittent)
    service.tick()
    with service.db.read() as c:
        jobs = c.execute(select(D.jobs)).mappings().all()
        completed = [j for j in jobs if j["state"] == "COMPLETE"]
        assert len(completed) == 2
        assert all(j["attempts"] == 1 and j["progress"] == 100 for j in completed)
        expected = {response[i]["evidence_id"] for i in (0, 2)}
        assert {loads(j["result"])["analyzed"] for j in completed} == expected
        assert set(c.scalars(select(D.custody.c.target).where(D.custody.c.action == "CHECKED"))) == expected
        failed, = [j for j in jobs if j["state"] == "QUEUED"]
        assert failed["next_attempt"] > 0 and failed["attempts"] == 1
    monkeypatch.setattr(service, "_analyze_evidence", analyze)
    with service.db.tx() as c:
        c.execute(update(D.jobs).where(D.jobs.c.id == failed["id"]).values(next_attempt=0))
    assert service._analyze_batch() == 1
    with service.db.read() as c:
        job = c.execute(select(D.jobs).where(D.jobs.c.id == failed["id"])).mappings().one()
        assert job["state"] == "COMPLETE" and job["attempts"] == 2 and job["error"] is None
    service.checkpoint()
    assert service.verify()["status"] == "VALID"


def test_bounded_analysis_skips_other_lanes_and_does_not_retry_terminal_errors(service, monkeypatch):
    with service.db.tx() as c:
        job = service.create_job(c, "verify", "test", {})
        for i in range(26):
            service.create_job(c, "analyze", "test", {"evidence_id": str(i)})

    def rejected(c, eid):
        raise DomainError("MISSING", "No input", 404)
    monkeypatch.setattr(service, "_analyze_evidence", rejected)
    assert 1 <= service._analyze_batch() <= 25
    service.tick()
    with service.db.read() as c:
        assert c.scalar(select(D.jobs.c.state).where(D.jobs.c.id == job)) == "QUEUED"
        jobs = c.execute(select(D.jobs).where(D.jobs.c.kind == "analyze")).mappings().all()
        assert len(jobs) == 26
        assert all(j["state"] == "FAILED" and j["attempts"] == 1 for j in jobs)
