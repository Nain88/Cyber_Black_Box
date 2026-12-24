from sqlalchemy import select, update

from cbb import db as D
from cbb.cloud import MegaPolicy, queue_backup, save_policy
from cbb.crypto import now
from test_core import service


def test_scheduler_respects_recovered_transfers_and_last_finish_time(service):
    # Workers are disabled. These operations only inspect the temporary job queue.
    save_policy(service, MegaPolicy(enabled=True, automatic=True), "test")
    old = "2020-01-01T00:00:00.000Z"
    queued = select(D.jobs.c.id).where(D.jobs.c.kind == "mega-backup", D.jobs.c.state == "QUEUED")
    with service.db.tx() as c:
        interrupted = service.create_job(c, "mega-backup", "system", {})
        newer = service.create_job(c, "mega-backup", "test", {})
        c.execute(update(D.jobs).where(D.jobs.c.id == interrupted).values(
            state="RUNNING", attempts=1, created_at=old, updated_at=old))
        c.execute(update(D.jobs).where(D.jobs.c.id == newer).values(
            state="FAILED", created_at="2020-01-02T00:00:00.000Z", updated_at=old))
    service.recover_jobs()
    service.maintenance()
    with service.db.tx() as c:
        assert list(c.scalars(queued)) == [interrupted]
        c.execute(update(D.jobs).where(D.jobs.c.id == interrupted).values(state="COMPLETE", updated_at=now()))
    service.maintenance()
    with service.db.tx() as c:
        assert not list(c.scalars(queued))
        c.execute(update(D.jobs).where(D.jobs.c.id == interrupted).values(updated_at=old))
    service.maintenance()
    service.maintenance()
    request = queue_backup(service, "test")
    with service.db.read() as c:
        assert list(c.scalars(queued)) == [request]
        assert request not in (interrupted, newer)
