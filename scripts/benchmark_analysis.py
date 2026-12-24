"""Compare queue execution on equivalent, already sealed synthetic batches.

Run with python -m scripts.benchmark_analysis. No deployment settings are inherited.
This times only local detection and job bookkeeping, excluding sensor and seal latency.
"""
import base64
import json
import statistics
import tempfile
import time
from pathlib import Path

from sqlalchemy import event, func, select

from cbb import db as D
from cbb.crypto import now, sha, uid
from cbb.service import Service, row
from scripts._isolated_runtime import isolated_settings


def measure(service, collector, batch, count, grouped):
    raw = b'{"summary":"Synthetic baseline","severity":1}'
    stamp = now()
    items = [dict(boot_id="benchmark-" + str(batch), source_seq=str(i), source_type="lab.fixture",
                  event_type="demo.marker", collected_at=stamp, original_timestamp=stamp,
                  raw_base64=base64.b64encode(raw).decode(), raw_sha256=sha(raw)) for i in range(count)]
    receipts = service.accept(collector, items)
    if len(receipts) != count or not all(r["outcome"] == "accepted" for r in receipts):
        raise RuntimeError("Fixture intake failed")
    if service.seal_pending(limit=count) != count:
        raise RuntimeError("Short receipt batch")
    commits = 0

    def record_commit(connection):
        nonlocal commits
        commits += 1

    engine = service.db.engine
    event.listen(engine, "commit", record_commit)
    try:
        start = time.perf_counter()
        done = 0
        while done < count:
            processed = service._analyze_batch() if grouped else int(service._run_next_job(False))
            if not processed:
                raise RuntimeError("Short analysis queue")
            done += processed
        elapsed = time.perf_counter() - start
    finally:
        event.remove(engine, "commit", record_commit)
    with service.db.read() as c:
        completed = c.scalar(select(func.count()).select_from(D.jobs).where(
            D.jobs.c.kind == "analyze", D.jobs.c.state == "COMPLETE"))
        if completed != (batch + 1) * count:
            raise RuntimeError("Some synthetic analysis jobs failed")
    return {"seconds": round(elapsed, 4), "transactions": commits, "jobs_per_second": round(count / elapsed, 1)}


def main():
    count = 100
    results = {"single": [], "grouped": []}
    with tempfile.TemporaryDirectory(prefix="cbb-bench-") as tmp:
        service = Service(isolated_settings(Path(tmp), workers=False))
        try:
            token = uid()
            with service.db.tx() as c:
                c.execute(D.enrollments.insert().values(id=uid(), token_hash=sha(token.encode()),
                    name="Benchmark", os="fixture", expires=time.time()+600, used=False))
            cid = service.enroll(token)["collector_id"]
            with service.db.read() as c:
                collector = row(c, select(D.collectors).where(D.collectors.c.id == cid))
            for batch, grouped in enumerate((False, True, True, False, False, True)):
                result = measure(service, collector, batch, count, grouped)
                results["grouped" if grouped else "single"].append(result)
            service.checkpoint()
            verification = service.verify()
            if verification["status"] != "VALID" or verification["checked"] != count * 6:
                raise RuntimeError("Fixture archive did not verify")
        finally:
            service.db.engine.dispose()
    medians = {key: statistics.median(r["seconds"] for r in runs) for key, runs in results.items()}
    print(json.dumps({"jobs_per_run": count, "runs": results, "median_seconds": medians,
                      "speedup": round(medians["single"]/medians["grouped"], 2),
                      "verified": verification["checked"]}, indent=2))


if __name__ == "__main__":
    main()
