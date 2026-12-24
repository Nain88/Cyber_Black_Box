"""Train a local research model on the published Loghub Linux syslog corpus.

Run from the project root: python -m scripts.train_loghub
The public corpus is unlabeled. Routine service sessions are a proxy baseline.
"""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile
from urllib.request import urlopen

import joblib
import numpy as np
import sklearn

from cbb.analytics import FEATURES, WINDOW_SECONDS, fit_windows, group_windows
from cbb.crypto import atomic_write
from cbb.schema import normalize

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "work/loghub-linux.tar.gz"
OUTPUT = ROOT / "output/loghub-linux"
URL = "https://zenodo.org/records/8196385/files/Linux.tar.gz"
DIGEST = "7e1f820d8d45ae086032e515d9ce8d079a102a9b37dcff5b41a8e60b1f857820"
MAX_ARCHIVE_BYTES = 16 * 1024 * 1024
MAX_LOG_BYTES = 64 * 1024 * 1024
MAX_RECORDS = 500_000
MAX_LINE_BYTES = 64 * 1024
MAX_REPEATS = 10
MONTH_NAMES = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
ROUTINE = re.compile(r"su\(pam_unix\)\[\d+\]: session (?:opened for user (?:news|cyrus) by \(uid=0\)|closed for user (?:news|cyrus))\s*$")


def read_log():
    cached = ARCHIVE.exists()
    source = ARCHIVE.open("rb") if cached else urlopen(URL, timeout=60)
    with source:
        data = source.read(MAX_ARCHIVE_BYTES + 1)
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("Loghub archive exceeds the download limit")
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError("Loghub archive failed the pinned SHA-256 check")
    if not cached:
        atomic_write(ARCHIVE, data)

    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        try:
            member = archive.getmember("Linux.log")
        except KeyError as exc:
            raise ValueError("Linux.log missing from Loghub archive") from exc
        if not member.isfile() or not 0 < member.size <= MAX_LOG_BYTES:
            raise ValueError("Expected a nonempty regular Linux.log within the size limit")
        with archive.extractfile(member) as log:
            for i in range(1, MAX_RECORDS + 2):
                line = log.readline(MAX_LINE_BYTES + 1)
                if not line:
                    break
                if len(line) > MAX_LINE_BYTES or i > MAX_RECORDS:
                    raise ValueError(f"Loghub record limit exceeded at line {i}")
                yield line.rstrip(b"\r\n")


def normalized_rows(routine_ids):
    year = 2005  # Embedded FTP timestamps identify June 2005. Syslog omits the zone.
    previous_month = 6
    collector = {"id": "loghub-linux", "asset_id": "combo"}
    for i, raw in enumerate(read_log(), 1):
        month, day, clock, host, message = raw.decode("latin1").split(maxsplit=4)
        if previous_month == 12 and month == "Jan":
            year += 1
        # The corpus always uses English month names, regardless of laptop locale.
        month_number = MONTH_NAMES.index(month) + 1
        stamp = datetime.strptime(f"{year} {month_number} {day} {clock}", "%Y %m %d %H:%M:%S")
        previous_month = stamp.month
        if host != collector["asset_id"]:
            raise ValueError(f"Unexpected host at line {i}")
        clock_text = stamp.replace(tzinfo=timezone.utc).isoformat()
        wire = dict(raw_base64=base64.b64encode(raw), original_timestamp=clock_text,
                    source_type="linux.journal", event_type="journal.entry", raw_media_type="text/plain",
                    boot_id="offline", source_seq=i, collected_at=clock_text)
        env = normalize(wire, collector, str(i), clock_text, {})
        if ROUTINE.fullmatch(message):
            routine_ids.add(i)
        yield dict(id=i, asset_id=host, event_type=env["event_type"], severity=env["severity"],
                   occurred_at=env["occurred_at"], envelope=json.dumps({"subject": env["subject"]}))


def train_once():
    routine_ids = set()
    windows = group_windows(normalized_rows(routine_ids), "occurred_at")
    records = sum(len(w["ids"]) for w in windows)
    cutoff = int(len(windows) * 0.7)
    training = [w for w in windows[:cutoff] if routine_ids.issuperset(w["ids"])]
    evaluation = windows[cutoff:]
    if len(training) < 30 or len(evaluation) < 5:
        raise ValueError("Insufficient historical windows")
    model, predictions = fit_windows(training, evaluation)
    buf = io.BytesIO()
    joblib.dump(model, buf, compress=3)
    model_bytes = buf.getvalue()
    path = OUTPUT / "model.joblib"
    atomic_write(path, model_bytes)
    # Never deserialize a replaced path, even when the output folder is shared.
    with path.open("rb") as saved:
        persisted = saved.read(len(model_bytes) + 1)
    if persisted != model_bytes:
        raise ValueError("Saved model differs from the freshly trained bytes")
    restored = joblib.load(io.BytesIO(persisted))
    vectors = np.log1p([w["counts"] for w in evaluation])
    np.testing.assert_array_equal(restored.predict(vectors), predictions)
    report = dict(dataset="LogPAI Loghub Linux", source=URL, archive_sha256=DIGEST,
                  academic_source="https://github.com/logpai/loghub", records=records,
                  features=FEATURES, window_seconds=WINDOW_SECONDS, clock="source wall time; UTC assumed",
                  baseline="Only windows containing exclusively news/cyrus su session opens and closes",
                  training_windows=len(training), last_training_window=training[-1]["start"],
                  first_evaluation_window=evaluation[0]["start"], evaluation_windows=len(evaluation),
                  flagged_windows=int(sum(predictions == -1)), verified_after_reload=True,
                  note="Historical unlabeled corpus. Flags are not verified attacks. No live activation.",
                  sklearn_version=sklearn.__version__, model_sha256=hashlib.sha256(model_bytes).hexdigest())
    report["prediction_sha256"] = hashlib.sha256(predictions.astype("int8").tobytes()).hexdigest()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=1)
    repeats = parser.parse_args().repeat
    if not 1 <= repeats <= MAX_REPEATS:
        parser.error(f"--repeat must be between 1 and {MAX_REPEATS}")
    runs = []
    for _ in range(repeats):
        report = train_once()
        runs.append({key: report[key] for key in (
            "training_windows", "evaluation_windows", "flagged_windows",
            "model_sha256", "prediction_sha256", "verified_after_reload")})
    report.update(runs=runs, results_match=all(run == runs[0] for run in runs),
                  tested_at=datetime.now(timezone.utc).isoformat())
    atomic_write(OUTPUT / "training-report.json", json.dumps(report, indent=2).encode())
    print(f"{repeats} runs, {report['flagged_windows']} flagged, matching results: {report['results_match']}")
    if not report["results_match"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
