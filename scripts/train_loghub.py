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
ROUTINE = re.compile(r"su\(pam_unix\)\[\d+\]: session (?:opened for user (?:news|cyrus) by \(uid=0\)|closed for user (?:news|cyrus))\s*$")


def read_log():
    if ARCHIVE.exists():
        data = ARCHIVE.read_bytes()
    else:
        with urlopen(URL, timeout=60) as response:
            data = response.read()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError("Loghub download failed the pinned SHA-256 check")
    if not ARCHIVE.exists():
        atomic_write(ARCHIVE, data)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        return archive.extractfile("Linux.log").read().splitlines()


def train_once():
    rows = []
    routine_ids = set()
    year = 2005  # Embedded FTP timestamps identify June 2005. Syslog omits the zone.
    previous_month = 6
    collector = {"id": "loghub-linux", "asset_id": "combo"}
    for i, raw in enumerate(read_log(), 1):
        month, day, clock, host, message = raw.decode("latin1").split(maxsplit=4)
        if previous_month == 12 and month == "Jan":
            year += 1
        stamp = datetime.strptime(f"{year} {month} {day} {clock}", "%Y %b %d %H:%M:%S")
        previous_month = stamp.month
        if host != collector["asset_id"]:
            raise ValueError(f"Unexpected host at line {i}")
        clock_text = stamp.replace(tzinfo=timezone.utc).isoformat()
        wire = dict(raw_base64=base64.b64encode(raw), original_timestamp=clock_text,
                    source_type="linux.journal", event_type="journal.entry", raw_media_type="text/plain",
                    boot_id="offline", source_seq=i, collected_at=clock_text)
        env = normalize(wire, collector, str(i), clock_text, {})
        rows.append(dict(id=i, asset_id=host, event_type=env["event_type"], severity=env["severity"],
                         occurred_at=env["occurred_at"], envelope=json.dumps({"subject": env["subject"]})))
        if ROUTINE.fullmatch(message):
            routine_ids.add(i)

    windows = group_windows(rows, "occurred_at")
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
    restored = joblib.load(path)
    vectors = np.log1p([w["counts"] for w in evaluation])
    np.testing.assert_array_equal(restored.predict(vectors), predictions)
    report = dict(dataset="LogPAI Loghub Linux", source=URL, archive_sha256=DIGEST,
                  academic_source="https://github.com/logpai/loghub", records=len(rows),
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
    if repeats < 1:
        parser.error("--repeat must be positive")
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
