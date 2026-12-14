
"""Reproducible baseline anomaly detection with chronological holdout evaluation.

Models are advisory. An anomaly is not proof of malicious activity.
Only locally generated, hash-checked model files are loaded.
Model uploads are unsupported.
"""

from collections import defaultdict
from datetime import datetime, timezone
import io
import math

import joblib
import numpy as np
import sklearn

from sklearn.ensemble import IsolationForest
from sqlalchemy import select, update, func, and_

from . import db as D
from .crypto import atomic_write, canon, dumps, loads, now, sha, uid
from .schema import parse_time
from .service import DomainError, row, rows


WINDOW_SECONDS = 300

FEATURES = [
    "events",
    "process_events",
    "file_events",
    "network_events",
    "auth_failures",
    "high_severity_events",
    "unique_processes",
    "unique_destinations",
    "unique_paths",
    "unknown_event_times",
]


def time_number(value):
    parsed = parse_time(value)

    if parsed is None:
        raise DomainError(
            "TIME_RANGE",
            "Use a timestamp with an explicit timezone",
            422,
        )

    return datetime.fromisoformat(
        parsed.replace("Z", "+00:00")
    ).timestamp()


def iso(epoch):
    return (
        datetime.fromtimestamp(epoch, timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def select_windows(service, start, end, asset_id=None, snapshot=None):
    start_epoch = time_number(start)
    end_epoch = time_number(end)

    if end_epoch <= start_epoch or end_epoch - start_epoch > 90 * 86400:
        raise DomainError(
            "TIME_RANGE",
            "Choose an increasing range no longer than 90 days",
            422,
        )

    with service.db.read() as connection:

        if snapshot is None:
            snapshot = (
                connection.execute(
                    select(func.max(D.evidence.c.sequence))
                ).scalar()
                or 0
            )

        # Received time is immutable and always available.
        # Event time may be absent or untrusted.
        query = select(D.evidence).where(
            and_(
                D.evidence.c.received_at >= iso(start_epoch),
                D.evidence.c.received_at < iso(end_epoch),
                D.evidence.c.sequence <= snapshot,
            )
        )

        if asset_id:
            query = query.where(
                D.evidence.c.asset_id == asset_id
            )

        items = rows(
            connection,
            query.order_by(
                D.evidence.c.sequence
            ).limit(100001),
        )

    if len(items) > 100000:
        raise DomainError(
            "MODEL_RANGE_TOO_LARGE",
            "Narrow the range to at most 100,000 evidence records",
            422,
        )

    return group_windows(items, "received_at"), snapshot


def group_windows(items, clock):
    grouped = {}

    for item in items:
        envelope = loads(item["envelope"])
        timestamp = time_number(item[clock])

        bucket = (
            int(timestamp // WINDOW_SECONDS)
            * WINDOW_SECONDS
        )

        key = (item["asset_id"], bucket)

        if key not in grouped:
            grouped[key] = {
                "asset_id": key[0],
                "start": iso(bucket),
                "end": iso(bucket + WINDOW_SECONDS),
                "ids": [],
                "counts": [0] * 10,
                "processes": set(),
                "destinations": set(),
                "paths": set(),
            }

        window = grouped[key]
        window["ids"].append(item["id"])

        counts = window["counts"]
        event_type = item["event_type"]

        counts[0] += 1
        counts[1] += int(event_type.startswith("process."))
        counts[2] += int(
            event_type.startswith(("file.", "fim."))
        )
        counts[3] += int(event_type.startswith("network."))
        counts[4] += int(event_type == "auth.failure")
        counts[5] += int(item["severity"] >= 3)
        counts[9] += int(item["occurred_at"] is None)

        subject = envelope.get("subject", {})

        for field, pool in (
            ("process", "processes"),
            ("dst_ip", "destinations"),
            ("path", "paths"),
        ):
            if subject.get(field):
                window[pool].add(str(subject[field]))

    result = []

    for window in sorted(
        grouped.values(),
        key=lambda item: (item["start"], item["asset_id"]),
    ):
        window["counts"][6:9] = [
            len(window["processes"]),
            len(window["destinations"]),
            len(window["paths"]),
        ]

        for field in ("processes", "destinations", "paths"):
            del window[field]

        result.append(window)

    return result


def fit_windows(training, holdout):
    training_data = np.log1p(
        np.array(
            [window["counts"] for window in training],
            dtype=float,
        )
    )

    holdout_data = np.log1p(
        np.array(
            [window["counts"] for window in holdout],
            dtype=float,
        )
    )

    model = IsolationForest(
        n_estimators=100,
        max_samples=min(256, len(training)),
        contamination=0.05,
        random_state=42,
        n_jobs=1,
    )

    model.fit(training_data)

    predictions = model.predict(holdout_data)
    return model, predictions


def train(service, payload):

    if payload.get("confirm_benign") is not True:
        raise DomainError(
            "BENIGN_REVIEW_REQUIRED",
            "A reviewer must confirm the baseline range is benign",
            422,
        )

    if not payload.get("start") or not payload.get("end"):
        raise DomainError(
            "TIME_RANGE",
            "Baseline training requires explicit start and end timestamps",
            422,
        )

    windows, snapshot = select_windows(
        service,
        payload["start"],
        payload["end"],
        payload.get("asset_id"),
        payload.get("snapshot_sequence"),
    )

    if len(windows) < 30:
        raise DomainError(
            "INSUFFICIENT_BASELINE",
            "At least 30 occupied five-minute asset windows are required; "
            "collect a longer reviewed benign baseline",
            422,
        )

    cutoff = max(20, int(len(windows) * 0.7))

    # Keep records from the same clock interval together.
    while (
        cutoff < len(windows)
        and windows[cutoff]["start"] == windows[cutoff - 1]["start"]
    ):
        cutoff += 1

    if len(windows) - cutoff < 5:
        raise DomainError(
            "INSUFFICIENT_HOLDOUT",
            "Need at least five later windows for a separate holdout evaluation",
            422,
        )

    training = windows[:cutoff]
    holdout = windows[cutoff:]

    training_ids = [
        evidence_id
        for window in training
        for evidence_id in window["ids"]
    ]

    holdout_ids = [
        evidence_id
        for window in holdout
        for evidence_id in window["ids"]
    ]

    identity = {
        "algorithm": "IsolationForest",
        "version": "1.0.0",
        "features": FEATURES,
        "training_ids": training_ids,
        "holdout_ids": holdout_ids,
        "seed": 42,
    }

    input_digest = sha(canon(identity))
    model_id = input_digest[:32]

    with service.db.read() as connection:
        existing = row(
            connection,
            select(D.models).where(
                D.models.c.id == model_id
            ),
        )

    if existing:
        return {
            "model_id": model_id,
            "duplicate": True,
            "manifest": loads(existing["manifest"]),
        }

    model, predictions = fit_windows(training, holdout)
    false_positives = int(np.sum(predictions == -1))

    buffer = io.BytesIO()
    joblib.dump(model, buffer, compress=3)

    encoded = buffer.getvalue()
    digest = sha(encoded)

    path = service.root / "models" / (model_id + ".joblib")

    atomic_write(path, encoded)

    created_at = now()

    manifest = {
        "model_id": model_id,
        "algorithm": "IsolationForest",
        "implementation": "scikit-learn",
        "library_version": sklearn.__version__,
        "feature_version": "1.0.0",
        "features": FEATURES,
        "transform": "log1p",
        "window_seconds": WINDOW_SECONDS,
        "clock_basis": "received_at",
        "input_sha256": input_digest,
        "model_sha256": digest,
        "snapshot_sequence": str(snapshot),
        "baseline_start": parse_time(payload["start"]),
        "baseline_end": parse_time(payload["end"]),
        "training_windows": len(training),
        "holdout_windows": len(holdout),
        "training_evidence_ids": training_ids,
        "holdout_evidence_ids": holdout_ids,
        "train_last_window": training[-1]["start"],
        "holdout_first_window": holdout[0]["start"],
        "median_features": np.median(
            np.array(
                [window["counts"] for window in training]
            ),
            axis=0,
        ).tolist(),
        "training_review": {
            "confirmed_benign": True,
            "actor_id": payload.get(
                "actor_id",
                "job-initiator",
            ),
            "note": str(
                payload.get(
                    "review_note",
                    "Reviewer confirmed selected interval benign",
                )
            )[:2000],
        },
        "parameters": {
            "n_estimators": 100,
            "contamination": 0.05,
            "random_state": 42,
            "max_samples": min(256, len(training)),
        },
        "evaluation": {
            "benign_holdout_false_positives": false_positives,
            "benign_holdout_windows": len(holdout),
            "false_positive_rate": false_positives / len(holdout),
            "attack_recall": None,
            "precision": None,
            "limitation": (
                "Only a reviewed benign holdout was evaluated. "
                "Attack recall and precision require separately "
                "labeled attack data."
            ),
        },
        "created_at": created_at,
        "path": "models/" + path.name,
    }

    atomic_write(
        path.with_suffix(".json"),
        canon(manifest),
    )

    with service.db.tx() as connection:

        connection.execute(
            update(D.models).values(active=False)
        )

        connection.execute(
            D.models.insert().values(
                id=model_id,
                name="Isolation Forest " + manifest["created_at"],
                sha256=digest,
                manifest=dumps(manifest),
                created_at=now(),
                active=True,
            )
        )

        service.audit(
            connection,
            payload.get("actor_id", "system"),
            "MODEL_TRAINED",
            model_id,
            details={
                "model_sha256": digest,
                "input_sha256": input_digest,
                "training_windows": len(training),
                "holdout_windows": len(holdout),
                "false_positive_rate": manifest["evaluation"][
                    "false_positive_rate"
                ],
            },
        )

    return {
        "model_id": model_id,
        "duplicate": False,
        "manifest": manifest,
    }


def score(service, payload):

    with service.db.read() as connection:

        if payload.get("model_id"):
            query = select(D.models).where(
                D.models.c.id == payload["model_id"]
            )
        else:
            query = select(D.models).where(
                D.models.c.active == True
            )

        entry = row(connection, query)

    if not entry:
        raise DomainError(
            "MODEL_UNAVAILABLE",
            "Train a reviewed baseline model first",
            422,
        )

    manifest = loads(entry["manifest"])

    path = service.root / "models" / (
        entry["id"] + ".joblib"
    )

    encoded = path.read_bytes()

    if (
        sha(encoded) != entry["sha256"]
        or sha(encoded) != manifest["model_sha256"]
    ):
        raise DomainError(
            "MODEL_HASH",
            "Model bytes do not match the registered version",
            409,
        )

    if manifest["library_version"] != sklearn.__version__:
        raise DomainError(
            "MODEL_VERSION",
            "Retrain the model after changing the scikit-learn version",
            409,
        )

    start = payload.get("start") or manifest["baseline_end"]
    end = payload.get("end") or now()

    if time_number(start) < time_number(manifest["baseline_end"]):
        raise DomainError(
            "TRAINING_OVERLAP",
            "Scoring must begin at or after the reviewed baseline end "
            "to avoid evaluation leakage",
            422,
        )

    windows, snapshot = select_windows(
        service,
        start,
        end,
        payload.get("asset_id"),
        payload.get("snapshot_sequence"),
    )

    if not windows:
        return {
            "model_id": entry["id"],
            "windows_scored": 0,
            "new_alerts": 0,
            "snapshot_sequence": str(snapshot),
        }

    # Only locally generated model files verified against
    # database and manifest hashes are deserialized.
    model = joblib.load(io.BytesIO(encoded))

    if not isinstance(model, IsolationForest):
        raise DomainError(
            "MODEL_TYPE",
            "Registered model is not the supported algorithm",
            409,
        )

    scoring_data = np.log1p(
        np.array(
            [window["counts"] for window in windows],
            dtype=float,
        )
    )

    decisions = model.decision_function(scoring_data)

    median = manifest["median_features"]
    added = 0
    results = []

    with service.db.tx() as connection:

        for window, decision in zip(windows, decisions):

            decision = float(decision)

            anomaly = min(
                1.0,
                max(0.0, 0.5 - decision),
            )

            results.append(
                {
                    "asset_id": window["asset_id"],
                    "start": window["start"],
                    "decision_function": decision,
                    "anomalous": decision < 0,
                }
            )

            if decision >= 0:
                continue

            dedup = (
                "model:"
                + entry["id"]
                + ":"
                + window["asset_id"]
                + ":"
                + window["start"]
            )

            if row(
                connection,
                select(D.alerts.c.id).where(
                    D.alerts.c.dedup_key == dedup
                ),
            ):
                continue

            deviations = sorted(
                [
                    {
                        "feature": name,
                        "observed": value,
                        "baseline_median": baseline,
                        "absolute_difference": abs(
                            value - baseline
                        ),
                    }
                    for name, value, baseline in zip(
                        FEATURES,
                        window["counts"],
                        median,
                    )
                ],
                key=lambda item: item["absolute_difference"],
                reverse=True,
            )[:3]

            last = row(
                connection,
                select(D.evidence).where(
                    D.evidence.c.id == window["ids"][-1]
                ),
            )

            asset = row(
                connection,
                select(D.assets).where(
                    D.assets.c.id == window["asset_id"]
                ),
            )

            severity = last["severity"] / 5

            criticality = (
                asset["criticality"] if asset else 3
            ) / 5

            correlation = 0.0

            risk = round(
                100 * (
                    0.4 * severity
                    + 0.3 * anomaly
                    + 0.2 * correlation
                    + 0.1 * criticality
                ),
                2,
            )

            components = {
                "severity": severity,
                "anomaly": anomaly,
                "correlation": correlation,
                "asset_criticality": criticality,
                "weights": {
                    "severity": 0.4,
                    "anomaly": 0.3,
                    "correlation": 0.2,
                    "asset_criticality": 0.1,
                },
                "decision_function": decision,
                "window_start": window["start"],
                "window_end": window["end"],
                "features": dict(
                    zip(FEATURES, window["counts"])
                ),
                "deviations": deviations,
                "evidence_ids": window["ids"],
                "baseline_start": manifest["baseline_start"],
                "baseline_end": manifest["baseline_end"],
                "quality_note": (
                    "Receive-time windows; delayed collection can "
                    "distort rates. Correlation contribution is zero "
                    "until an analyst correlates evidence."
                ),
            }

            explanation = (
                "Unusual five-minute activity versus reviewed baseline. "
                "Largest feature differences: "
                + "; ".join(
                    f"{item['feature']}={item['observed']} "
                    f"(median {item['baseline_median']:g})"
                    for item in deviations
                )
                + ". Analyst review is required."
            )

            connection.execute(
                D.alerts.insert().values(
                    id=uid(),
                    evidence_id=last["id"],
                    asset_id=window["asset_id"],
                    rule_id="isolation-forest-v1",
                    severity=last["severity"],
                    risk=risk,
                    explanation=explanation,
                    status="NEW",
                    model_id=entry["id"],
                    components=dumps(components),
                    created_at=now(),
                    dedup_key=dedup,
                )
            )

            added += 1

        service.audit(
            connection,
            payload.get("actor_id", "system"),
            "MODEL_SCORED",
            entry["id"],
            details={
                "windows": len(windows),
                "new_alerts": added,
                "snapshot_sequence": str(snapshot),
            },
        )

    return {
        "model_id": entry["id"],
        "windows_scored": len(windows),
        "anomalous_windows": sum(
            int(decision < 0)
            for decision in decisions
        ),
        "new_alerts": added,
        "snapshot_sequence": str(snapshot),
        "window_results": results[:1000],
        "results_truncated": len(results) > 1000,
        "limitation": (
            "Anomaly scores are advisory and do not "
            "establish malicious intent."
        ),
    }
