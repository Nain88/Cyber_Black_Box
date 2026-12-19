"""Failed sign-ins are findings, not proof of intrusion."""
from datetime import datetime, timedelta
from sqlalchemy import select, func
from . import db as D
from .crypto import dumps, loads, now, uid

POLICY = "login-alerts"
EVENTS = {"auth.failure", "lab.simulated.auth.failure"}
DEFAULTS = {"attempts": 5, "minutes": 5}


def policy(c):
    value = c.execute(select(D.config.c.value).where(D.config.c.id == POLICY)).scalar()
    return loads(value) if value else DEFAULTS.copy()


def record(c, item, env):
    key = "rule-v1:" + item["id"]
    if c.execute(select(D.alerts.c.id).where(D.alerts.c.dedup_key == key)).first():
        return
    source = item["source_type"]
    event = item["event_type"]
    if source == "lab.fixture" or event.startswith("lab.simulated."):
        origin = "Simulation"
    elif env["provenance"]["source_cursor"].get("imported"):
        origin = "Import"
    else:
        origin = "Live"
    settings = policy(c)
    threshold, minutes = settings["attempts"], settings["minutes"]
    # Count this observation and prior sealed attempts for this source on this asset.
    # Receipt time is a fallback for sources with no usable occurrence timestamp.
    end = item["occurred_at"] or item["received_at"]
    try:
        start = datetime.fromisoformat(end.replace("Z", "+00:00")) - timedelta(minutes=minutes)
    except OverflowError:
        start = datetime.min
    start = start.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    e = D.evidence.c
    stamp = func.coalesce(e.occurred_at, e.received_at)
    prior = select(e.id).where(
        e.asset_id == item["asset_id"], e.collector_id == item["collector_id"],
        e.source_type == source, e.event_type == event, e.chain_id == item["chain_id"],
        e.sequence <= item["sequence"], stamp.between(start, end),
    ).order_by(e.sequence.desc()).limit(threshold)
    repeated = len(c.execute(prior).all()) >= threshold
    severity = (3 if repeated else 2) if origin == "Simulation" else (4 if repeated else 3)
    severity = max(severity, item["severity"])
    rule = "REPEATED-FAILED-LOGIN" if repeated else "FAILED-LOGIN"
    detail = (f"At least {threshold} failed logins within {minutes} min on this asset."
              if repeated else "Failed login recorded. Check the account and source before deciding.")
    c.execute(D.alerts.insert().values(
        id=uid(), evidence_id=item["id"], asset_id=item["asset_id"],
        rule_id=f"{origin.upper()}-{rule}/1.0", severity=severity, risk=severity*20,
        explanation=f"{origin} / {source} · {detail}", status="NEW", created_at=now(),
        components=dumps(dict(origin=origin, repeated=repeated, source=source,
                              time_basis="occurrence" if item["occurred_at"] else "receipt",
                              severity=severity/5, model="not_scored", **settings)), dedup_key=key))
