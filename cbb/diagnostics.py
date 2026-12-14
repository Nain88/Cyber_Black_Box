"""Read-only local deployment diagnostics. Never include input strings in findings."""

from __future__ import annotations

import http.client
import json
import shutil
import sqlite3
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

Level = Literal["PASS", "INFO", "WARN", "FAIL"]
MAX_DOCUMENT = 65536
MAX_AGENTS = 100
WINDOWS_PORT = 8765
GIB = 1024**3


@dataclass(frozen=True)
class Finding:
    check: str
    level: Level
    detail: str
    action: str = ""


@dataclass(frozen=True)
class Report:
    observed_at: str
    findings: tuple[Finding, ...]

    @property
    def counts(self):
        return {
            level: sum(f.level == level for f in self.findings)
            for level in ("PASS", "INFO", "WARN", "FAIL")
        }

    @property
    def exit_code(self):
        totals = self.counts
        if totals["FAIL"] or not self.findings:
            return 2
        return 1 if totals["WARN"] else 0

    def document(self):
        return {
            "schema": 1,
            "observed_at": self.observed_at,
            "exit_code": self.exit_code,
            "counts": self.counts,
            "findings": [asdict(row) for row in self.findings],
        }

    def text(self):
        lines = [f"Cyber Black Box deployment check | {self.observed_at}"]
        for item in self.findings:
            lines.append(f"[{item.level}] {item.check} - {item.detail}")
            if item.action:
                lines.append(f"       {item.action}")
        lines.append(
            " | ".join(f"{level} {count}" for level, count in self.counts.items())
        )
        return "\n".join(lines)


def parse_object(raw):
    if not isinstance(raw, (str, bytes)) or len(raw) > MAX_DOCUMENT:
        return None
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def age_seconds(value, now):
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is None:
            return None
        return (now - stamp).total_seconds()
    except (ValueError, OverflowError, TypeError):
        return None


def freshness(check, stamp, now, limit, action):
    age = age_seconds(stamp, now or datetime.now(UTC))
    if age is None:
        return Finding(check, "WARN", "Missing or invalid timestamp.", action)
    if age < 0:
        return Finding(
            check,
            "WARN",
            "Timestamp is in the future.",
            "Check clock synchronization on both devices.",
        )
    if age >= limit:
        return Finding(check, "WARN", f"Last update {int(age)} seconds ago.", action)
    return Finding(check, "PASS", f"Updated {int(age)} seconds ago.")


def count(value):
    return type(value) is int and 0 <= value <= 2**63 - 1


def spool_checks(prefix, spool):
    check = f"{prefix}.spool"
    if not isinstance(spool, dict):
        yield Finding(
            check,
            "WARN",
            "No queue statistics available.",
            "Check collector version and heartbeat.",
        )
        return
    fields = ("queued", "awaiting_seal", "blocked", "quarantined")
    if not all(count(spool.get(field)) for field in fields):
        yield Finding(
            check,
            "WARN",
            "Incomplete or invalid queue counters.",
            "Review collector health in the dashboard.",
        )
        return
    queued, waiting, blocked, quarantined = (spool[field] for field in fields)
    detail = f"Queued {queued}, awaiting seal {waiting}, blocked {blocked}, quarantined {quarantined}."
    if blocked or quarantined:
        yield Finding(
            check,
            "FAIL",
            detail,
            "Inspect delivery errors. Preserve the queue and original records.",
        )
    elif queued or waiting:
        yield Finding(
            check, "INFO", detail, "Compare with a later sample to check progress."
        )
    else:
        yield Finding(check, "PASS", detail)
    used = spool.get("bytes")
    capacity = spool.get("max_bytes")
    if used is None and capacity is None:
        return
    if not count(used) or not count(capacity) or not capacity:
        yield Finding(f"{prefix}.capacity", "WARN", "Invalid spool capacity.")
        return
    percent = used * 100 // capacity
    if percent >= 100:
        yield Finding(
            f"{prefix}.capacity",
            "FAIL",
            f"Queue usage {percent}%.",
            "Restore delivery and provide storage. Keep pending evidence.",
        )
    elif percent >= 80:
        yield Finding(
            f"{prefix}.capacity",
            "WARN",
            f"Queue usage {percent}%.",
            "Check available disk space and backend throughput.",
        )
    else:
        yield Finding(f"{prefix}.capacity", "PASS", f"Queue usage {percent}%.")


def source_checks(prefix, health):
    errors = health.get("errors")
    if isinstance(errors, (dict, list)):
        if errors:
            yield Finding(
                f"{prefix}.errors",
                "WARN",
                f"{len(errors)} source errors reported.",
                "Inspect the collector locally for details.",
            )
        else:
            yield Finding(f"{prefix}.errors", "PASS", "No reported source errors.")
    else:
        yield Finding(f"{prefix}.errors", "WARN", "Source error count unavailable.")
    inputs = {
        "firewall_inputs": "Check log read permission after rotation.",
        "network_inputs": "Check capture status and the selected adapter.",
        "zeek_inputs": "Check the configured Zeek log folder.",
    }
    for key, action in inputs.items():
        if key not in health:
            continue
        values = health[key]
        check = f"{prefix}.{key}"
        if not isinstance(values, list):
            yield Finding(check, "WARN", "Invalid input list.", action)
            continue
        if not values:
            continue
        readable = sum(
            isinstance(item, dict) and item.get("state") == "READABLE"
            for item in values
        )
        detail = f"{readable} of {len(values)} inputs readable."
        if readable != len(values):
            yield Finding(check, "WARN", detail, action)
        else:
            yield Finding(check, "PASS", detail)


def collector_checks(index, stamp, raw, now):
    prefix = f"collector.{index}"
    health = parse_object(raw)
    platform = str((health or {}).get("platform", "")).lower()
    if platform.startswith("linux"):
        prefix += ".linux"
        action = "For Kali, check the VM, SSH bridge and journal service."
    elif platform.startswith("win"):
        prefix += ".windows"
        action = "Check the Windows collector process and local dashboard."
    else:
        action = "Check endpoint connectivity and collector enrollment."
    heartbeat = freshness(f"{prefix}.heartbeat", stamp, now, 90, action)
    yield heartbeat
    if health is None:
        yield Finding(f"{prefix}.health", "WARN", "Invalid or oversized health report.")
        return
    if heartbeat.level != "PASS":
        yield Finding(
            f"{prefix}.snapshot",
            "INFO",
            "Queue and source readings omitted because the heartbeat is unreliable.",
        )
        return
    yield from spool_checks(prefix, health.get("spool"))
    yield from source_checks(prefix, health)


def capture_checks(path, now):
    try:
        with path.open("rb") as stream:
            status = parse_object(stream.read(MAX_DOCUMENT + 1))
    except FileNotFoundError:
        yield Finding(
            "capture",
            "WARN",
            "Capture status missing.",
            "Confirm Suricata is configured on this machine.",
        )
        return
    except OSError:
        yield Finding(
            "capture", "WARN", "Capture status inaccessible.", "Check file permissions."
        )
        return
    if not status:
        yield Finding("capture", "WARN", "Invalid capture status file.")
        return
    if status.get("state") != "RUNNING":
        yield Finding(
            "capture",
            "WARN",
            "Capture is not reporting RUNNING.",
            "Check the session time limit, disk budget and adapter.",
        )
        return
    yield freshness(
        "capture",
        status.get("updated_at"),
        now,
        30,
        "Verify the Suricata process before restarting capture.",
    )


def local_json(port, path):
    """Use a direct loopback socket. Never follow redirects or proxy settings."""
    if type(port) is not int or not 1 <= port <= 65535:
        return None
    if path not in ("/health/ready", "/api/v1/status"):
        return None
    try:
        with closing(
            http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        ) as client:
            client.request(
                "GET",
                path,
                headers={"Accept": "application/json", "Connection": "close"},
            )
            with client.getresponse() as response:
                if response.status != 200:
                    return None
                return parse_object(response.read(MAX_DOCUMENT + 1))
    except (OSError, http.client.HTTPException, ValueError):
        return None


def dashboard(name, port, request):
    ready = request(port, "/health/ready")
    if not ready or ready.get("status") != "ready":
        return [
            Finding(
                name,
                "FAIL",
                f"No ready response on loopback port {port}.",
                "Check the service and port owner before restarting.",
            )
        ], None
    results = [Finding(name, "PASS", f"Ready on loopback port {port}.")]
    status = request(port, "/api/v1/status")
    identity = (status or {}).get("deployment_id")
    if not isinstance(identity, str) or not identity.strip():
        results.append(
            Finding(
                f"{name}.identity",
                "FAIL",
                "No valid deployment identity.",
                "Verify the service on this port.",
            )
        )
        return results, None
    setup = status.get("setup_required")
    if setup is True:
        results.append(
            Finding(
                f"{name}.setup",
                "WARN",
                "Administrator setup pending.",
                "Use the matching deployment's private setup dialog.",
            )
        )
    elif setup is False:
        results.append(Finding(f"{name}.setup", "PASS", "Initial setup complete."))
    else:
        results.append(Finding(f"{name}.setup", "WARN", "Setup state unknown."))
    return results, identity


def docker_port(path):
    """Parse only the simple local CBB_PORT assignment used by docker-up.ps1."""
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_DOCUMENT + 1)
    except OSError:
        return None
    if len(data) > MAX_DOCUMENT:
        return None
    values = []
    for line in data.removeprefix(b"\xef\xbb\xbf").splitlines():
        key, sep, value = line.partition(b"=")
        if sep and key.strip() == b"CBB_PORT":
            values.append(value.strip())
    if len(values) != 1:
        return None
    raw = values[0]
    if not raw.isdigit() or len(raw) > 5:
        return None
    port = int(raw)
    return port if 1 <= port <= 65535 else None


def docker_checks(root, windows_id, request):
    port = docker_port(root / ".env")
    if port is None:
        yield Finding(
            "docker.port",
            "WARN",
            "Missing or ambiguous Docker port.",
            "Check CBB_PORT in the local .env file.",
        )
        return
    if port == WINDOWS_PORT:
        yield Finding(
            "docker.port",
            "FAIL",
            "Docker and Windows share a port.",
            "Choose a separate local Docker port and restart the stack.",
        )
        return
    results, identity = dashboard("docker", port, request)
    yield from results
    if not identity or not windows_id:
        yield Finding(
            "docker.separation", "WARN", "Cannot compare deployment identities."
        )
    elif identity == windows_id:
        yield Finding(
            "docker.separation",
            "FAIL",
            "Both endpoints report the same deployment.",
            "Check port mappings before submitting data.",
        )
    else:
        yield Finding("docker.separation", "PASS", "Dashboard identities differ.")


def database_identity(connection, identity):
    row = connection.execute(
        "SELECT substr(value,1,65537) FROM configuration WHERE id='deployment'"
    ).fetchone()
    config = parse_object(row[0]) if row else None
    local_id = (config or {}).get("id")
    if not isinstance(local_id, str) or not local_id.strip():
        return Finding(
            "database.identity",
            "FAIL",
            "Local deployment ID unavailable.",
            "Verify the database location.",
        )
    if identity is None:
        return Finding(
            "database.identity",
            "WARN",
            "Dashboard identity unavailable for comparison.",
        )
    if local_id != identity:
        return Finding(
            "database.identity",
            "FAIL",
            "The dashboard belongs to another deployment.",
            "Check which checkout owns the Windows port.",
        )
    return Finding(
        "database.identity", "PASS", "Local database matches the Windows dashboard."
    )


def pipeline_checks(connection, now):
    receipts = connection.execute("""
        SELECT count(*),min(received_at) FROM receipts WHERE state='STAGED'
    """).fetchone()
    jobs = connection.execute("""
        SELECT count(*),min(created_at) FROM jobs
        WHERE kind='analyze' AND state IN ('QUEUED','RUNNING')
    """).fetchone()
    for label, (pending, oldest) in (("receipts", receipts), ("analysis", jobs)):
        if not pending:
            yield Finding(label, "PASS", "No pending items.")
            continue
        age = age_seconds(oldest, now)
        if age is None or age < 0:
            yield Finding(
                label,
                "WARN",
                f"{pending} pending with unreliable timestamps.",
                "Check UTC clock synchronization.",
            )
        elif age >= 120:
            yield Finding(
                label,
                "WARN",
                f"{pending} pending, oldest {int(age)} seconds.",
                "Review worker status, storage and processing delays.",
            )
        else:
            yield Finding(
                label, "INFO", f"{pending} pending, oldest {int(age)} seconds."
            )
    failed = connection.execute(
        "SELECT count(*) FROM jobs WHERE state='FAILED'"
    ).fetchone()[0]
    if failed:
        yield Finding(
            "jobs",
            "WARN",
            f"{failed} failed jobs in history.",
            "Review failures and any subsequent retries.",
        )
    latest = connection.execute(
        "SELECT received_at FROM evidence ORDER BY sequence DESC LIMIT 1"
    ).fetchone()
    if latest is None:
        yield Finding("evidence", "INFO", "No sealed evidence found.")
    else:
        age = age_seconds(latest[0], now)
        if age is None or age < 0:
            yield Finding("evidence", "WARN", "Invalid latest receipt timestamp.")
        else:
            yield Finding(
                "evidence",
                "INFO",
                f"Last sealed sequence received {int(age)} seconds ago.",
            )


def active_collectors(connection, now):
    rows = connection.execute(
        """
        SELECT last_heartbeat,substr(health,1,65537)
        FROM collectors WHERE state='ACTIVE' ORDER BY id LIMIT ?
    """,
        (MAX_AGENTS + 1,),
    ).fetchall()
    if not rows:
        yield Finding(
            "collectors",
            "WARN",
            "No active collectors.",
            "Check enrollment on the Windows dashboard.",
        )
    if len(rows) > MAX_AGENTS:
        yield Finding(
            "collectors",
            "WARN",
            f"Only the first {MAX_AGENTS} active collectors were sampled.",
        )
    for index, (stamp, raw) in enumerate(rows[:MAX_AGENTS], 1):
        yield from collector_checks(index, stamp, raw, now)


def database_checks(path, identity, now):
    try:
        uri = path.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as connection:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            results = [database_identity(connection, identity)]
            now = now or datetime.now(UTC)
            results.extend(active_collectors(connection, now))
            results.extend(pipeline_checks(connection, now))
            return results
    except (sqlite3.Error, OSError, ValueError, RuntimeError):
        return [
            Finding(
                "database",
                "FAIL",
                "Cannot read a complete database snapshot.",
                "Check the path, permissions, schema and database lock. Keep the original files.",
            )
        ]


def storage_check(root):
    try:
        free = shutil.disk_usage(root).free
    except OSError:
        return Finding("storage", "WARN", "Disk space unavailable.")
    detail = f"{free / GIB:.2f} GiB free on the project volume."
    if free < GIB:
        return Finding(
            "storage", "FAIL", detail, "Provide more space before a long capture."
        )
    if free < 5 * GIB:
        return Finding(
            "storage", "WARN", detail, "Review expected storage usage before the demo."
        )
    return Finding("storage", "PASS", detail)


def inspect_deployment(
    root: Path, *, include_docker=True, request=local_json, now=None
):
    if now is not None and now.tzinfo is None:
        raise ValueError("An aware observation timestamp is required")
    findings, identity = dashboard("windows", WINDOWS_PORT, request)
    if include_docker:
        findings.extend(docker_checks(root, identity, request))
    findings.append(storage_check(root))
    findings.extend(database_checks(root / "data/cbb.sqlite3", identity, now))
    findings.extend(capture_checks(root / "sensor-data/sensor-status.json", now))
    observed = now or datetime.now(UTC)
    return Report(observed.astimezone(UTC).isoformat(), tuple(findings))
