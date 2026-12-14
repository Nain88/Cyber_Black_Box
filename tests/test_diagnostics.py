"""Synthetic health snapshots. No live checkout data or remote endpoints required."""

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from cbb import diagnostics as d

NOW = datetime(2026, 1, 1, 12, tzinfo=UTC)
PRIVATE = "this-must-never-be-in-the-report"


def stamp(age=0):
    return (NOW - timedelta(seconds=age)).isoformat()


def snapshot(**overrides):
    return {
        "platform": "Windows",
        "errors": {},
        "spool": {"queued": 0, "awaiting_seal": 0, "blocked": 0, "quarantined": 0},
        "firewall_inputs": [{"path": PRIVATE, "state": "READABLE"}],
        **overrides,
    }


def checks(rows):
    return {row.check: row.level for row in rows}


def endpoint(port, path):
    if path == "/health/ready":
        return {"status": "ready"}
    assert path == "/api/v1/status"
    return {
        "deployment_id": f"local-{port}",
        "setup_required": False,
        "public_key": PRIVATE,
    }


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    root = tmp_path / "checkout #1 with spaces"
    root.mkdir()
    (root / "data").mkdir()
    (root / "sensor-data").mkdir()
    (root / ".env").write_text(f"CBB_PORT=8766\nPOSTGRES_PASSWORD={PRIVATE}\n")
    (root / "sensor-data/sensor-status.json").write_text(
        json.dumps({"state": "RUNNING", "updated_at": stamp(2), "interface": PRIVATE})
    )
    with closing(sqlite3.connect(root / "data/cbb.sqlite3")) as db:
        db.executescript("""
            CREATE TABLE configuration(id TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE collectors(id TEXT PRIMARY KEY, state TEXT, last_heartbeat TEXT, health TEXT);
            CREATE TABLE jobs(kind TEXT,state TEXT,created_at TEXT);
            CREATE TABLE receipts(state TEXT,received_at TEXT);
            CREATE TABLE evidence(sequence INTEGER PRIMARY KEY,received_at TEXT);
        """)
        db.execute(
            "INSERT INTO configuration VALUES ('deployment',?)",
            (json.dumps({"id": "local-8765"}),),
        )
        db.execute(
            "INSERT INTO collectors VALUES (?,?,?,?)",
            (PRIVATE, "ACTIVE", stamp(10), json.dumps(snapshot())),
        )
        db.execute("INSERT INTO evidence VALUES (1,?)", (stamp(5),))
        db.commit()
    monkeypatch.setattr(
        d.shutil, "disk_usage", lambda path: SimpleNamespace(free=10 * d.GIB)
    )
    return root


def change(root, sql, *values):
    with closing(sqlite3.connect(root / "data/cbb.sqlite3")) as db:
        db.execute(sql, values)
        db.commit()


def inspect(root, **options):
    return d.inspect_deployment(root, now=NOW, request=endpoint, **options)


def test_read_only_checkout(checkout):
    files = {p: p.read_bytes() for p in checkout.rglob("*") if p.is_file()}
    report = inspect(checkout)
    assert report.exit_code == 0
    assert report.counts["PASS"] > 0
    assert report.counts["FAIL"] == 0
    assert checks(report.findings)["database.identity"] == "PASS"
    assert checks(report.findings)["docker.separation"] == "PASS"
    assert {p: p.read_bytes() for p in checkout.rglob("*") if p.is_file()} == files


def test_private_fields_and_error_messages_are_omitted(checkout):
    payload = snapshot(
        errors={PRIVATE: PRIVATE},
        network_inputs=[{"path": PRIVATE, "state": "MISSING"}],
        platform=PRIVATE,
    )
    change(checkout, "UPDATE collectors SET health=?", json.dumps(payload))
    report = inspect(checkout)
    assert report.exit_code == 1
    assert PRIVATE not in report.text()
    assert PRIVATE not in json.dumps(report.document())
    assert checks(report.findings)["collector.1.errors"] == "WARN"
    assert checks(report.findings)["collector.1.network_inputs"] == "WARN"


def test_windows_only_never_requests_docker(checkout):
    ports = []

    def local(port, path):
        ports.append(port)
        return endpoint(port, path)

    report = d.inspect_deployment(
        checkout, include_docker=False, request=local, now=NOW
    )
    assert ports == [8765, 8765]
    assert not any(f.check.startswith("docker") for f in report.findings)


def test_uninitialized_directory_is_not_provisioned(tmp_path):
    report = d.inspect_deployment(tmp_path, request=lambda *_: None, now=NOW)
    assert report.exit_code == 2
    assert checks(report.findings)["database"] == "FAIL"
    assert list(tmp_path.iterdir()) == []


def test_wrong_checkout_is_detected(checkout):
    change(checkout, "UPDATE configuration SET value=?", json.dumps({"id": PRIVATE}))
    report = inspect(checkout)
    assert report.exit_code == 2
    assert checks(report.findings)["database.identity"] == "FAIL"
    assert PRIVATE not in report.text()


def test_partial_schema_does_not_produce_partial_database_success(checkout):
    change(checkout, "DROP TABLE receipts")
    report = inspect(checkout)
    assert checks(report.findings)["database"] == "FAIL"
    assert "database.identity" not in checks(report.findings)
    assert checks(report.findings)["capture"] == "PASS"


def test_bad_health_for_one_agent_does_not_hide_others(checkout):
    change(checkout, "UPDATE collectors SET health='{'")
    change(
        checkout,
        "INSERT INTO collectors VALUES ('z','ACTIVE',?,?)",
        stamp(),
        json.dumps(snapshot(platform="linux")),
    )
    result = checks(inspect(checkout).findings)
    assert result["collector.1.health"] == "WARN"
    assert result["collector.2.linux.heartbeat"] == "PASS"


def test_revoked_devices_are_not_counted(checkout):
    change(checkout, "UPDATE collectors SET state='REVOKED'")
    report = inspect(checkout)
    assert checks(report.findings)["collectors"] == "WARN"
    assert "heartbeat" not in report.text()


def test_sample_limit_is_disclosed(checkout, monkeypatch):
    monkeypatch.setattr(d, "MAX_AGENTS", 1)
    change(
        checkout,
        "INSERT INTO collectors VALUES ('z','ACTIVE',?,?)",
        stamp(),
        json.dumps(snapshot()),
    )
    result = inspect(checkout)
    assert checks(result.findings)["collectors"] == "WARN"
    assert "collector.2" not in result.text()


@pytest.mark.parametrize(
    "age,level", [(0, "INFO"), (119, "INFO"), (120, "WARN"), (-1, "WARN")]
)
def test_pending_receipt_age(checkout, age, level):
    change(checkout, "INSERT INTO receipts VALUES ('STAGED',?)", stamp(age))
    change(checkout, "INSERT INTO receipts VALUES ('SEALED',?)", stamp(500))
    findings = inspect(checkout).findings
    assert checks(findings)["receipts"] == level
    assert checks(findings)["analysis"] == "PASS"


def test_only_analysis_jobs_contribute_to_delay(checkout):
    change(checkout, "INSERT INTO jobs VALUES ('export','RUNNING',?)", stamp(600))
    change(checkout, "INSERT INTO jobs VALUES ('analyze','QUEUED',?)", stamp(1))
    assert checks(inspect(checkout).findings)["analysis"] == "INFO"
    change(checkout, "INSERT INTO jobs VALUES ('analyze','RUNNING',?)", stamp(300))
    assert checks(inspect(checkout).findings)["analysis"] == "WARN"


def test_failed_job_history_visible(checkout):
    change(checkout, "INSERT INTO jobs VALUES ('export','FAILED',?)", stamp(80))
    assert checks(inspect(checkout).findings)["jobs"] == "WARN"


def test_missing_evidence_is_informational(checkout):
    change(checkout, "DELETE FROM evidence")
    result = inspect(checkout)
    assert "No sealed evidence" in result.text()
    assert result.exit_code == 0


@pytest.mark.parametrize("value", [None, 12, "invalid", "2026-01-01T12:00:00", ""])
def test_invalid_heartbeat_omits_queue_snapshot(value):
    findings = list(d.collector_checks(1, value, json.dumps(snapshot()), NOW))
    assert findings[0].level == "WARN"
    assert all(not item.check.endswith("spool") for item in findings)


def test_zone_offsets_are_normalized():
    assert d.age_seconds("2026-01-01T17:00:00+05:00", NOW) == 0
    assert d.age_seconds("2026-01-01T11:59:00Z", NOW) == 60


def test_naive_reference_time_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        d.inspect_deployment(tmp_path, now=NOW.replace(tzinfo=None), request=endpoint)


@pytest.mark.parametrize(
    "age,expected", [(0, "PASS"), (89.9, "PASS"), (90, "WARN"), (-1, "WARN")]
)
def test_heartbeat_boundary(age, expected):
    result = list(
        d.collector_checks(3, stamp(age), json.dumps(snapshot(platform="Linux")), NOW)
    )
    assert result[0].check == "collector.3.linux.heartbeat"
    assert result[0].level == expected


def test_clock_sampled_after_dashboard_request(checkout, monkeypatch):
    class Clock:
        current = NOW - timedelta(seconds=60)

        @classmethod
        def now(cls, tz):
            return cls.current

        fromisoformat = datetime.fromisoformat

    def request(port, path):
        Clock.current = NOW
        return endpoint(port, path)

    monkeypatch.setattr(d, "datetime", Clock)
    result = d.inspect_deployment(checkout, request=request)
    assert result.exit_code == 0
    assert result.observed_at == NOW.isoformat()


@pytest.mark.parametrize(
    "field,level",
    [
        ("queued", "INFO"),
        ("awaiting_seal", "INFO"),
        ("blocked", "FAIL"),
        ("quarantined", "FAIL"),
    ],
)
def test_queue_severity(field, level):
    spool = snapshot()["spool"]
    spool[field] = 1
    assert next(iter(d.spool_checks("agent", spool))).level == level


@pytest.mark.parametrize("invalid", [False, -1, 2**63, 1.2, "1", None, []])
def test_invalid_counter_is_never_reported_as_empty(invalid):
    spool = snapshot()["spool"]
    spool["queued"] = invalid
    assert next(iter(d.spool_checks("agent", spool))).level == "WARN"


@pytest.mark.parametrize(
    "used,total,level",
    [
        (79, 100, "PASS"),
        (80, 100, "WARN"),
        (100, 100, "FAIL"),
        (110, 100, "FAIL"),
        (1, 0, "WARN"),
        (1, None, "WARN"),
    ],
)
def test_queue_capacity(used, total, level):
    spool = dict(snapshot()["spool"], bytes=used, max_bytes=total)
    assert checks(d.spool_checks("agent", spool))["agent.capacity"] == level


def test_malformed_source_arrays():
    health = snapshot(network_inputs={}, zeek_inputs=[None], errors=123)
    result = checks(d.source_checks("agent", health))
    assert result["agent.errors"] == "WARN"
    assert result["agent.network_inputs"] == "WARN"
    assert result["agent.zeek_inputs"] == "WARN"
    assert result["agent.firewall_inputs"] == "PASS"


@pytest.mark.parametrize(
    "raw", [None, "", "[]", "null", b"\xff", "[" * 3000, " " * d.MAX_DOCUMENT + "{}"]
)
def test_malformed_documents(raw):
    assert d.parse_object(raw) is None


@pytest.mark.parametrize(
    "state,age,level",
    [
        ("RUNNING", 29, "PASS"),
        ("RUNNING", 30, "WARN"),
        ("STOPPED", 1, "WARN"),
        ("RUNNING", -1, "WARN"),
    ],
)
def test_capture_freshness(tmp_path, state, age, level):
    path = tmp_path / "sensor-status.json"
    path.write_text(json.dumps({"state": state, "updated_at": stamp(age)}))
    assert checks(d.capture_checks(path, NOW))["capture"] == level


def test_oversized_status_is_rejected(tmp_path):
    path = tmp_path / "capture"
    path.write_bytes(b" " * d.MAX_DOCUMENT + b"{}")
    assert checks(d.capture_checks(path, NOW))["capture"] == "WARN"


@pytest.mark.parametrize(
    "free,level", [(0, "FAIL"), (d.GIB, "WARN"), (5 * d.GIB, "PASS")]
)
def test_storage_thresholds(tmp_path, monkeypatch, free, level):
    monkeypatch.setattr(d.shutil, "disk_usage", lambda path: SimpleNamespace(free=free))
    assert d.storage_check(tmp_path).level == level


def test_busy_database_returns_a_recoverable_failure(checkout):
    path = checkout / "data/cbb.sqlite3"
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("BEGIN EXCLUSIVE")
        try:
            result = inspect(checkout)
            assert checks(result.findings)["database"] == "FAIL"
            assert checks(result.findings)["windows"] == "PASS"
        finally:
            writer.rollback()
    assert inspect(checkout).exit_code == 0


def test_uncommitted_heartbeat_is_invisible_to_reader(checkout):
    with closing(sqlite3.connect(checkout / "data/cbb.sqlite3")) as writer:
        writer.execute("UPDATE collectors SET last_heartbeat=?", (stamp(900),))
        before = inspect(checkout)
        writer.commit()
        after = inspect(checkout)
    assert checks(before.findings)["collector.1.windows.heartbeat"] == "PASS"
    assert checks(after.findings)["collector.1.windows.heartbeat"] == "WARN"


def test_docker_outage_does_not_hide_active_collector(checkout):
    def windows_only(port, path):
        if port == 8765:
            return endpoint(port, path)
        return None

    report = d.inspect_deployment(checkout, request=windows_only, now=NOW)
    result = checks(report.findings)
    assert result["docker"] == "FAIL"
    assert result["docker.separation"] == "WARN"
    assert result["database.identity"] == "PASS"
    assert result["collector.1.windows.heartbeat"] == "PASS"


def test_missing_windows_endpoint_preserves_local_diagnostics(checkout):
    report = d.inspect_deployment(checkout, request=lambda *_: None, now=NOW)
    result = checks(report.findings)
    assert result["windows"] == "FAIL"
    assert result["database.identity"] == "WARN"
    assert result["receipts"] == "PASS"
    assert result["capture"] == "PASS"


def test_disk_query_failure_does_not_leak_local_path(checkout, monkeypatch):
    def denied(path):
        raise PermissionError(PRIVATE)

    monkeypatch.setattr(d.shutil, "disk_usage", denied)
    report = inspect(checkout)
    assert checks(report.findings)["storage"] == "WARN"
    assert PRIVATE not in report.text()
    assert checks(report.findings)["analysis"] == "PASS"


def test_blocked_delivery_is_visible_during_active_collection(checkout):
    health = snapshot()
    health["spool"].update(queued=2, awaiting_seal=5, blocked=1)
    change(checkout, "UPDATE collectors SET health=?", json.dumps(health))
    result = inspect(checkout)
    assert checks(result.findings)["collector.1.windows.spool"] == "FAIL"
    assert result.exit_code == 2
    assert "blocked 1" in result.text()
