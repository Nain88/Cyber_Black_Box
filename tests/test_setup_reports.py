"""Contract tests for loopback probes, report privacy and command-line output."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from cbb import diagnostics as d
from cbb.diagnostic_report import render
from scripts import check_setup as cli


@pytest.fixture
def report():
    return d.Report(
        "2026-01-01T10:00:00+00:00",
        (
            d.Finding("windows", "PASS", "Ready."),
            d.Finding("collector.1", "WARN", "Heartbeat stale.", "Check bridge."),
            d.Finding("storage", "FAIL", "Disk full.", "Provide more space."),
            d.Finding("analysis", "INFO", "Two pending."),
        ),
    )


@pytest.fixture
def loopback():
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            requests.append(self.path)
            self.send_response(self.server.code)
            if self.server.code == 302:
                self.send_header("Location", "/unexpected")
            self.send_header("Content-Length", str(len(self.server.body)))
            self.end_headers()
            self.wfile.write(self.server.body)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.body = b'{"status":"ready"}'
        server.code = 200
        server.requests = requests
        thread = threading.Thread(
            target=server.serve_forever, args=(0.01,), daemon=True
        )
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=1)


def test_direct_loopback_ignores_proxies(loopback, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")
    assert d.local_json(loopback.server_port, "/health/ready") == {"status": "ready"}
    assert loopback.requests == ["/health/ready"]


@pytest.mark.parametrize("status", [302, 401, 404, 500])
def test_errors_and_redirects_are_rejected(loopback, status):
    loopback.code = status
    assert d.local_json(loopback.server_port, "/api/v1/status") is None
    assert loopback.requests == ["/api/v1/status"]


def test_response_limit(loopback):
    loopback.body = b" " * d.MAX_DOCUMENT + b"{}"
    assert d.local_json(loopback.server_port, "/health/ready") is None


def test_unexpected_paths_are_not_requested(loopback):
    assert d.local_json(loopback.server_port, "/unexpected") is None
    assert loopback.requests == []


@pytest.mark.parametrize("port", [True, 0, -1, 65536, "8765"])
def test_invalid_ports_do_not_open_connections(port, monkeypatch):
    monkeypatch.setattr(
        d.http.client,
        "HTTPConnection",
        lambda *a, **kw: pytest.fail("unexpected request"),
    )
    assert d.local_json(port, "/health/ready") is None


@pytest.mark.parametrize(
    "text,expected",
    [
        ("CBB_PORT=8766", 8766),
        ("\ufeffCBB_PORT=8766\r\n", 8766),
        ("# CBB_PORT=123\nCBB_PORT = 9000", 9000),
        ("CBB_PORT=65536", None),
        ("CBB_PORT=-1", None),
        ("CBB_PORT=0", None),
        ("CBB_PORT=123\nCBB_PORT=123", None),
        ("CBB_PORT=\u0661", None),
        ("OTHER_PORT=8766", None),
        ("CBB_PORT=localhost:8766", None),
        ("CBB_PORT=8766\n" + "x" * d.MAX_DOCUMENT, None),
    ],
)
def test_compose_port_parsing(tmp_path, text, expected):
    path = tmp_path / ".env"
    path.write_text(text, encoding="utf-8")
    assert d.docker_port(path) == expected


def test_shared_port_skips_duplicate_request(tmp_path):
    (tmp_path / ".env").write_text("CBB_PORT=8765")
    findings = list(
        d.docker_checks(tmp_path, "a", lambda *_: pytest.fail("unexpected request"))
    )
    assert len(findings) == 1
    assert findings[0].check == "docker.port"
    assert findings[0].level == "FAIL"


@pytest.mark.parametrize(
    "identity,severity", [("same", "FAIL"), ("other", "PASS"), (None, "WARN")]
)
def test_distinct_ports_do_not_guarantee_distinct_deployments(
    tmp_path, identity, severity
):
    (tmp_path / ".env").write_text("CBB_PORT=8766")

    def request(port, path):
        assert port == 8766
        return {"status": "ready", "deployment_id": "same", "setup_required": True}

    rows = list(d.docker_checks(tmp_path, identity, request))
    assert rows[-1].check == "docker.separation"
    assert rows[-1].level == severity
    assert any(row.check == "docker.setup" and row.level == "WARN" for row in rows)


def test_successful_readiness_alone_is_insufficient():
    rows, identity = d.dashboard("windows", 8765, lambda *_: {"status": "ready"})
    assert identity is None
    assert rows[-1].level == "FAIL"


def test_printable_report_prioritizes_failures(report):
    html = render(report)
    assert (
        html.index("Disk full.") < html.index("Heartbeat stale.") < html.index("Ready.")
    )
    assert html.count("Check bridge.") == 1
    assert "default-src 'none'" in html
    assert "<script" not in html
    assert "https://" not in html
    assert "@media print" in html


def test_html_escapes_all_interpolated_fields():
    unsafe = '<script>alert("private")</script>'
    html = render(d.Report(unsafe, (d.Finding(unsafe, "WARN", unsafe, unsafe),)))
    assert unsafe not in html
    assert "&lt;script&gt;" in html
    assert "&quot;private&quot;" in html


def test_no_empty_attention_table():
    html = render(d.Report("now", (d.Finding("storage", "PASS", "Enough space."),)))
    assert "Needs attention" not in html
    assert html.count("<table>") == 1


def test_report_exit_codes(report):
    assert report.exit_code == 2
    assert d.Report("now", report.findings[:2]).exit_code == 1
    assert d.Report("now", report.findings[:1]).exit_code == 0
    assert d.Report("now", ()).exit_code == 2


def test_json_pipeline_keeps_messages_on_stderr(report, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "ROOT", tmp_path)
    monkeypatch.setattr(cli, "inspect_deployment", lambda *a, **kw: report)
    assert cli.main(["--json", "--save", "--html"]) == 2
    captured = capsys.readouterr()
    assert json.loads(captured.out) == report.document()
    assert captured.err.count("Saved work/diagnostics/") == 2
    folder = tmp_path / "work/diagnostics"
    (saved,) = folder.glob("*.json")
    (page,) = folder.glob("*.html")
    assert json.loads(saved.read_text()) == report.document()
    assert page.read_text().strip() == render(report).strip()


def test_default_command_writes_no_reports(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "ROOT", tmp_path)

    def inspect(root, *, include_docker):
        assert root == tmp_path
        assert not include_docker
        return d.Report("now", (d.Finding("storage", "PASS", "Enough space."),))

    monkeypatch.setattr(cli, "inspect_deployment", inspect)
    assert cli.main(["--windows-only"]) == 0
    assert "Enough space." in capsys.readouterr().out
    assert not list(tmp_path.iterdir())


def test_save_failure_is_visible_without_disclosing_paths(
    tmp_path, report, monkeypatch, capsys
):
    (tmp_path / "work").write_text("preserve")
    monkeypatch.setattr(cli, "ROOT", tmp_path)
    monkeypatch.setattr(cli, "inspect_deployment", lambda *a, **kw: report)
    assert cli.main(["--save"]) == 2
    err = capsys.readouterr().err
    assert "Unable to save" in err
    assert str(tmp_path) not in err
    assert (tmp_path / "work").read_text() == "preserve"


def test_existing_report_cannot_be_overwritten(tmp_path, monkeypatch, report):
    class FixedClock:
        @staticmethod
        def now(zone):
            return FixedClock()

        def strftime(self, fmt):
            return "fixed"

    monkeypatch.setattr(cli, "datetime", FixedClock)
    filename = cli.save_report(tmp_path, report)
    path = tmp_path / "work/diagnostics" / filename
    original = path.read_bytes()
    with pytest.raises(FileExistsError):
        cli.save_report(tmp_path, d.Report("other", ()))
    assert path.read_bytes() == original
