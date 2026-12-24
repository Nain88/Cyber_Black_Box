"""Run the embedded PowerShell reader with synthetic records in a temporary folder."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest


INSTALLER = Path(__file__).resolve().parents[1] / "scripts" / "install-login-feed.ps1"
POWERSHELL = shutil.which("powershell.exe") or shutil.which("pwsh")
pytestmark = pytest.mark.skipif(not POWERSHELL, reason="PowerShell required")
ENROLLMENT = "2026-01-01T00:00:00.000Z"

# Positive IDs are sign-in failures. Negative IDs model other Security events.
# The reader can return a boundary marker of any event type, but must never
# serialize it. Queries are recorded to test the generated filters independently.
MOCK = r"""
function New-ReverseReader([string]$Filter) {
    Add-Content -LiteralPath (Join-Path $dir 'filters.txt') -Value $Filter -Encoding Ascii
    $ids = New-Object 'System.Collections.Generic.Queue[long]'
    if ($Filter -eq '*') {
        if ([long]$env:CBB_TEST_HEAD) { $ids.Enqueue(-[long]$env:CBB_TEST_HEAD) }
    } elseif ($env:CBB_TEST_ROWS) {
        foreach ($id in ($env:CBB_TEST_ROWS -split ',')) { $ids.Enqueue([long]$id) }
    }
    $mock = [PSCustomObject]@{ids=$ids}
    Add-Member -InputObject $mock -MemberType ScriptMethod -Name Dispose -Value {}
    Add-Member -InputObject $mock -MemberType ScriptMethod -Name ReadEvent -Value {
        if (!$this.ids.Count) { return $null }
        $n = $this.ids.Dequeue()
        $row = [PSCustomObject]@{
            RecordId=[Math]::Abs($n)
            Id=if ($n -gt 0) {4625} else {4624}
            ProviderName='Microsoft-Windows-Security-Auditing'
        }
        Add-Member -InputObject $row -MemberType ScriptMethod -Name Dispose -Value {}
        Add-Member -InputObject $row -MemberType ScriptMethod -Name ToXml -Value {
            if ($this.Id -ne 4625) { throw 'Unrelated event serialized' }
            return "<Event>$($this.RecordId)</Event>"
        }
        return $row
    }
    return $mock
}
"""


@pytest.fixture
def read_feed(tmp_path):
    template = INSTALLER.read_text(encoding="utf-8").split("$taskBody=@'\n", 1)[1].split("\n'@", 1)[0]
    prefix, remainder = template.split("function New-ReverseReader", 1)
    suffix = remainder.split("\n}\n", 1)[1]
    directory = "$dir=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'CyberBlackBox-LoginFeed'"
    body = prefix.replace(directory, "$dir=$PSScriptRoot") + MOCK + suffix
    # Fail closed if the installer layout changes. Never run the real task or open a live channel.
    assert "$dir=$PSScriptRoot" in body and "CommonApplicationData" not in body
    assert "EventLogReader" not in body and "ScheduledTask" not in body
    script = tmp_path / "mock.ps1"
    script.write_text(body.replace("START_UTC", ENROLLMENT), encoding="utf-8-sig")

    def run(head, rows, error=None):
        env = dict(os.environ, CBB_TEST_HEAD=str(head), CBB_TEST_ROWS=",".join(map(str, rows)))
        if os.name == "nt":
            env["PSModulePath"] = str(Path(env["SYSTEMROOT"]) / r"System32\WindowsPowerShell\v1.0\Modules")
        result = subprocess.run(
            [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30,
        )
        if error:
            assert result.returncode != 0 and error in result.stderr, result.stderr
        else:
            assert result.returncode == 0, result.stderr
        return json.loads((tmp_path / "failures.json").read_text(encoding="utf-8"))

    return run


def test_login_feed_incremental_and_quiet_reads(read_feed, tmp_path):
    first = read_feed(10, [9, 3])
    assert first["events"] == ["<Event>3</Event>", "<Event>9</Event>"]
    assert first["last_record"] == "10" and first["enrolled"] == "since-" + ENROLLMENT
    quiet = read_feed(10, [])
    assert quiet["events"] == first["events"] and quiet["updated"] != first["updated"]
    latest = read_feed(20, [15, 11, -10])
    assert latest["events"] == first["events"] + ["<Event>11</Event>", "<Event>15</Event>"]
    queries = (tmp_path / "filters.txt").read_text().splitlines()
    assert len(queries) == 5 and queries[0] == "*" and queries[2:4] == ["*", "*"]
    assert f"@SystemTime >= '{ENROLLMENT}'" in queries[1]
    assert "EventID=4625" in queries[-1] and "EventRecordID=10 or" in queries[-1]
    assert "EventRecordID > 10 and EventRecordID <= 20" in queries[-1]


def test_login_feed_rolling_window_and_log_reset(read_feed):
    batch = read_feed(600, range(600, 0, -1))
    assert batch["events"] == [f"<Event>{n}</Event>" for n in range(89, 601)]
    newer = read_feed(602, [602, 601, -600])
    assert newer["events"] == [f"<Event>{n}</Event>" for n in range(91, 603)]
    reset = read_feed(2, [1])
    assert reset["last_record"] == "2" and reset["events"] == ["<Event>1</Event>"]


def test_login_feed_does_not_commit_invalid_or_duplicate_rows(read_feed):
    first = read_feed(10, [8])
    assert read_feed(20, [17, -16], error="Unexpected event") == first
    assert read_feed(20, [21], error="Unexpected event") == first
    assert read_feed(20, [13, 17], error="Unexpected event order") == first
    second = read_feed(20, [15, 15, 13, -10])
    assert second["events"] == ["<Event>8</Event>", "<Event>13</Event>", "<Event>15</Event>"]


def test_login_feed_rebuilds_a_legacy_snapshot_without_replaying_it_twice(read_feed, tmp_path):
    feed = tmp_path / "failures.json"
    feed.write_text(json.dumps({"events": ["<Event>2</Event>"]}), encoding="utf-8")
    rebuilt = read_feed(5, [4, 2])
    assert rebuilt["events"] == ["<Event>2</Event>", "<Event>4</Event>"]
    assert read_feed(0, [])["events"] == []
    assert read_feed(1, [1])["events"] == ["<Event>1</Event>"]
