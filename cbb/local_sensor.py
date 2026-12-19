"""Start the enrolled Windows collector paired with a local native store."""
import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing, contextmanager
from pathlib import Path

from .cli import exclusive
from .crypto import sha, uid


def paired_config(data, port, public_key=None):
    data = Path(data).resolve()
    path = data.parent / "sensor-agent-data" / "agent.json"
    if not path.is_file():
        return None
    config = json.loads(path.read_text(encoding="utf-8-sig"))
    if (config["server"].rstrip("/") != f"http://127.0.0.1:{port}"
            or Path(config["data"]).resolve() != path.parent
            or (public_key is not None and public_key != config["server_signing_key"])):
        return None
    with closing(sqlite3.connect((data / "cbb.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
        entry = db.execute("SELECT value FROM configuration WHERE id='deployment'").fetchone()
        if not entry or json.loads(entry[0])["public_key"] != config["server_signing_key"]:
            return None
        active = db.execute(
            "SELECT 1 FROM collectors WHERE id=? AND state='ACTIVE' AND token_hash=?",
            (config["collector_id"], sha(config["token"].encode())),
        ).fetchone()
    return path if active else None


def start_sensor(data, port, public_key=None):
    try:
        path = paired_config(data, port, public_key)
        if not path:
            return None
        # A manually started agent owns the same spool lock. Never stop it.
        # The agent itself also takes this lock to exclude concurrent starts.
        try:
            with exclusive(path.parent):
                pass
        except RuntimeError:
            print("Local sensor already running or spool in use.", flush=True)
            return None
        stop = path.parent / ("stop-" + uid())
        process = subprocess.Popen(
            [sys.executable, "-m", "cbb.agent", "--config", str(path), "--stop-file", str(stop), "run"],
            cwd=Path(__file__).resolve().parent.parent,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        print("Starting local Windows and WSL sensor. Check Collectors for heartbeat.", flush=True)
        return process, stop
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError) as exc:
        print(f"Local sensor startup failed ({type(exc).__name__}). Check sensor-agent-data.", flush=True)
        return None


@contextmanager
def local_sensor(settings, host, port):
    owned = None
    if (os.name == "nt" and settings.mode == "virtual" and not settings.container
            and host == "127.0.0.1" and settings.database_url == "sqlite:///" + (settings.data / "cbb.sqlite3").as_posix()):
        owned = start_sensor(settings.data, port)
    try:
        yield
    finally:
        if owned:
            process, stop = owned
            if process.poll() is None:
                try:
                    stop.touch()
                    process.wait(timeout=30)
                    stop.unlink(missing_ok=True)
                except (OSError, subprocess.TimeoutExpired):
                    print("Local sensor shutdown pending. Check agent.log.", flush=True)
