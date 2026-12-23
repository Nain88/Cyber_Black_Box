"""Durable Windows/Linux collector for explicitly configured local sources.

No source is enabled merely by installing the agent. Enrollment pins the server
signing key; local allowlists restrict remotely signed collection settings.
"""
import argparse
import base64
import hashlib
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import queue
import random
import selectors
import shutil
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import httpx
import psutil

from .crypto import atomic_write, canon, dumps, now, sha, uid, verify_signature

log = logging.getLogger("cbb.agent")
MAX_EVENT = 65536


class SpoolFull(RuntimeError):
    pass


class Spool:
    """Source cursor and queued event commit together, before any network send."""

    def __init__(self, root, max_bytes=512 * 1024 * 1024):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max_bytes
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.root / "spool.sqlite3", timeout=30, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT,body TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'QUEUED',receipt TEXT,evidence TEXT,error TEXT,created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY,digest TEXT,size INTEGER,mtime INTEGER);
            CREATE TABLE IF NOT EXISTS acquisitions (id TEXT PRIMARY KEY,state TEXT NOT NULL,artifact TEXT,upload_id TEXT,error TEXT,updated_at TEXT NOT NULL);
        """)
        self.db.executescript("""
            BEGIN IMMEDIATE;
            CREATE TABLE IF NOT EXISTS spool_usage (id INTEGER PRIMARY KEY CHECK(id=1), bytes INTEGER NOT NULL);
            INSERT OR REPLACE INTO spool_usage SELECT 1, COALESCE(SUM(LENGTH(CAST(body AS BLOB))),0) FROM events;
            CREATE TRIGGER IF NOT EXISTS spool_usage_insert AFTER INSERT ON events BEGIN
                UPDATE spool_usage SET bytes=bytes+LENGTH(CAST(NEW.body AS BLOB)) WHERE id=1;
            END;
            CREATE TRIGGER IF NOT EXISTS spool_usage_delete AFTER DELETE ON events BEGIN
                UPDATE spool_usage SET bytes=bytes-LENGTH(CAST(OLD.body AS BLOB)) WHERE id=1;
            END;
            COMMIT;
        """)
        self.db.execute("""CREATE INDEX IF NOT EXISTS queue_source_age
            ON events(state,json_extract(body,'$.source_type'),created_at)""")
        self.db.execute("CREATE INDEX IF NOT EXISTS receipt_poll_order ON events(state,id)")
        self.db.commit()
        boot_signature = sha(str(int(psutil.boot_time())).encode())[:32]
        self.boot_id = self.get("boot_signature")
        if self.boot_id != boot_signature:
            self.set("boot_signature", boot_signature)
            self.boot_id = boot_signature

    def get(self, key, default=None):
        with self.lock:
            item = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return json.loads(item[0]) if item else default

    def set(self, key, value):
        with self.lock, self.db:
            self.db.execute("INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, dumps(value)))

    def enqueue(self, raw, source_type, event_type, media_type="application/json", original_timestamp=None, cursor=None, cursor_key=None):
        if len(raw) > MAX_EVENT:
            raise ValueError("Source event exceeds 64 KiB; cursor was not advanced")
        with self.lock:
            try:
                self.db.execute("BEGIN IMMEDIATE")
                used = self.db.execute("SELECT bytes FROM spool_usage WHERE id=1").fetchone()[0]
                if used + len(raw) * 2 + 2048 > self.max_bytes or shutil.disk_usage(self.root).free < 50 * 1024 * 1024:
                    raise SpoolFull("Spool capacity reached; collection paused without advancing source cursors")
                old = self.db.execute("SELECT value FROM meta WHERE key='sequence'").fetchone()
                sequence = int(old[0]) + 1 if old else 1
                event = {"schema_version": "cbb.ingest/1.0", "boot_id": self.boot_id, "source_seq": str(sequence), "source_type": source_type, "event_type": event_type, "collected_at": now(), "original_timestamp": original_timestamp, "raw_media_type": media_type, "raw_base64": base64.b64encode(raw).decode(), "raw_sha256": sha(raw), "source_cursor": cursor or {}}
                result = self.db.execute("INSERT INTO events(body,created_at) VALUES(?,?)", (canon(event).decode(), now()))
                self.db.execute("INSERT INTO meta VALUES('sequence',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(sequence),))
                if cursor_key:
                    self.db.execute("INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (cursor_key, dumps(cursor)))
                self.db.commit()
                return result.lastrowid
            except Exception:
                self.db.rollback()
                raise

    def batch(self):
        result = []
        size = 0
        with self.lock:
            for row in self.db.execute("SELECT * FROM events WHERE state='QUEUED' ORDER BY id LIMIT 100"):
                if size + len(row["body"].encode()) > 900000:
                    break
                result.append(dict(row))
                size += len(row["body"].encode())
        return result

    def status(self):
        with self.lock:
            pending, oldest, counts = {}, {}, {}
            for state, source, count, first in self.db.execute("""
                SELECT state,json_extract(body,'$.source_type'),COUNT(*),MIN(created_at)
                FROM events GROUP BY state,json_extract(body,'$.source_type')"""):
                counts[state] = counts.get(state, 0) + count
                entry = pending.setdefault(source, {"count": 0, "oldest_enqueued": first})
                entry["count"] += count
                entry["oldest_enqueued"] = min(first, entry["oldest_enqueued"])
                if state == "QUEUED":
                    oldest[source] = first
            used = self.db.execute("SELECT bytes FROM spool_usage WHERE id=1").fetchone()[0]
        allocated = sum(path.stat().st_size for path in self.root.glob("spool.sqlite3*") if path.exists())
        return {"pending_by_source": pending, "oldest_queued_by_source": oldest, "last_delivery_errors": self.get("last_delivery_errors", {}), "allocated_bytes": allocated, "queued": counts.get("QUEUED", 0), "awaiting_seal": counts.get("STAGED", 0), "quarantined": counts.get("QUARANTINED", 0), "blocked": counts.get("BLOCKED", 0), "bytes": used, "max_bytes": self.max_bytes}

    def receipt_page(self, state, limit):
        key = "receipt_poll_" + state
        with self.lock:
            after = self.get(key, 0)
            query = """SELECT id,receipt,evidence,json_extract(body,'$.source_type') AS source
                       FROM events WHERE state=? AND id>? AND id<=? ORDER BY id LIMIT ?"""
            # Freeze the end of each pass so continuous new arrivals cannot starve retries.
            end = self.get(key + "_end", 0)
            if after >= end:
                after = 0
                end = self.db.execute("SELECT COALESCE(MAX(id),0) FROM events WHERE state=?", (state,)).fetchone()[0]
                if not end:
                    return []
                self.set(key + "_end", end)
            page = [dict(r) for r in self.db.execute(query, (state, after, end, limit))]
            self.set(key, page[-1]["id"] if len(page) == limit else end)
            return page

    def close(self):
        self.db.close()


def secure_client(config, *, enrollment=False):
    address = urlparse(config["server"])
    if address.username or address.password or address.query or address.fragment or address.path not in ("", "/"):
        raise ValueError("Server must be a base URL without credentials, query or path")
    if address.scheme != "https" and not (address.scheme == "http" and address.hostname in ("127.0.0.1", "localhost", "::1")):
        raise ValueError("Remote servers require HTTPS; insecure transport is allowed only on loopback")
    context = ssl.create_default_context(cafile=config.get("ca_file") or None)
    if config.get("cert_file"):
        context.load_cert_chain(config["cert_file"], config.get("key_file"))
    headers = {} if enrollment else {"Authorization": "Bearer " + config["token"]}
    return httpx.Client(base_url=config["server"].rstrip("/"), verify=context, headers=headers, timeout=httpx.Timeout(30, connect=10), follow_redirects=False)


def file_hash(path, limit=None):
    digest = hashlib.sha256()
    size = 0
    with Path(path).open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if limit is not None and size > limit:
                raise ValueError("File exceeds the configured byte limit")
            digest.update(chunk)
    return digest.hexdigest(), size


def inside(path, roots):
    resolved = Path(path).resolve()
    return any(resolved == root or resolved.is_relative_to(root) for root in roots)


class Agent:
    def __init__(self, config, root=None, client=None):
        self.config = config
        self.root = Path(root or config.get("data", "agent-data")).resolve()
        self.spool = Spool(self.root, int(config.get("spool_bytes", 512 * 1024 * 1024)))
        self.client = client or secure_client(config)
        self.receipt_batch_limit = 0
        self.local_roots = [Path(p).resolve() for p in config.get("allowed_paths", [])]
        self.errors = {}
        self.configuration = self.spool.get("configuration", {"paths": [], "channels": [], "poll_seconds": 5, "max_file_bytes": 20971520})
        self.config_version = self.spool.get("config_version", 0)
        self.changed = queue.Queue(maxsize=10000)
        self.observer = None
        self.rules = None
        if config.get("yara_rules"):
            import yara
            self.rules = yara.compile(filepath=str(Path(config["yara_rules"]).resolve()))
        with self.spool.lock, self.spool.db:
            self.spool.db.execute("UPDATE acquisitions SET state='INTERRUPTED',error='Agent restarted; acquisition must be reviewed, not replayed',updated_at=? WHERE state='RUNNING'", (now(),))
        self.start_watchdog()

    def clock_sync(self):
        if not sys.platform.startswith("linux"):
            return "Unknown"
        if time.monotonic() >= getattr(self, "_clock_next_check", 0):
            self._clock_next_check = time.monotonic() + 60
            self._clock_status = "Unknown"
            try:
                result = subprocess.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
                                        capture_output=True, text=True, timeout=2)
                if result.returncode == 0:
                    self._clock_status = {"yes": "Synchronized", "no": "Unsynchronized"}.get(result.stdout.strip(), "Unknown")
            except (OSError, subprocess.TimeoutExpired):
                pass
        return self._clock_status

    def health(self):
        from .sensor_health import input_health
        memory = self.memory_available()
        return {"version": "0.1.0", "platform": sys.platform, "time": now(), "config_version": self.config_version, "spool": self.spool.status(), "clock_sync": self.clock_sync(), "journal_start_epoch": self.spool.get("journal_start_epoch"), "errors": self.errors, "capabilities": {"windows_events": os.name == "nt" and bool(self.config.get("enable_events")), "linux_journal": sys.platform.startswith("linux") and bool(self.config.get("enable_events")), "fim": bool(self.local_roots), "yara": bool(self.rules), "memory_capture": memory, "acquisitions": bool(self.config.get("enable_acquisitions", False))}, "disk_free": shutil.disk_usage(self.root).free, "firewall_inputs": input_health(self.config.get("firewall_files", [])), "network_inputs": input_health(self.config.get("eve_files", [])), "zeek_inputs": input_health(self.config.get("zeek_files", []))}

    def heartbeat(self):
        response = self.client.post("/api/v1/collectors/heartbeat", json=self.health())
        response.raise_for_status()
        reply = response.json()
        signed = reply["signed_configuration"]
        payload = verify_signature(signed, "CBB-CONFIG-v1", self.config["server_signing_key"])
        if payload["collector_id"] != self.config["collector_id"]:
            raise ValueError("Configuration was signed for another collector")
        version = int(payload["version"])
        if version < self.config_version:
            raise ValueError("Configuration rollback rejected")
        if version == self.config_version and self.config_version and canon(payload["configuration"]) != canon(self.configuration):
            raise ValueError("Conflicting configuration at the same version")
        if version != self.config_version:
            configuration = payload["configuration"]
            if not isinstance(configuration.get("paths", []), list) or len(configuration.get("paths", [])) > 50:
                raise ValueError("Invalid signed path configuration")
            rejected = [p for p in configuration.get("paths", []) if not inside(p, self.local_roots)]
            if rejected:
                raise ValueError("Signed paths exceed the local allowlist; update local agent policy before applying")
            channels = configuration.get("channels", [])
            allowed_channels = self.config.get("allowed_channels", ["System", "Application", "Security", "Microsoft-Windows-Sysmon/Operational"])
            if any(c not in allowed_channels for c in channels):
                raise ValueError("Signed event channel exceeds the local channel allowlist")
            self.spool.set("configuration", configuration)
            self.spool.set("config_version", version)
            self.configuration, self.config_version = configuration, version
            self.start_watchdog()
        # Old servers omit this optional transport capability.
        limit = reply.get("receipt_batch_limit")
        self.receipt_batch_limit = min(limit, 256) if type(limit) is int and limit >= 6 else 0
        self.errors.pop("heartbeat", None)

    def delivery_request(self, sources, method, url, *, fallback_statuses=(), **kwargs):
        try:
            response = self.client.request(method, url, **kwargs)
            response.raise_for_status()
            return response
        except httpx.HTTPError as exc:
            if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code in fallback_statuses:
                raise
            errors = self.spool.get("last_delivery_errors", {})
            for source in sources:
                errors[source] = {"at": now(), "message": str(exc)[:300]}
            self.spool.set("last_delivery_errors", errors)
            raise

    def flush(self):
        batch = self.spool.batch()
        if batch:
            items = [json.loads(r["body"]) for r in batch]
            response = self.delivery_request({event["source_type"] for event in items}, "POST", "/api/v1/ingest/events",
                                             json={"batch_id": uid(), "events": items})
            by_sequence = {event["source_seq"]: r["id"] for event, r in zip(items, batch)}
            with self.spool.lock, self.spool.db:
                for item in response.json()["items"]:
                    identity = by_sequence.get(item["source_seq"])
                    if identity is None:
                        raise ValueError("Server receipt references an unsubmitted sequence")
                    if item["outcome"] in ("accepted", "duplicate"):
                        state = item["preservation_state"]
                        if state == "SEALED":
                            self.spool.db.execute("DELETE FROM events WHERE id=?", (identity,))
                        else:
                            self.spool.db.execute("UPDATE events SET state=?,receipt=?,evidence=? WHERE id=?", (state, item["receipt_id"], item["evidence_id"], identity))
                    else:
                        self.spool.db.execute("UPDATE events SET state='BLOCKED',error=? WHERE id=?", (dumps(item)[:2000], identity))
        limit = self.receipt_batch_limit
        pending = self.spool.receipt_page("STAGED", limit - 5 if limit else 50)
        pending.extend(self.spool.receipt_page("QUARANTINED", 5))
        if not pending:
            return
        if limit and self._poll_receipts(pending):
            return
        # Bound legacy work even if an endpoint disappears during an upgrade.
        for item in pending[:55]:
            try:
                response = self.delivery_request([item["source"]], "GET", "/api/v1/receipts/" + item["receipt"])
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code != 404:
                    raise
                try:
                    problem = exc.response.json()
                except ValueError:
                    raise exc
                if not isinstance(problem, dict) or problem.get("code") != "NOT_FOUND" or problem.get("detail") != "Receipt not found":
                    raise
                receipt = {"state": "MISSING"}
            else:
                receipt = response.json()
                if receipt["state"] == "MISSING":
                    raise ValueError("Missing legacy receipt requires an explicit 404")
                if receipt.get("id", item["receipt"]) != item["receipt"]:
                    raise ValueError("Unexpected receipt ID")
                if receipt.get("evidence_id", item["evidence"]) != item["evidence"]:
                    raise ValueError("Unexpected evidence ID")
            with self.spool.lock, self.spool.db:
                self._apply_receipt(item, receipt)

    def _poll_receipts(self, pending):
        ids = [item["receipt"] for item in pending]
        try:
            response = self.delivery_request(
                {item["source"] for item in pending}, "POST", "/api/v1/receipts/status",
                json={"ids": ids}, fallback_statuses=(404, 405),
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code not in (404, 405):
                raise
            self.receipt_batch_limit = 0
            return False
        receipts = response.json().get("items")
        if not isinstance(receipts, list) or len(receipts) != len(ids):
            raise ValueError("Incomplete receipt status response")
        # Validate the entire ordered response before changing any local bytes.
        for item, receipt in zip(pending, receipts):
            if not isinstance(receipt, dict) or receipt.get("id") != item["receipt"]:
                raise ValueError("Unexpected receipt ID")
            if receipt.get("state") not in ("STAGED", "SEALED", "QUARANTINED", "MISSING"):
                raise ValueError("Unexpected receipt status")
            if receipt["state"] != "MISSING" and (
                not item["evidence"] or receipt.get("evidence_id") != item["evidence"]
            ):
                raise ValueError("Unexpected evidence ID")
        with self.spool.lock, self.spool.db:
            for item, receipt in zip(pending, receipts):
                self._apply_receipt(item, receipt)
        return True

    def _apply_receipt(self, item, receipt):
        key = (item["id"], item["receipt"])
        if receipt["state"] == "MISSING":
            # Retain the original event and its idempotency key. A missing
            # quarantined receipt still requires operator review.
            self.spool.db.execute(
                "UPDATE events SET state='QUEUED',receipt=NULL,evidence=NULL "
                "WHERE id=? AND receipt=? AND state='STAGED'", key
            )
        elif receipt["state"] == "SEALED":
            self.spool.db.execute("DELETE FROM events WHERE id=? AND receipt=?", key)
        elif receipt["state"] == "QUARANTINED":
            self.spool.db.execute(
                "UPDATE events SET state='QUARANTINED',error=? WHERE id=? AND receipt=?",
                (receipt.get("error"), *key),
            )

    def start_watchdog(self):
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=5)
            self.observer = None
        paths = [Path(p).resolve() for p in self.configuration.get("paths", []) if inside(p, self.local_roots)]
        if not paths:
            return
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer
        agent = self

        class Changes(FileSystemEventHandler):
            def on_any_event(self, event):
                if event.is_directory or event.event_type not in ("created", "modified", "deleted", "moved"):
                    return
                for path in (event.src_path, getattr(event, "dest_path", "")):
                    if path:
                        try:
                            agent.changed.put_nowait(path)
                        except queue.Full:
                            agent.errors["watchdog"] = "Event queue overflow; reconciliation will recover current file state, not every intermediate change"

        observer = Observer()
        for path in paths:
            watch = path if path.is_dir() else path.parent
            if watch.exists():
                observer.schedule(Changes(), str(watch), recursive=path.is_dir())
        observer.start()
        self.observer = observer

    def current_roots(self):
        return [Path(p).resolve() for p in self.configuration.get("paths", []) if inside(p, self.local_roots)]

    def inspect_file(self, candidate):
        path = Path(candidate)
        roots = self.current_roots()
        if path.is_symlink() or not inside(path, roots) or inside(path, [self.root]):
            return
        path = path.resolve()
        if path.exists() and not path.is_file():
            return
        with self.spool.lock:
            previous = self.spool.db.execute("SELECT digest,size,mtime FROM files WHERE path=?", (str(path),)).fetchone()
        if not path.exists():
            if previous:
                raw = canon({"path": str(path), "action": "deleted", "previous_sha256": previous["digest"], "severity": 3, "summary": "Watched file deleted"})
                self.spool.enqueue(raw, "fim", "file.delete", original_timestamp=now())
                with self.spool.lock, self.spool.db:
                    self.spool.db.execute("DELETE FROM files WHERE path=?", (str(path),))
            return
        before = path.stat()
        if before.st_size > min(int(self.configuration.get("max_file_bytes", 20971520)), 20971520):
            self.errors["fim.limit"] = "Some watched files exceed the file-size limit; those bytes are not scanned"
            return
        digest, size = file_hash(path, 20971520)
        after = path.stat()
        if before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size:
            self.errors["fim.race"] = "A file changed while hashing; retrying on the next reconciliation"
            return
        if previous and previous["digest"] == digest:
            return
        action = "modified" if previous else "baseline"
        raw = canon({"path": str(path), "action": action, "sha256": digest, "previous_sha256": previous["digest"] if previous else None, "size": size, "severity": 3 if previous else 0, "summary": "Watched file " + action})
        self.spool.enqueue(raw, "fim", "file." + action, original_timestamp=now())
        if self.rules:
            matches = self.rules.match(filepath=str(path), timeout=3)
            if matches:
                data = {"path": str(path), "sha256": digest, "rules": [{"name": m.rule, "namespace": m.namespace, "tags": m.tags} for m in matches], "severity": 4, "summary": "YARA match: " + ", ".join(m.rule for m in matches)[:200], "rule_sha256": file_hash(self.config["yara_rules"])[0]}
                self.spool.enqueue(canon(data), "yara", "file.yara_match", original_timestamp=now())
        with self.spool.lock, self.spool.db:
            self.spool.db.execute("INSERT INTO files VALUES(?,?,?,?) ON CONFLICT(path) DO UPDATE SET digest=excluded.digest,size=excluded.size,mtime=excluded.mtime", (str(path), digest, size, after.st_mtime_ns))

    def reconcile_files(self):
        count = 0
        for root in self.current_roots():
            candidates = [root] if not root.is_dir() else self.walk_files(root)
            for path in candidates:
                count += 1
                if count > 10000:
                    self.errors["fim.count"] = "Reconciliation limited to 10,000 files; narrow watched paths"
                    return
                self.inspect_file(path)
        with self.spool.lock:
            known = [r[0] for r in self.spool.db.execute("SELECT path FROM files")]
        for path in known:
            if not Path(path).exists():
                self.inspect_file(path)

    @staticmethod
    def walk_files(root):
        for directory, directories, filenames in os.walk(root, followlinks=False):
            directories[:] = sorted(d for d in directories if not (Path(directory) / d).is_symlink())
            for name in sorted(filenames):
                path = Path(directory) / name
                if not path.is_symlink():
                    yield path

    def windows_events(self):
        if os.name != "nt" or not self.config.get("enable_events"):
            return
        errors = []
        for channel in self.configuration.get("channels", []):
            try:
                self.read_windows_channel(channel)
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
                errors.append(f"{channel}: {exc}")
        if errors:
            raise RuntimeError(" | ".join(errors))

    def read_login_feed(self, path):
        """Read the bounded Windows Security 4625 feed without broader Security access."""
        import xml.etree.ElementTree as ET
        if not path.is_file() or path.stat().st_size > 16 * 1024 * 1024:
            raise ValueError("Windows 4625 feed missing or oversized")
        feed = json.loads(path.read_text(encoding="utf-8-sig"))
        if time.time() - path.stat().st_mtime > 180:
            raise ValueError("Windows 4625 feed stale. Check the failed login task.")
        key = "windows:Security:4625"
        cursor = self.spool.get(key, {})
        events = feed["events"]
        if not isinstance(events, list) or len(events) > 512:
            raise ValueError("Invalid Windows 4625 feed")
        if not events:
            return
        if cursor and cursor["digest"] == sha(events[-1].encode()):
            return
        rows = []
        for xml in events:
            raw = xml.encode()
            if len(raw)>MAX_EVENT or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
                raise ValueError("Invalid login XML")
            system = ET.fromstring(raw).find("{*}System")
            if (system is None or system.findtext("{*}EventID")!="4625"
                    or system.findtext("{*}Channel")!="Security"
                    or system.find("{*}Provider") is None
                    or system.find("{*}Provider").get("Name")!="Microsoft-Windows-Security-Auditing"):
                raise ValueError("Unexpected source in Windows 4625 feed")
            rows.append((int(system.findtext("{*}EventRecordID")), raw, sha(raw)))
        offset = next((i+1 for i,r in enumerate(rows) if r[2]==cursor.get("digest")),0)
        if not offset and len(rows)==512:
            log.warning("Windows 4625 feed at capacity. Earlier sign-in records may be missing.")
        for record,raw,digest in rows[offset:]:
            self.spool.enqueue(raw, "windows.event", "windows.event", "application/xml",
                               cursor={"channel":"Security","record_id":str(record),"digest":digest},cursor_key=key)

    def read_windows_channel(self, channel):
        cursor_key = "windows:" + channel
        cursor = self.spool.get(cursor_key, {})
        record = int(cursor.get("record_id", 0))
        from .windows_events import read_channel
        report = read_channel(channel, record)
        reset_from = report["reset_from"]
        if reset_from:
            log.warning("Windows Event Log %s restarted from its latest retained records (previous cursor %s)", channel, reset_from)
        for event in report["events"]:
            next_cursor = {"channel": channel, "record_id": str(event["record_id"]), "initial_history_limit": 100}
            if reset_from:
                next_cursor["reset_from_record_id"] = reset_from
                reset_from = None
            self.spool.enqueue(event["xml"].encode(), "windows.event", "windows.event", "application/xml", cursor=next_cursor, cursor_key=cursor_key)

    def linux_journal(self):
        if not sys.platform.startswith("linux") or not self.config.get("enable_events"):
            return
        cursor = self.spool.get("journal", {})
        args = ["journalctl", "--output=json", "--no-pager"]
        if cursor.get("cursor"):
            args.extend(["--after-cursor", cursor["cursor"]])
        else:
            since = self.spool.get("journal_start_epoch")
            if since is None:
                minutes = self.config.get("journal_initial_minutes", 5)
                if type(minutes) is not int or not 1 <= minutes <= 10080:
                    raise ValueError("journal_initial_minutes must be between 1 and 10080")
                since = int(time.time()) - minutes * 60
                self.spool.set("journal_start_epoch", since)
            args.extend(["--since", "@" + str(since)])
        process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        reader = selectors.DefaultSelector()
        reader.register(process.stdout, selectors.EVENT_READ)
        buffer = b""
        count = 0
        deadline = time.monotonic() + 10
        try:
            while count < 100 and time.monotonic() < deadline:
                if not reader.select(timeout=0.2):
                    if process.poll() is not None:
                        break
                    continue
                chunk = os.read(process.stdout.fileno(), 65536)
                if not chunk:
                    break
                buffer += chunk
                if len(buffer) > 131072:
                    raise ValueError("Journal record exceeds event limit; source cursor retained")
                while b"\n" in buffer and count < 100:
                    line, buffer = buffer.split(b"\n", 1)
                    if not line:
                        continue
                    data = json.loads(line)
                    timestamp = datetime.fromtimestamp(int(data["__REALTIME_TIMESTAMP"]) / 1000000, timezone.utc).isoformat() if data.get("__REALTIME_TIMESTAMP") else None
                    self.spool.enqueue(line, "linux.journal", "journal.entry", original_timestamp=timestamp, cursor={"cursor": data["__CURSOR"]}, cursor_key="journal")
                    count += 1
            if process.poll() not in (None, 0):
                raise RuntimeError("Journal query failed: " + process.stderr.read(400).decode(errors="replace"))
        finally:
            reader.close()
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            process.stdout.close()
            process.stderr.close()

    def tail_log(self, path, source_type):
        path = Path(path).resolve()
        if not path.is_file():
            raise ValueError("Configured log file does not exist: " + str(path))
        key = source_type + ":" + str(path)
        cursor = self.spool.get(key, {})
        stat = path.stat()
        identity = f"{stat.st_dev}:{stat.st_ino}"
        offset = int(cursor.get("offset", 0))
        if cursor.get("identity") != identity or stat.st_size < offset:
            if cursor:
                self.spool.enqueue(canon({"summary": "Source log rotated or truncated; uncollected old-file bytes may be unavailable", "path": str(path), "severity": 2}), "collector.health", "source.rotation")
            offset = 0
        with path.open("rb") as source:
            source.seek(offset)
            for _ in range(300):
                line = source.readline(MAX_EVENT + 1)
                if not line:
                    break
                if len(line) > MAX_EVENT:
                    raise ValueError("Log line exceeds 64 KiB; cursor was not advanced")
                if not line.endswith(b"\n"):
                    break
                next_cursor = {"path": str(path), "identity": identity, "offset": source.tell()}
                self.spool.enqueue(line, source_type, "network.observation", "application/json" if line.lstrip().startswith(b"{") else "text/plain", cursor=next_cursor, cursor_key=key)

    def memory_available(self):
        command = self.config.get("memory_command", [])
        if not self.config.get("enable_memory") or not command or not self.config.get("memory_tool_sha256"):
            return False
        tool = Path(command[0])
        return tool.is_absolute() and tool.is_file() and file_hash(tool)[0] == self.config["memory_tool_sha256"] and any("{output}" in a for a in command[1:])

    def acquire(self, job):
        plan = verify_signature(job["signed_plan"], "CBB-ACQUISITION-v1", self.config["server_signing_key"])
        identity = job["id"]
        if plan["acquisition_id"] != identity or plan["collector_id"] != self.config["collector_id"]:
            raise ValueError("Acquisition identity differs from signed authorization")
        if time.time() >= int(plan["expires_at"]):
            raise ValueError("Acquisition authorization expired")
        if plan["template"] not in ("selected-files", "processes", "network", "memory-capture"):
            raise ValueError("Unknown acquisition template")
        if not self.config.get("enable_acquisitions", False):
            raise ValueError("Acquisitions are disabled in local collector policy")
        maximum = min(int(plan["max_bytes"]), int(self.config.get("max_acquisition_bytes", 1024**3)))
        timeout = min(int(plan["timeout_seconds"]), 900)
        if maximum < 1 or timeout < 1:
            raise ValueError("Invalid acquisition bounds")
        with self.spool.lock, self.spool.db:
            previous = self.spool.db.execute("SELECT state FROM acquisitions WHERE id=?", (identity,)).fetchone()
            if previous:
                raise ValueError("Acquisition was already attempted; human review is required before a new authorization")
            self.spool.db.execute("INSERT INTO acquisitions(id,state,updated_at) VALUES(?,'RUNNING',?)", (identity, now()))
        response = self.client.post(f"/api/v1/collector-jobs/{identity}/status", json={"state": "RUNNING", "detail": "Collector accepted signed authorization and local policy"})
        response.raise_for_status()
        target = self.root / "acquisitions" / (identity + (".zip" if plan["template"] == "selected-files" else ".json" if plan["template"] in ("processes", "network") else ".raw"))
        target.parent.mkdir(exist_ok=True)
        deadline = time.monotonic() + timeout
        try:
            if plan["template"] == "selected-files":
                self.collect_files(plan["paths"], target, maximum, deadline)
            elif plan["template"] == "processes":
                items = []
                for process in psutil.process_iter(["pid", "name", "create_time", "username", "cmdline"]):
                    if time.monotonic() >= deadline or len(items) >= 20000:
                        raise TimeoutError("Process collection exceeded its time/count bound")
                    items.append(process.info)
                atomic_write(target, canon({"acquired_at": now(), "template": "processes", "processes": items}))
            elif plan["template"] == "network":
                items = [{"family": str(c.family), "type": str(c.type), "local": list(c.laddr), "remote": list(c.raddr), "status": c.status, "pid": c.pid} for c in psutil.net_connections(kind="inet")]
                if len(items) > 20000:
                    raise ValueError("Network collection exceeds the connection-count bound")
                atomic_write(target, canon({"acquired_at": now(), "template": "network", "connections": items}))
            else:
                if not self.memory_available():
                    raise ValueError("Memory capture requires an explicitly enabled, hash-pinned local tool and output template")
                args = [str(a).replace("{output}", str(target)) for a in self.config["memory_command"]]
                with (target.with_suffix(".tool.log")).open("wb") as output:
                    process = subprocess.Popen(args, stdout=output, stderr=subprocess.STDOUT, shell=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                    try:
                        while process.poll() is None:
                            if time.monotonic() >= deadline or (target.exists() and target.stat().st_size > maximum):
                                raise TimeoutError("Memory capture exceeded its approved time/byte limit")
                            time.sleep(0.2)
                        if process.returncode != 0:
                            raise RuntimeError("Memory tool failed; inspect the local tool log")
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.wait(timeout=5)
            if time.monotonic() >= deadline:
                raise TimeoutError("Acquisition exceeded its approved time limit")
            digest, size = file_hash(target, maximum)
            with self.spool.lock, self.spool.db:
                self.spool.db.execute("UPDATE acquisitions SET artifact=?,updated_at=? WHERE id=?", (str(target), now(), identity))
            self.upload_artifact(identity, target, size, digest)
            response = self.client.post(f"/api/v1/collector-jobs/{identity}/status", json={"state": "COMPLETE", "detail": "Artifact uploaded and server digest verified"})
            response.raise_for_status()
            with self.spool.lock, self.spool.db:
                self.spool.db.execute("UPDATE acquisitions SET state='COMPLETE',updated_at=? WHERE id=?", (now(), identity))
        except Exception as ex:
            with self.spool.lock, self.spool.db:
                self.spool.db.execute("UPDATE acquisitions SET state='FAILED',error=?,updated_at=? WHERE id=?", (str(ex)[:500], now(), identity))
            try:
                self.client.post(f"/api/v1/collector-jobs/{identity}/status", json={"state": "FAILED", "detail": str(ex)[:500]}).raise_for_status()
            except Exception:
                log.exception("Could not report failed acquisition; server lease expiry will require review")
            raise

    def collect_files(self, paths, target, maximum, deadline):
        manifest = []
        total = 0
        source_paths = []
        roots = self.current_roots()
        for candidate in paths:
            path = Path(candidate).resolve()
            if not inside(path, roots) or not inside(path, self.local_roots) or inside(path, [self.root]):
                raise ValueError("Acquisition path exceeds central and local allowlists")
            for source in (self.walk_files(path) if path.is_dir() else [path]):
                source_paths.append(source)
                if len(source_paths) > 10000:
                    raise ValueError("Acquisition exceeds 10,000 files")
        with zipfile.ZipFile(target, "x", compression=zipfile.ZIP_STORED) as package:
            for index, path in enumerate(dict.fromkeys(source_paths)):
                if time.monotonic() >= deadline:
                    raise TimeoutError("File acquisition timeout")
                if not path.is_file() or path.is_symlink() or not inside(path, roots):
                    raise ValueError("Source path is unavailable, a link, or outside the allowlist")
                before = path.stat()
                total += before.st_size
                if total + 1024 * (index + 1) > maximum:
                    raise ValueError("Acquisition exceeds its approved byte limit")
                member = f"files/{index:05d}_{path.name}"
                digest = hashlib.sha256()
                with path.open("rb") as source, package.open(member, "w") as dest:
                    while chunk := source.read(1024 * 1024):
                        if time.monotonic() >= deadline:
                            raise TimeoutError("File acquisition timeout")
                        digest.update(chunk)
                        dest.write(chunk)
                after = path.stat()
                if before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size:
                    raise ValueError("Source file changed during acquisition; artifact is incomplete and requires review")
                manifest.append({"path": str(path), "member": member, "size": str(before.st_size), "sha256": digest.hexdigest(), "mtime_ns": str(before.st_mtime_ns)})
            package.writestr("acquisition-manifest.json", canon({"acquired_at": now(), "files": manifest, "consistency": "Per-file before/after metadata checked; this is not an atomic filesystem snapshot"}))

    def upload_artifact(self, acquisition_id, target, size, digest):
        response = self.client.post("/api/v1/uploads", json={"acquisition_id": acquisition_id, "name": target.name, "size": size, "sha256": digest})
        response.raise_for_status()
        upload = response.json()
        upload_id = upload["upload_id"]
        with self.spool.lock, self.spool.db:
            self.spool.db.execute("UPDATE acquisitions SET upload_id=?,updated_at=? WHERE id=?", (upload_id, now(), acquisition_id))
        chunk_bytes = int(upload["chunk_bytes"])
        if not 1 <= chunk_bytes <= 8 * 1024 * 1024:
            raise ValueError("Server requested an invalid chunk size")
        received = set(upload.get("received_parts", []))
        with target.open("rb") as stream:
            index = 0
            while data := stream.read(chunk_bytes):
                if index not in received:
                    for attempt in range(3):
                        try:
                            response = self.client.put(f"/api/v1/uploads/{upload_id}/chunks/{index}", content=data, headers={"Content-Type": "application/octet-stream"})
                            response.raise_for_status()
                            break
                        except (httpx.TransportError, httpx.HTTPStatusError):
                            if attempt == 2:
                                raise
                            time.sleep(2 ** attempt)
                index += 1
        response = self.client.post(f"/api/v1/uploads/{upload_id}/complete", json={})
        response.raise_for_status()
        return response.json()

    def poll_acquisition(self):
        if not self.config.get("enable_acquisitions"):
            return
        response = self.client.get("/api/v1/collector-jobs")
        response.raise_for_status()
        job = response.json().get("job")
        if job:
            self.acquire(job)

    def cycle(self, reconcile=False):
        def deliver():
            for _ in range(4):
                self.flush()
                backlog=self.spool.status()
                if backlog['queued']<100 and backlog['awaiting_seal']<100:break
        operations = [("heartbeat", self.heartbeat), ("windows", self.windows_events), ("journal", self.linux_journal)]
        if (os.name == "nt" and self.config.get("enable_events") and self.config.get("login_feed_4625")
                and "Security" in self.config.get("allowed_channels", []) and "Security" not in self.configuration.get("channels", [])):
            feed = Path(os.environ["ProgramData"]) / "CyberBlackBox-LoginFeed" / "failures.json"
            operations.append(("security.4625", lambda: self.read_login_feed(feed)))
        from .firewall import tail_firewall
        for path in self.config.get('firewall_files', []):
            operations.append(('firewall:' + path, lambda p=path: tail_firewall(self, p)))
        for path in self.config.get("eve_files", []):
            operations.append(("eve:" + path, lambda p=path: self.tail_log(p, "suricata.eve")))
        for path in self.config.get("zeek_files", []):
            operations.append(("zeek:" + path, lambda p=path: self.tail_log(p, "zeek")))
        if reconcile:
            operations.append(("fim", self.reconcile_files))
        while not self.changed.empty():
            path = self.changed.get_nowait()
            operations.append(("fim.event", lambda p=path: self.inspect_file(p)))
        operations.append(("transport", deliver))
        operations.append(("acquisition", self.poll_acquisition))
        for name, operation in operations:
            try:
                operation()
                self.errors.pop(name, None)
            except Exception as ex:
                self.errors[name] = str(ex)[:500]
                log.warning("%s: %s", name, str(ex)[:500])
        return self.health()

    def close(self):
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=5)
        self.client.close()
        self.spool.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="agent-data/agent.json", help="Local collector credentials and policy file; do not commit it")
    parser.add_argument('--stop-file', type=Path, help='Exit after the current cycle when the launcher creates this file')
    commands = parser.add_subparsers(dest="command", required=True)
    enrollment = commands.add_parser("enroll", help="Consume a ten-minute enrollment token and save pinned credentials")
    enrollment.add_argument("--server", required=True)
    enrollment.add_argument("--token", help="Enrollment token; omit to read CBB_ENROLLMENT_TOKEN")
    enrollment.add_argument("--server-key", required=True, help="Deployment signing key verified through an independent trusted channel")
    enrollment.add_argument("--name", default=os.environ.get("COMPUTERNAME", "Collector"))
    enrollment.add_argument("--allow-path", action="append", default=[])
    enrollment.add_argument("--enable-events", action="store_true")
    enrollment.add_argument("--journal-initial-minutes", type=int, choices=range(1, 10081), metavar="1..10080", default=5, help="Initial Linux journal lookback before a saved cursor exists")
    enrollment.add_argument("--enable-acquisitions", action="store_true")
    enrollment.add_argument("--eve-file", action="append", default=[])
    enrollment.add_argument('--firewall-file', action='append', default=[])
    enrollment.add_argument("--zeek-file", action="append", default=[])
    enrollment.add_argument("--yara-rules")
    enrollment.add_argument("--ca-file")
    enrollment.add_argument("--cert-file")
    enrollment.add_argument("--key-file")
    commands.add_parser("run", help="Run configured sources and durable delivery until stopped")
    commands.add_parser("once", help="Perform one collection/delivery cycle and print health")
    commands.add_parser("status", help="Inspect local queue and policy without contacting the server")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    path = Path(args.config).resolve()
    if args.command == "enroll":
        if path.exists():
            parser.error("Config already exists; use a separate directory for a new collector")
        token = args.token or os.getenv("CBB_ENROLLMENT_TOKEN", "")
        if not token:
            parser.error("Supply --token or CBB_ENROLLMENT_TOKEN")
        config = {"server": args.server.rstrip("/"), "data": str(path.parent), "allowed_paths": [str(Path(p).resolve()) for p in args.allow_path], "enable_events": args.enable_events, "journal_initial_minutes": args.journal_initial_minutes, "enable_acquisitions": args.enable_acquisitions, "eve_files": [str(Path(p).resolve()) for p in args.eve_file], "zeek_files": [str(Path(p).resolve()) for p in args.zeek_file], "yara_rules": str(Path(args.yara_rules).resolve()) if args.yara_rules else None, "ca_file": args.ca_file, "cert_file": args.cert_file, "key_file": args.key_file}
        config['firewall_files'] = [str(Path(p).resolve()) for p in args.firewall_file]
        with secure_client(config, enrollment=True) as client:
            response = client.post("/api/v1/collectors/enroll", json={"token": token, "name": args.name})
            response.raise_for_status()
            result = response.json()
        if result["server_signing_key"] != args.server_key:
            raise ValueError("Enrollment returned a different signing key; credentials were not saved")
        config.update(result)
        atomic_write(path, json.dumps(config, indent=2).encode())
        if os.name != "nt":
            path.parent.chmod(0o700)
            path.chmod(0o600)
        print(json.dumps({"collector_id": result["collector_id"], "config": str(path), "next": "Configure matching watched paths in the GUI, then run the agent"}, indent=2))
        return
    config = json.loads(path.read_text())
    data_root = Path(config.get("data", str(path.parent))).resolve()
    if args.command == "status":
        spool = Spool(data_root)
        print(json.dumps({"collector_id": config["collector_id"], "server": config["server"], "spool": spool.status(), "configured_paths": spool.get("configuration", {}).get("paths", [])}, indent=2))
        spool.close()
        return
    data_root.mkdir(parents=True, exist_ok=True)
    from .cli import exclusive
    with exclusive(data_root):
        run_collection(config,data_root,args)


def run_collection(config,data_root,args):
    handler = RotatingFileHandler(data_root / "agent.log", maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logging.getLogger().addHandler(handler)
    agent = Agent(config, data_root)
    try:
        if args.command == "once":
            print(json.dumps(agent.cycle(reconcile=True), indent=2))
        else:
            cycle = 0
            failures = 0
            while not (args.stop_file and args.stop_file.exists()):
                agent.cycle(reconcile=cycle % 12 == 0)
                cycle += 1
                failures = failures + 1 if "heartbeat" in agent.errors or "transport" in agent.errors else 0
                delay = max(2, min(60, int(agent.configuration.get("poll_seconds", 5)) * 2 ** min(failures, 4)))
                time.sleep(delay + random.uniform(0, delay * 0.1))
    except KeyboardInterrupt:
        log.info("Collector stopped; unsent events remain in the durable spool")
    finally:
        agent.close()
        handler.close()
        logging.getLogger().removeHandler(handler)


if __name__ == "__main__":
    main()
