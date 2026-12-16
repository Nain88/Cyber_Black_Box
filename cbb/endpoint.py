"""Operator-approved Windows endpoint. No server or investigation dependencies."""

import base64
import ipaddress
import json
import platform
import socket
import ssl
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID
from xml.etree import ElementTree

import httpx

from .agent import Agent
from .crypto import atomic_write

VERSION = "1.0"
PRIVATE = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
CHANNELS = ("System", "Application")


def parse_profile(profile):
    if profile.get("format") != "cbb-lan-1":
        raise ValueError("Unsupported profile")
    url = urlsplit(profile["server"])
    ip = ipaddress.IPv4Address(url.hostname)
    if not (ip.is_loopback or any(ip in n for n in PRIVATE)):
        raise ValueError("Expected a private LAN address")
    if not url.port or profile["server"] != f"https://{ip}:{url.port}":
        raise ValueError("Expected HTTPS with an explicit port")
    if len(base64.b64decode(profile["public_key"], validate=True)) != 32:
        raise ValueError("Invalid deployment signing key")
    return {
        k: profile[k] for k in ("format", "server", "ca", "public_key", "deployment_id")
    }


def connect(profile, token=None):
    profile = parse_profile(profile)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=profile["ca"])
    headers = {"Authorization": "Bearer " + token} if token else {}
    return httpx.Client(
        base_url=profile["server"],
        verify=context,
        headers=headers,
        timeout=httpx.Timeout(30, connect=6),
        trust_env=False,
        follow_redirects=False,
    )


def register(profile, code, label, hostname):
    with connect(profile) as client:
        response = client.get("/api/v1/status")
        response.raise_for_status()
        status = response.json()
        if status.get("setup_required") is not False or any(
            profile[key] != status.get(key) for key in ("deployment_id", "public_key")
        ):
            raise ValueError("Server identity mismatch")
        response = client.post(
            "/api/v1/collectors/enroll",
            json={
                "token": code.strip(),
                "name": f"{hostname[:55]} | {label.strip()[:40]}",
            },
        )
        response.raise_for_status()
        result = response.json()
    if result["server_signing_key"] != profile["public_key"] or not result["token"]:
        raise ValueError("Enrollment identity mismatch")
    return {
        "collector_id": str(UUID(result["collector_id"])),
        "asset_id": str(UUID(result["asset_id"])),
        "server_signing_key": profile["public_key"],
        "token": result["token"],
    }


def enroll(root, profile, code, label, sources):
    import win32crypt

    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    target = root / "identity.bin"
    if target.exists() or (root / "spool.sqlite3").exists():
        raise ValueError("Existing endpoint data")
    hostname = socket.gethostname()
    if not code.strip() or not label.strip() or not any(sources.values()):
        raise ValueError("Select at least one approved source")
    profile = parse_profile(profile)
    cfg = {
        "profile": profile,
        "server": profile["server"],
        "hostname": hostname,
        "label": label.strip()[:40],
        "enable_events": bool(sources.get("events")),
        "allowed_channels": list(CHANNELS),
        "enable_acquisitions": False,
        "enable_memory": False,
        "spool_bytes": 128 * 1024 * 1024,
    }
    for key in ("allowed_paths", "firewall_files", "eve_files", "zeek_files"):
        value = sources.get(key)
        cfg[key] = []
        if value:
            path = Path(value).resolve(strict=True)
            if (
                path.drive.startswith("\\")
                or path == Path(path.anchor)
                or path.is_relative_to(root)
                or root.is_relative_to(path)
            ):
                raise ValueError(
                    "Choose a dedicated local source outside the endpoint folder"
                )
            if not (path.is_dir() if key == "allowed_paths" else path.is_file()):
                raise ValueError("Invalid source type")
            cfg[key] = [str(path)]
    cfg.update(register(profile, code, label, hostname))
    protected = win32crypt.CryptProtectData(
        json.dumps(cfg).encode(), "Cyber Black Box endpoint", None, None, None, 1
    )
    atomic_write(target, protected)
    return cfg


def load_identity(root):
    import win32crypt

    _, raw = win32crypt.CryptUnprotectData(
        (root / "identity.bin").read_bytes(), None, None, None, 1
    )
    cfg = json.loads(raw)
    if cfg["hostname"] != socket.gethostname():
        raise ValueError(
            "Machine name changed. Ask the administrator to review the identity."
        )
    return cfg


def read_events(channel, after):
    """Read bounded Windows events without starting a PowerShell process per poll."""
    import win32evtlog as evt

    if channel not in CHANNELS:
        raise ValueError("Channel outside local scope")
    direction = evt.EvtQueryForwardDirection if after else evt.EvtQueryReverseDirection
    query = f"*[System[EventRecordID > {int(after)}]]" if after else "*"
    handle = evt.EvtQuery(channel, evt.EvtQueryChannelPath | direction, query)
    records = []
    while len(records) < 100:
        page = evt.EvtNext(handle, min(16, 100 - len(records)))
        if not page:
            break
        for event in page:
            xml = evt.EvtRender(event, evt.EvtRenderEventXml)
            rid = int(
                ElementTree.fromstring(xml).findtext("{*}System/{*}EventRecordID")
            )
            records.append((rid, xml))
    return sorted(records)


class Endpoint(Agent):
    def __init__(self, cfg, root):
        self.denied = False
        client = connect(cfg["profile"], cfg["token"])
        client.event_hooks["response"].append(self.check_access)
        super().__init__(cfg, root, client)

    def check_access(self, response):
        if response.status_code in (401, 403):
            self.denied = True

    def cycle(self, reconcile=False):
        if self.denied:
            raise PermissionError("Collector authorization denied")
        return super().cycle(reconcile)

    def health(self):
        result = super().health()
        result["endpoint"] = {
            "hostname": self.config["hostname"],
            "organization_label": self.config["label"],
            "os": platform.system() + " " + platform.release(),
            "architecture": platform.machine(),
            "app_version": VERSION,
        }
        return result

    def windows_events(self):
        if not self.config["enable_events"]:
            return
        for channel in self.configuration.get("channels", []):
            key = "windows:" + channel
            after = int(self.spool.get(key, {}).get("record_id", 0))
            for rid, xml in read_events(channel, after):
                cursor = {
                    "channel": channel,
                    "record_id": str(rid),
                    "initial_history_limit": 100,
                }
                self.spool.enqueue(
                    xml.encode(),
                    "windows.event",
                    "windows.event",
                    "application/xml",
                    cursor=cursor,
                    cursor_key=key,
                )
