"""Explicitly started, collector-only TLS gateway to the local Windows dashboard."""

import argparse
import ipaddress
import json
import os
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import httpx
import psutil
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi import FastAPI, Request, Response

from .crypto import atomic_write
from .endpoint import PRIVATE, parse_profile

LOCAL = "http://127.0.0.1:8765"
POSTS = {
    "collectors/enroll",
    "collectors/heartbeat",
    "ingest/events",
    "receipts/status",
}
GETS = {"status"}


def allowed(method, route):
    if method == "POST":
        return route in POSTS
    if method != "GET":
        return False
    if route in GETS:
        return True
    prefix = "receipts/"
    if route.startswith(prefix):
        key = route[len(prefix) :]
        try:
            return str(UUID(key)) == key
        except ValueError:
            return False
    return False


def gateway(network, upstream=LOCAL):
    app = FastAPI(
        docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False
    )

    @app.api_route("/api/v1/{route:path}", methods=["POST", "GET"])
    async def forward(route: str, request: Request):
        if (
            not request.client
            or ipaddress.ip_address(request.client.host) not in network
        ):
            return Response(status_code=403)
        if not allowed(request.method, route) or request.url.query:
            return Response(status_code=404)
        if "origin" in request.headers or "cookie" in request.headers:
            return Response(status_code=403)
        headers = {}
        if route not in ("status", "collectors/enroll"):
            auth = request.headers.get("authorization", "")
            if not auth.startswith("Bearer ") or len(auth) > 512:
                return Response(status_code=401)
            headers["authorization"] = auth
        if request.method == "POST":
            if (
                request.headers.get("content-type", "").split(";")[0].strip().lower()
                != "application/json"
            ):
                return Response(status_code=415)
            headers["content-type"] = "application/json"
        payload = bytearray()
        async for chunk in request.stream():
            if len(payload) + len(chunk) > 1048576:
                return Response(status_code=413)
            payload.extend(chunk)
        try:
            async with httpx.AsyncClient(
                base_url=upstream, trust_env=False, timeout=30
            ) as client:
                result = await client.request(
                    request.method,
                    "/api/v1/" + route,
                    headers=headers,
                    content=bytes(payload),
                )
        except httpx.HTTPError:
            return Response(status_code=503)
        mime = result.headers.get("content-type", "").split(";")[0].strip().lower()
        if result.is_redirect or mime not in (
            "application/json",
            "application/problem+json",
        ):
            return Response(status_code=502)
        return Response(
            content=result.content,
            status_code=result.status_code,
            media_type=mime,
            headers={"Cache-Control": "no-store"},
        )

    return app


def prepare(root, address, port, status):
    if status["setup_required"]:
        raise ValueError("Finish the Windows dashboard administrator setup first.")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    profile = root / "connection.json"
    cert = root / "server.pem"
    key = root / "server.key"
    server = f"https://{address}:{port}"
    if profile.exists():
        cfg = parse_profile(json.loads(profile.read_text()))
        if (
            not key.is_file()
            or not cert.is_file()
            or cfg["server"] != server
            or any(status[k] != cfg[k] for k in ("public_key", "deployment_id"))
        ):
            raise ValueError(
                "Deployment or receiver identity changed. Review before replacing the profile."
            )
        if x509.load_pem_x509_certificate(
            cert.read_bytes()
        ).not_valid_after_utc <= datetime.now(UTC):
            raise ValueError(
                "Receiver certificate expired. Issue and distribute a new profile."
            )
        return profile, cert, key
    if cert.exists() or key.exists():
        raise ValueError("Incomplete TLS configuration. Restore the original profile.")
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    server_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "CBB endpoint receiver root")]
    )

    def certificate(private, subject, is_ca):
        b = (
            x509.CertificateBuilder()
            .issuer_name(name)
            .subject_name(subject)
            .public_key(private.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(
                x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(private.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.KeyUsage(
                    True, False, False, False, False, is_ca, is_ca, None, None
                ),
                critical=True,
            )
        )
        if not is_ca:
            b = b.add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(address)]), critical=False
            ).add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
            )
        return b.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    ca = certificate(ca_key, name, True)
    leaf = certificate(
        server_key,
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, str(address))]),
        False,
    )
    document = parse_profile(
        dict(
            format="cbb-lan-1",
            server=server,
            ca=ca.decode(),
            public_key=status["public_key"],
            deployment_id=status["deployment_id"],
        )
    )
    atomic_write(
        key,
        server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    if os.name != "nt":
        key.chmod(0o600)
    atomic_write(cert, leaf)
    atomic_write(profile, json.dumps(document, indent=2).encode())
    return profile, cert, key


def adapters():
    stats = psutil.net_if_stats()
    for name, addrs in psutil.net_if_addrs().items():
        if name not in stats or not stats[name].isup:
            continue
        for item in addrs:
            if item.family == socket.AF_INET and item.netmask:
                ip = ipaddress.ip_interface(f"{item.address}/{item.netmask}")
                if any(ip.network.subnet_of(n) for n in PRIVATE):
                    yield name, ip


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address")
    parser.add_argument("--port", type=int, default=9443)
    options = parser.parse_args()
    choices = list(adapters())
    if not choices:
        parser.error("No active private IPv4 adapter found.")
    if not options.address:
        for i, (label, ip) in enumerate(choices, 1):
            print(f"{i}. {label}   {ip.ip}   subnet {ip.network}")
        choice = input(
            "Choose the approved LAN interface number, or Enter to cancel: "
        ).strip()
        if not choice:
            return
        if not choice.isdigit() or not 1 <= int(choice) <= len(choices):
            parser.error("Invalid interface.")
        address = choices[int(choice) - 1][1]
    else:
        address = next((ip for _, ip in choices if str(ip.ip) == options.address), None)
        if address is None:
            parser.error("Address is not on an active private adapter.")
    if not 1024 <= options.port <= 65535 or options.port in (8765, 8766):
        parser.error("Select a dedicated nonprivileged port.")
    status = httpx.get(LOCAL + "/api/v1/status", trust_env=False, timeout=5)
    status.raise_for_status()
    saved = (
        Path(os.environ.get("LOCALAPPDATA", Path.home()))
        / "CyberBlackBox"
        / "Receiver"
        / f"{address.ip}-{options.port}"
    )
    profile, cert, key = prepare(saved, address.ip, options.port, status.json())
    print("Distribute ONLY this public profile through an approved channel:", profile)
    print("Check the signing key independently:", status.json()["public_key"])
    print("Allowed source subnet:", address.network, "  Stop with Ctrl+C.")
    uvicorn.run(
        gateway(address.network),
        host=str(address.ip),
        port=options.port,
        ssl_certfile=str(cert),
        ssl_keyfile=str(key),
        proxy_headers=False,
        access_log=False,
        limit_concurrency=64,
        timeout_keep_alive=5,
    )


if __name__ == "__main__":
    main()
