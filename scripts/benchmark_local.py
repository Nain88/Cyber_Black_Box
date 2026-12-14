"""Benchmark a trusted checkout with disposable synthetic loopback data."""
import argparse
import json
import math
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import tempfile
import time

import httpx
import psutil


def resources(server):
    processes = server.children(recursive=True) + [server]
    cpu = sum(p.cpu_times().user + p.cpu_times().system for p in processes)
    memory = sum(p.memory_info().rss for p in processes) / 1048576
    return cpu, memory


def summarize(values):
    p95 = sorted(values)[math.ceil(len(values) * .95) - 1]
    return [round(v, 2) for v in (statistics.median(values), p95, max(values))]


def measure(client, server, login):
    credentials = {key: login[key] for key in ("username", "password")}
    response = client.post("/api/v1/auth/session", json=credentials)
    response.raise_for_status()
    client.headers["x-csrf-token"] = response.json()["csrf"]
    samples = {k: [] for k in ("overview", "import", "search", "live", "rss", "cpu")}
    for index in range(25):
        marker = f"CBB-SAFE-BENCH-{index:03}"
        record = dict(summary=marker, event_type="demo.marker", severity=2)
        body = dict(case_id=login["case_id"], name="Synthetic test",
                    source_type="lab.fixture", format="jsonl", content=json.dumps(record) + "\n")
        cpu_before, _ = resources(server)
        start = time.perf_counter()
        routes = {"overview": "overview", "import": "imports",
                  "search": "evidence?q=" + marker, "live": "live/events?limit=100"}
        for name, path in routes.items():
            url = "/api/v1/" + path
            then = time.perf_counter()
            result = client.post(url, json=body) if name == "import" else client.get(url)
            result.raise_for_status()
            samples[name].append(1000 * (time.perf_counter() - then))
            if name == "import" and result.json()["preserved"] != 1:
                raise RuntimeError("Synthetic import did not seal")
            if name in ("search", "live") and marker not in result.text:
                raise RuntimeError(f"Missing synthetic marker in {name}")
        cpu, rss = resources(server)
        elapsed = time.perf_counter() - start
        samples["rss"].append(rss)
        samples["cpu"].append((cpu - cpu_before) * 100 / elapsed / psutil.cpu_count())
        time.sleep(.2)
    return {name: summarize(values) for name, values in samples.items()}


def benchmark(root, data):
    sys.path.insert(0, str(root))
    from scripts._isolated_runtime import clean_environment, isolated_settings
    from cbb.service import Service
    from cbb.cli import seed_demo
    service = Service(isolated_settings(data, workers=False))
    try:
        login = seed_demo(service)
    finally:
        service.db.engine.dispose()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    args = [sys.executable, "-m", "cbb.cli", "--data", str(data), "serve", "--port", str(port)]
    start = time.perf_counter()
    process = subprocess.Popen(args, cwd=root, env=dict(clean_environment(), CBB_PUBLIC_URL=base),
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        with httpx.Client(base_url=base, trust_env=False, timeout=15) as client:
            for _ in range(300):
                if process.poll() is not None:
                    raise RuntimeError("Test server exited during startup")
                try:
                    if client.get("/health/ready").is_success:
                        startup = round(time.perf_counter() - start, 2)
                        return {"startup": startup, **measure(client, psutil.Process(process.pid), login)}
                except httpx.ConnectError:
                    pass
                time.sleep(.1)
            raise TimeoutError("Test server readiness timeout")
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=15)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", nargs="?", type=Path, default=Path(__file__).resolve().parents[1])
    with tempfile.TemporaryDirectory(prefix="cbb-bench-") as temp:
        print(json.dumps(benchmark(parser.parse_args().checkout.resolve(), Path(temp) / "fixture")))
