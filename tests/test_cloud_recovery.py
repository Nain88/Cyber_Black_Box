"""An interrupted upload must be read back before a retry can register the object."""
from pathlib import Path

import pytest
from sqlalchemy import select

from cbb import cloud, db as D
from cbb.service import DomainError
from test_core import ingest, service


@pytest.mark.parametrize("corrupted", [False, True])
def test_resume_after_transfer_before_inventory_commit(service, monkeypatch, corrupted):
    cloud.save_policy(service, cloud.MegaPolicy(enabled=True, expire_logs=True), "test")
    ingest(service)
    remote, transfers = {}, []

    def command(verb, *args, **kwargs):
        if verb == "put":
            source = Path(args[0])
            destination = args[1].rstrip("/") + "/" + source.name
            remote[destination] = source.read_bytes()
            transfers.append(destination)
            if source.suffix == ".jsonl" and transfers.count(destination) == 1:
                raise TimeoutError("connection ended after upload")
        if verb == "ls":
            path = args[-1]
            if path not in remote:
                raise DomainError("MEGA_NOT_FOUND", "No node", 404)
            return f"---- 1 {len(remote[path])} 03Dec2026 11:41:33 H:LPBQ1T7B {Path(path).name}"
        if verb == "get":
            (Path(args[1]) / Path(args[0]).name).write_bytes(remote[args[0]])
        return ""

    monkeypatch.setattr(cloud, "mega_command", command)
    payload = {"actor_id": "test"}
    with pytest.raises(TimeoutError):
        cloud.replicate_mega(service, payload)
    segment, = [p for p in transfers if p.endswith(".jsonl")]
    if corrupted:
        remote[segment] = b"changed"
        with pytest.raises(DomainError) as caught:
            cloud.replicate_mega(service, payload)
        assert caught.value.code == "REMOTE_HASH_MISMATCH"
    else:
        cloud.replicate_mega(service, payload)
    assert transfers.count(segment) == 1
    with service.db.read() as c:
        state = c.scalar(select(D.cloud_objects.c.state).where(D.cloud_objects.c.remote_path == segment))
        assert state == (None if corrupted else "VERIFIED")
