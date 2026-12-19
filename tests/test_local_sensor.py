import json
import os
import secrets
import time

import pytest
from sqlalchemy import select

from cbb import db as D
from cbb.cli import exclusive
from cbb.config import Settings
from cbb.crypto import sha, uid
from cbb.local_sensor import local_sensor, paired_config, start_sensor
from cbb.service import Service


@pytest.fixture
def enrolled(tmp_path):
    root = tmp_path / "external lab"
    service = Service(Settings(data=root / "data", workers=False, database_url=""))
    token = secrets.token_hex(24)
    with service.db.tx() as c:
        c.execute(D.enrollments.insert().values(id=uid(), token_hash=sha(token.encode()),
                  name="test", os="Windows", expires=time.time()+60, used=False))
    path = root / "sensor-agent-data" / "agent.json"
    path.parent.mkdir()
    config = dict(service.enroll(token), data=str(path.parent), server="http://127.0.0.1:8765", enable_events=False)
    path.write_text(json.dumps(config))
    yield service, path
    service.db.engine.dispose()


def test_pairing(enrolled):
    service, path = enrolled
    data = service.settings.data
    assert paired_config(data, 8765) == path
    assert paired_config(data, 8766) is None
    assert paired_config(data, 8765, "wrong-key") is None
    with exclusive(path.parent):
        assert start_sensor(data, 8765) is None
    with service.db.tx() as c:
        c.execute(D.collectors.update().values(state="REVOKED"))
    assert paired_config(data, 8765) is None


@pytest.mark.skipif(os.name != "nt", reason="Native Windows startup")
def test_sensor_heartbeat(enrolled, free_tcp_port):
    import threading
    import uvicorn
    from cbb.api import create_app
    service, path = enrolled
    port = free_tcp_port
    config = json.loads(path.read_text())
    config["server"] = f"http://127.0.0.1:{port}"
    path.write_text(json.dumps(config))
    settings = service.settings
    server = uvicorn.Server(uvicorn.Config(create_app(settings), host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    try:
        with local_sensor(settings, "127.0.0.1", port):
            thread.start()
            for _ in range(100):
                with service.db.read() as c:
                    if c.execute(select(D.collectors.c.last_heartbeat)).scalar():
                        break
                time.sleep(.2)
            else:
                pytest.fail("No sensor heartbeat")
            assert start_sensor(settings.data, port) is None
        with exclusive(path.parent):
            assert not list(path.parent.glob("stop-*"))
    finally:
        server.should_exit = True
        thread.join(8)
