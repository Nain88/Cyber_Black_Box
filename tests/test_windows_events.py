import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from cbb.agent import Agent


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Event Log API")
@pytest.mark.parametrize("channel", ["System", "Application"])
def test_native_poll_without_child_process(channel, monkeypatch):
    def unexpected_launch(*args, **kwargs):
        pytest.fail("Polling launched a child process")

    monkeypatch.setattr("subprocess.Popen", unexpected_launch)
    spool = Mock()
    spool.get.return_value = {}
    agent = SimpleNamespace(spool=spool)
    Agent.read_windows_channel(agent, channel)
    if not spool.enqueue.called:
        pytest.skip("Empty event log")
    assert spool.enqueue.call_count <= 100
    cursor = spool.enqueue.call_args.kwargs["cursor"]
    spool.get.return_value = cursor
    spool.enqueue.reset_mock()
    Agent.read_windows_channel(agent, channel)
    for call in spool.enqueue.call_args_list:
        assert int(call.kwargs["cursor"]["record_id"]) > int(cursor["record_id"])
