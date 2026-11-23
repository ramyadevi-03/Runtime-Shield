import asyncio
import json
import queue
import sys
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from mcp_firewall.dashboard import app as dashboard_module
from src.provider_runtime import (
    ProviderProcessManager,
    ProviderStartupError,
    initialize_mcp_provider,
)


class FakeProcess:
    def __init__(self):
        self.stdin = SimpleNamespace(write=lambda _data: None, flush=lambda: None)
        self.stdout = SimpleNamespace(readline=lambda: "")
        self.stderr = SimpleNamespace(readline=lambda: "")
        self.terminated = False

    def is_alive(self):
        return not self.terminated

    def poll(self):
        return 1 if self.terminated else None

    def terminate(self):
        self.terminated = True


class FakeThread:
    instances = []

    def __init__(self, target, args, daemon):
        self.target = target
        self.args = args
        self.daemon = daemon
        self.started = False
        self.instances.append(self)

    def start(self):
        self.started = True


class InteractiveStdout:
    def __init__(self):
        self.responses = queue.Queue()

    def readline(self):
        return self.responses.get(timeout=1)


class InteractiveStdin:
    def __init__(self, stdout):
        self.stdout = stdout
        self.writes = []

    def write(self, data):
        self.writes.append(data)
        request = json.loads(data)
        if request.get("method") == "initialize":
            response = {
                "jsonrpc": "2.0",
                "id": request["id"],
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mock-provider", "version": "1"},
                },
            }
            self.stdout.responses.put(json.dumps(response) + "\n")
        elif request.get("method") == "tools/list":
            response = {
                "jsonrpc": "2.0",
                "id": request["id"],
                "result": {"tools": []},
            }
            self.stdout.responses.put(json.dumps(response) + "\n")

    def flush(self):
        pass


def _manager(processes, candidate, initializer):
    FakeThread.instances = []
    return ProviderProcessManager(
        processes=processes,
        launcher=lambda *_args, **_kwargs: candidate,
        output_relay=lambda *_args: None,
        stderr_relay=lambda *_args: None,
        initializer=initializer,
        thread_factory=FakeThread,
    )


def test_provider_start_initializes_attaches_relays_then_registers():
    candidate = FakeProcess()
    processes = {}
    events = []
    manager = _manager(
        processes,
        candidate,
        lambda _process: events.append("initialized") or {"serverInfo": {"name": "mock"}},
    )

    def on_registered():
        events.append("registered")
        assert processes == {}
        assert all(thread.started for thread in FakeThread.instances)

    result = manager.start(
        "filesystem-provider",
        ["node", "provider.js"],
        ".",
        {},
        [".\\secure-experiment-zone"],
        on_registered=on_registered,
    )

    assert result is candidate
    assert events == ["initialized", "registered"]
    assert processes["filesystem-provider"] is candidate
    assert len(FakeThread.instances) == 2
    assert all(thread.started for thread in FakeThread.instances)
    assert {thread.target for thread in FakeThread.instances} == {
        manager.output_relay,
        manager.stderr_relay,
    }


def test_provider_initialization_failure_removes_and_terminates_provider():
    previous = FakeProcess()
    candidate = FakeProcess()
    processes = {"filesystem-provider": previous}
    manager = _manager(
        processes,
        candidate,
        lambda _process: (_ for _ in ()).throw(
            ProviderStartupError("MCP initialize returned an invalid response")
        ),
    )
    registered = []

    with pytest.raises(ProviderStartupError, match="MCP initialize"):
        manager.start(
            "filesystem-provider",
            ["node", "provider.js"],
            ".",
            {},
            [".\\secure-experiment-zone"],
            on_registered=lambda: registered.append(True),
        )

    assert "filesystem-provider" not in processes
    assert previous.terminated
    assert candidate.terminated
    assert registered == []
    assert FakeThread.instances == []


def test_provider_launch_failure_removes_existing_provider():
    previous = FakeProcess()
    processes = {"filesystem-provider": previous}
    manager = ProviderProcessManager(
        processes=processes,
        launcher=lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError()),
        output_relay=lambda *_args: None,
        stderr_relay=lambda *_args: None,
        thread_factory=FakeThread,
    )

    with pytest.raises(ProviderStartupError, match="RuntimeError"):
        manager.start(
            "filesystem-provider",
            ["node", "provider.js"],
            ".",
            {},
            [".\\secure-experiment-zone"],
        )

    assert "filesystem-provider" not in processes
    assert previous.terminated


def test_initialize_mcp_provider_requires_initialize_and_tools_list():
    stdout = InteractiveStdout()
    process = FakeProcess()
    process.stdout = stdout
    process.stdin = InteractiveStdin(stdout)

    result = initialize_mcp_provider(process, timeout=1)

    assert result["serverInfo"]["name"] == "mock-provider"
    methods = [json.loads(data).get("method") for data in process.stdin.writes]
    assert methods == ["initialize", "notifications/initialized", "tools/list"]


def test_dashboard_registration_returns_503_when_provider_start_fails(monkeypatch):
    def fail_registration(_payload):
        raise ProviderStartupError("MCP initialization timed out")

    monkeypatch.setitem(
        sys.modules,
        "bridge",
        SimpleNamespace(register_stdio_mcp_provider=fail_registration),
    )

    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(
            dashboard_module.add_registry(
                {
                    "provider_name": "filesystem-provider",
                    "transport": "stdio",
                    "command": "node",
                    "args": ["provider.js"],
                }
            )
        )

    assert exc_info.value.status_code == 503
    assert exc_info.value.detail == "MCP initialization timed out"


def test_dashboard_registration_returns_success_after_bridge_startup(monkeypatch):
    seen_payloads = []

    def register_provider(payload):
        seen_payloads.append(payload)
        return payload["mcp_id"]

    monkeypatch.setitem(
        sys.modules,
        "bridge",
        SimpleNamespace(register_stdio_mcp_provider=register_provider),
    )
    payload = {
        "mcp_id": "filesystem-provider-id",
        "provider_name": "filesystem-provider",
        "transport": "stdio",
        "command": "node",
        "args": ["provider.js"],
    }

    response = asyncio.run(dashboard_module.add_registry(payload))

    assert response == {"status": "ok", "mcp_id": "filesystem-provider-id"}
    assert seen_payloads == [payload]
