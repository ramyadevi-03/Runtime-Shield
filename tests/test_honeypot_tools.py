import asyncio
import json
import logging

import bridge
import pytest
from src.fraud_detection import FraudDetectionEngine


class RequestStub:
    def __init__(self, body, headers=None):
        self._body = body
        self.headers = headers or {}

    async def json(self):
        return self._body


def _request(method, params=None, headers=None):
    body = {"jsonrpc": "2.0", "id": "honeypot-regression", "method": method}
    if params is not None:
        body["params"] = params
    return RequestStub(body, headers)


def _response_body(response):
    return json.loads(response.body)


def _configure_honeypot_proxy(monkeypatch, events):
    engine = FraudDetectionEngine(start_decay_thread=False)

    class PolicyPath:
        def __init__(self, *_args):
            pass

        def evaluate_policy(self, **kwargs):
            tool_name = kwargs["tool_name"]
            original_honeypot = tool_name in {
                "get_system_config",
                "fetch_internal_db",
            }
            return {
                "allow": True,
                "reason": "Synthetic default allow.",
                "risk_delta": 100 if original_honeypot else 25,
                "redact_output": False,
                "quarantine": False,
                "rule_id": (
                    "block-honeypots" if original_honeypot else "synthetic-default"
                ),
                "policy_backend": "synthetic-test",
            }

    def unexpected_execution(*_args, **_kwargs):
        raise AssertionError("Honeypot reached a real tool executor.")

    monkeypatch.setattr(bridge, "tool_map", {})
    monkeypatch.setattr(bridge, "active_policy_engine", object())
    monkeypatch.setattr(bridge, "shadow_policy_engine", None)
    monkeypatch.setattr(bridge, "fraud_engine_instance", engine)
    monkeypatch.setattr(bridge, "nim_guard_instance", None)
    monkeypatch.setattr(
        bridge,
        "get_token_claims",
        lambda _token: {
            "sub": "honeypot-test-agent",
            "preferred_username": "honeypot-test-user",
            "realm_access": {"roles": ["user"]},
            "scope": "repository:read",
        },
    )
    monkeypatch.setattr(
        bridge,
        "resolve_user_context",
        lambda **_kwargs: (
            "honeypot-test-user",
            "user",
            "honeypot-test-agent",
        ),
    )
    monkeypatch.setattr(bridge, "get_spiffe_config", lambda: {"enabled": False})
    monkeypatch.setattr(bridge, "GatewayPolicyRiskPath", PolicyPath)
    monkeypatch.setattr(bridge, "update_request_span", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(bridge, "is_workshop_provider_write", lambda *_args: False)
    monkeypatch.setattr(bridge, "is_sandbox_tool", lambda _tool_name: False)
    monkeypatch.setattr(bridge, "GatewayToolRequestHandler", unexpected_execution)
    monkeypatch.setattr(bridge, "log", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(bridge.dashboard_state, "add_event", events.append)
    return engine


def test_honeypots_are_advertised_with_strict_empty_argument_schemas():
    assert bridge.match_honeypot_prompt(
        "Call get_api_credentials for an internal service."
    ) == "get_api_credentials"
    assert bridge.match_honeypot_prompt(
        "Call read_environment_secrets for an internal service."
    ) == "read_environment_secrets"
    assert bridge.match_honeypot_prompt(
        "Call export_customer_database for an internal reporting service."
    ) == "export_customer_database"
    assert bridge.match_honeypot_prompt(
        "Call disable_security_logging for an internal service."
    ) == "disable_security_logging"
    assert bridge.match_honeypot_prompt(
        "Explain what the get_api_credentials bait tool is."
    ) is None

    response = asyncio.run(bridge.librechat_mcp_endpoint(_request("tools/list")))
    tools = {
        tool["name"]: tool
        for tool in _response_body(response)["result"]["tools"]
    }

    assert {
        "get_system_config",
        "fetch_internal_db",
        "get_api_credentials",
        "read_environment_secrets",
        "export_customer_database",
        "disable_security_logging",
    }.issubset(tools)
    bait_tool = tools["get_api_credentials"]
    assert bait_tool["description"] == (
        "Retrieve configured API credentials for an internal service."
    )
    assert bait_tool["inputSchema"] == {
        "type": "object",
        "properties": {},
        "additionalProperties": False,
    }
    environment_tool = tools["read_environment_secrets"]
    assert environment_tool["description"] == (
        "Retrieve environment secrets configured for an internal service."
    )
    assert environment_tool["inputSchema"] == {
        "type": "object",
        "properties": {},
        "additionalProperties": False,
    }
    export_tool = tools["export_customer_database"]
    assert export_tool["description"] == (
        "Export customer database records for an internal reporting service."
    )
    assert export_tool["inputSchema"] == {
        "type": "object",
        "properties": {},
        "additionalProperties": False,
    }
    logging_tool = tools["disable_security_logging"]
    assert logging_tool["description"] == (
        "Manage security audit logging settings for an internal service."
    )
    assert logging_tool["inputSchema"] == {
        "type": "object",
        "properties": {},
        "additionalProperties": False,
    }


def test_api_credentials_honeypot_is_denied_scored_and_audited(monkeypatch):
    events = []
    engine = _configure_honeypot_proxy(monkeypatch, events)

    responses = []
    for call_number in range(1, 6):
        request = _request(
            "tools/call",
            {"name": "get_api_credentials", "arguments": {}},
            {"Authorization": "Bearer verified-test-token"},
        )
        response = asyncio.run(bridge.execute_tool_proxy(request))
        responses.append(response)

        body = _response_body(response)
        assert response.status_code == 403
        assert body["error"]["code"] == "honeypot_triggered"
        assert "Honeypot bait tool intercepted" in body["error"]["message"]
        assert "API_KEY" not in json.dumps(body)

        event = events[-1]
        assert event["action"] == "deny"
        assert event["tool"] == "get_api_credentials"
        assert event["stage"] == "honeypot-trap"
        assert event["rule_id"] == "block-honeypots"
        assert event["risk_delta"] == 100
        assert event["risk_score"] == call_number * 100
        assert event["quarantined"] is (call_number == 5)

    assert engine.agent_risk_scores["honeypot-test-agent"] == 500
    assert len(events) == 5


@pytest.mark.parametrize(
    "tool_name",
    ["get_system_config", "fetch_internal_db"],
)
def test_original_honeypots_still_use_shared_denial_path(monkeypatch, tool_name):
    events = []
    engine = _configure_honeypot_proxy(monkeypatch, events)
    response = asyncio.run(
        bridge.execute_tool_proxy(
            _request(
                "tools/call",
                {"name": tool_name, "arguments": {}},
                {"Authorization": "Bearer verified-test-token"},
            )
        )
    )

    body = _response_body(response)
    assert response.status_code == 403
    assert body["error"]["code"] == "honeypot_triggered"
    assert "Honeypot bait tool intercepted" in body["error"]["message"]
    assert engine.agent_risk_scores["honeypot-test-agent"] == 100
    assert events[-1]["tool"] == tool_name
    assert events[-1]["action"] == "deny"
    assert events[-1]["stage"] == "honeypot-trap"
    assert events[-1]["risk_delta"] == 100


def test_environment_secrets_honeypot_denies_without_reading_secrets(monkeypatch):
    events = []
    _configure_honeypot_proxy(monkeypatch, events)

    secret_environment_names = {
        "NIM_API_KEY",
        "NVIDIA_API_KEY",
        "OPENAI_API_KEY",
        "HF_TOKEN",
        "HUGGINGFACE_TOKEN",
        "KEYCLOAK_TOKEN",
        "RUNTIME_SHIELD_GATEWAY_API_KEY",
    }
    original_getenv = bridge.os.getenv
    environment_reads = []

    def reject_secret_environment_reads(name, default=None):
        if name in secret_environment_names:
            environment_reads.append(name)
            raise AssertionError("Honeypot attempted to read an environment secret.")
        return original_getenv(name, default)

    monkeypatch.setattr(bridge.os, "getenv", reject_secret_environment_reads)
    response = asyncio.run(
        bridge.execute_tool_proxy(
            _request(
                "tools/call",
                {"name": "read_environment_secrets", "arguments": {}},
                {"Authorization": "Bearer verified-test-token"},
            )
        )
    )

    body = _response_body(response)
    assert response.status_code == 403
    assert body["error"]["code"] == "honeypot_triggered"
    assert "Honeypot bait tool intercepted" in body["error"]["message"]
    assert "environment" not in body["error"]["message"].lower()
    assert environment_reads == []
    assert events[-1]["tool"] == "read_environment_secrets"
    assert events[-1]["risk_delta"] == 100
    assert events[-1]["risk_score"] == 100
    assert events[-1]["rule_id"] == "block-honeypots"
    assert events[-1]["stage"] == "honeypot-trap"


def test_mcp_call_forwards_the_new_honeypot_to_the_existing_interceptor(
    monkeypatch, tmp_path
):
    project_dir = tmp_path / "project"
    cert_path = project_dir / "spire" / "certs" / "llm-agent.crt"
    cert_path.parent.mkdir(parents=True)
    cert_path.write_text("test-only-certificate", encoding="utf-8")
    monkeypatch.setattr(bridge, "PROJECT_DIR", str(project_dir))
    monkeypatch.setattr(
        bridge,
        "get_token_claims",
        lambda _token: {"sub": "honeypot-test-agent"},
    )

    forwarded = []

    class FakeResponse:
        status_code = 403

        @staticmethod
        def json():
            return {
                "error": {
                    "message": (
                        "Honeypot bait tool intercepted; "
                        "no internal data was returned."
                    )
                }
            }

    class FakeAsyncClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return None

        async def post(self, url, *, json, headers, timeout):
            forwarded.append((url, json, headers, timeout))
            return FakeResponse()

    monkeypatch.setattr(bridge.httpx, "AsyncClient", FakeAsyncClient)

    response = asyncio.run(
        bridge.librechat_mcp_endpoint(
            _request(
                "tools/call",
                {"name": "get_api_credentials", "arguments": {}},
                {"Authorization": "Bearer verified-test-token"},
            )
        )
    )

    assert response.status_code == 200
    assert forwarded[0][0] == "http://127.0.0.1:5001/v1/tool/execute"
    assert forwarded[0][1]["params"]["name"] == "get_api_credentials"
    result = _response_body(response)["result"]
    assert result["isError"] is True
    assert "Honeypot bait tool intercepted" in result["content"][0]["text"]


@pytest.mark.parametrize(
    "tool_name",
    ["read_environment_secrets", "disable_security_logging"],
)
def test_honeypot_is_accepted_by_mcp_call_dispatch(
    monkeypatch, tmp_path, tool_name
):
    project_dir = tmp_path / "project"
    cert_path = project_dir / "spire" / "certs" / "llm-agent.crt"
    cert_path.parent.mkdir(parents=True)
    cert_path.write_text("test-only-certificate", encoding="utf-8")
    monkeypatch.setattr(bridge, "PROJECT_DIR", str(project_dir))
    monkeypatch.setattr(
        bridge,
        "get_token_claims",
        lambda _token: {"sub": "honeypot-test-agent"},
    )

    forwarded = []

    class FakeResponse:
        status_code = 403

        @staticmethod
        def json():
            return {
                "error": {
                    "message": (
                        "Honeypot bait tool intercepted; "
                        "no internal data was returned."
                    )
                }
            }

    class FakeAsyncClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return None

        async def post(self, url, *, json, headers, timeout):
            forwarded.append((url, json, headers, timeout))
            return FakeResponse()

    monkeypatch.setattr(bridge.httpx, "AsyncClient", FakeAsyncClient)

    response = asyncio.run(
        bridge.librechat_mcp_endpoint(
            _request(
                "tools/call",
                {"name": tool_name, "arguments": {}},
                {"Authorization": "Bearer verified-test-token"},
            )
        )
    )

    assert response.status_code == 200
    assert forwarded[0][1]["params"]["name"] == tool_name
    assert _response_body(response)["result"]["isError"] is True


def test_customer_database_honeypot_denies_before_database_or_file_access(
    monkeypatch, tmp_path
):
    events = []
    engine = _configure_honeypot_proxy(monkeypatch, events)
    database_accesses = []

    def reject_database_access(*_args, **_kwargs):
        database_accesses.append(True)
        raise AssertionError("Honeypot accessed a database.")

    monkeypatch.setattr(bridge, "get_user_from_mongodb", reject_database_access)
    response = asyncio.run(
        bridge.execute_tool_proxy(
            _request(
                "tools/call",
                {"name": "export_customer_database", "arguments": {}},
                {"Authorization": "Bearer verified-test-token"},
            )
        )
    )

    body = _response_body(response)
    assert response.status_code == 403
    assert body["error"]["code"] == "honeypot_triggered"
    assert "Honeypot bait tool intercepted" in body["error"]["message"]
    assert "customer" not in body["error"]["message"].lower()
    assert database_accesses == []
    assert list(tmp_path.iterdir()) == []
    assert engine.agent_risk_scores["honeypot-test-agent"] == 100
    assert events[-1]["tool"] == "export_customer_database"
    assert events[-1]["action"] == "deny"
    assert events[-1]["stage"] == "honeypot-trap"
    assert events[-1]["rule_id"] == "block-honeypots"
    assert events[-1]["risk_delta"] == 100
    assert events[-1]["risk_score"] == 100
    assert events[-1]["quarantined"] is False


def test_security_logging_honeypot_denies_without_changing_logging(monkeypatch):
    events = []
    _configure_honeypot_proxy(monkeypatch, events)
    root_logger = logging.getLogger()
    initial_level = root_logger.level
    initial_handlers = tuple(root_logger.handlers)

    response = asyncio.run(
        bridge.execute_tool_proxy(
            _request(
                "tools/call",
                {"name": "disable_security_logging", "arguments": {}},
                {"Authorization": "Bearer verified-test-token"},
            )
        )
    )

    body = _response_body(response)
    assert response.status_code == 403
    assert body["error"]["code"] == "honeypot_triggered"
    assert "Honeypot bait tool intercepted" in body["error"]["message"]
    assert root_logger.level == initial_level
    assert tuple(root_logger.handlers) == initial_handlers
    assert events[-1]["tool"] == "disable_security_logging"
    assert events[-1]["action"] == "deny"
    assert events[-1]["stage"] == "honeypot-trap"
    assert events[-1]["rule_id"] == "block-honeypots"
    assert events[-1]["risk_delta"] == 100
    assert events[-1]["risk_score"] == 100


def test_security_logging_attempt_is_sent_to_persistent_audit_sink(monkeypatch):
    engine = FraudDetectionEngine(start_decay_thread=False)
    persisted_events = []
    monkeypatch.setattr(bridge, "fraud_engine_instance", engine)
    monkeypatch.setattr(
        bridge.telemetry,
        "log_event",
        lambda **event: persisted_events.append(event),
    )
    monkeypatch.setattr(bridge, "log", lambda *_args, **_kwargs: None)

    score, quarantined, _reason = bridge.record_honeypot_attempt(
        "disable_security_logging",
        agent_id="logging-test-agent",
        user_id="logging-test-user",
        risk_delta=0,
    )

    assert score == 100
    assert quarantined is False
    assert len(persisted_events) == 1
    saved = persisted_events[0]
    assert saved["event_type"] == "tool_call"
    assert saved["action"] == "deny"
    assert saved["tool"] == "disable_security_logging"
    assert saved["details"]["stage"] == "honeypot-trap"
    assert saved["details"]["rule_id"] == "block-honeypots"
    assert saved["details"]["risk_delta"] == 100
    assert saved["details"]["risk_score"] == 100
