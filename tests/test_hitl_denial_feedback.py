import asyncio
import json

import pytest
from starlette.requests import Request

import bridge


DENIED_FEEDBACK = (
    "Access Denied: Your file write request was rejected by the administrator. "
    "No file was created."
)
GENERIC_FAILURE = (
    "The write_file tool did not complete successfully. Check its tool error; "
    "if Keycloak authorization expired, reconnect Runtime Shield HITL and retry."
)


def _write_tool_response(result_text, streaming=False):
    path = "secure-experiment-zone/hitl-feedback-test.txt"
    content = "HITL feedback regression payload"
    prompt = (
        f'Use write_file to create {path} with exactly this content: "{content}"'
    )
    body = {
        "model": "runtime-shield-test",
        "stream": streaming,
        "tools": [{
            "type": "function",
            "function": {"name": "write_file_mcp_runtime-shield-hitl"},
        }],
        "messages": [
            {"role": "user", "content": prompt},
            {
                "role": "assistant",
                "tool_calls": [{
                    "id": "write-file-call",
                    "type": "function",
                    "function": {
                        "name": "write_file_mcp_runtime-shield-hitl",
                        "arguments": json.dumps({"path": path, "content": content}),
                    },
                }],
            },
            {
                "role": "tool",
                "tool_call_id": "write-file-call",
                "content": result_text,
            },
        ],
    }
    async def get_feedback():
        response = await bridge.handle_mock_llm_response(
            body, "test-user", "user"
        )
        if not streaming:
            return json.loads(response.body)["choices"][0]["message"]["content"]

        content = []
        async for chunk in response.body_iterator:
            if isinstance(chunk, bytes):
                chunk = chunk.decode("utf-8")
            for frame in chunk.split("\n\n"):
                data_line = next(
                    (line[6:] for line in frame.splitlines() if line.startswith("data: ")),
                    None,
                )
                if not data_line or data_line == "[DONE]":
                    continue
                data = json.loads(data_line)
                content.append(
                    data["choices"][0]["delta"].get("content", "")
                )
        return "".join(content)

    return asyncio.run(get_feedback())


def test_approved_write_result_keeps_success_feedback():
    response = _write_tool_response(
        "File written successfully to /app/secure-experiment-zone/"
        "hitl-feedback-test.txt"
    )

    assert response == (
        "File written successfully to "
        "/app/secure-experiment-zone/hitl-feedback-test.txt."
    )


@pytest.mark.parametrize("streaming", [False, True])
def test_denied_write_result_shows_explicit_hitl_feedback(streaming):
    response = _write_tool_response(
        "Action denied by administrator approval.",
        streaming=streaming,
    )

    assert response == DENIED_FEEDBACK


def test_keycloak_failure_keeps_generic_write_feedback():
    response = _write_tool_response("Provider authorization failed.")

    assert response == GENERIC_FAILURE
    assert "Access Denied:" not in response


@pytest.mark.parametrize("existing_content", [None, "keep this file unchanged"])
def test_hitl_denial_does_not_dispatch_write_or_change_target(
    monkeypatch, tmp_path, existing_content
):
    target = tmp_path / "secure-experiment-zone" / "denied.txt"
    target.parent.mkdir()
    if existing_content is not None:
        target.write_text(existing_content, encoding="utf-8")

    write_calls = []
    verify_calls = []

    class PolicyEngine:
        def evaluate_policy(self, _policy_input):
            return {
                "allow": True,
                "reason": "allowed for test",
                "risk_delta": 0,
                "redact_output": False,
                "quarantine": False,
                "rule_id": "test-allow",
                "policy_backend": "test",
            }

    class FraudEngine:
        agent_risk_scores = {}

        def analyze(self, **_kwargs):
            return False, "allow", "allowed for test", "info"

    class JITManager:
        def exchange_token(self, *_args, **_kwargs):
            return "test-jit-token"

    async def verify_provider():
        verify_calls.append(True)
        return "test-provider-identity"

    async def write_file(_identity, _req_id, _path, content):
        write_calls.append(content)
        target.write_text(content, encoding="utf-8")
        return {
            "provider_container_id": "test-provider",
            "path": str(target),
            "sha256": "test-hash",
            "size_bytes": len(content),
        }

    monkeypatch.setenv("LOCAL_DEV_MODE", "true")
    monkeypatch.setenv("KEYCLOAK_TOKEN", "test-token")
    monkeypatch.setenv("RUNTIME_SHIELD_PROVIDER_BACKEND", "local")
    monkeypatch.setattr(bridge, "active_policy_engine", PolicyEngine())
    monkeypatch.setattr(bridge, "shadow_policy_engine", None)
    monkeypatch.setattr(bridge, "fraud_engine_instance", FraudEngine())
    monkeypatch.setattr(bridge, "nim_guard_instance", None)
    monkeypatch.setattr(bridge, "tool_map", {"write_file": "filesystem-provider"})
    monkeypatch.setattr(bridge, "scope_map", {"write_file": "write"})
    monkeypatch.setattr(bridge, "pending_approvals", {})
    monkeypatch.setattr(bridge, "get_spiffe_config", lambda: {"enabled": False})
    monkeypatch.setattr(
        bridge,
        "resolve_user_context",
        lambda **_kwargs: ("test-user", "user", "test-sub"),
    )
    monkeypatch.setattr(bridge, "is_sandbox_tool", lambda _tool_name: False)
    monkeypatch.setattr(
        bridge, "is_workshop_provider_write", lambda *_args, **_kwargs: True
    )
    monkeypatch.setattr(bridge, "update_request_span", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        bridge, "begin_operation_span", lambda *_args, **_kwargs: None
    )
    monkeypatch.setattr(
        bridge, "finish_operation_span", lambda *_args, **_kwargs: None
    )
    monkeypatch.setattr(bridge, "log", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(bridge.dashboard_state, "add_event", lambda *_args: None)
    monkeypatch.setattr(bridge, "jit_manager", JITManager())
    monkeypatch.setattr(
        bridge, "_verify_workshop_filesystem_provider", verify_provider
    )
    monkeypatch.setattr(bridge, "_execute_workshop_file_write", write_file)

    request_body = {
        "jsonrpc": "2.0",
        "id": "denied-write-call",
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": "secure-experiment-zone/denied.txt",
                "content": "must not be written",
            },
        },
    }

    async def receive():
        return {
            "type": "http.request",
            "body": json.dumps(request_body).encode("utf-8"),
            "more_body": False,
        }

    request = Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/v1/tool/execute",
            "raw_path": b"/v1/tool/execute",
            "query_string": b"",
            "headers": [],
            "client": ("test", 1234),
            "server": ("test", 80),
        },
        receive,
    )

    original_wait_for = asyncio.wait_for

    async def deny_pending_approval(awaitable, timeout):
        approval = next(iter(bridge.pending_approvals.values()))
        approval["decision"] = "deny"
        approval["status"] = "deny"
        approval["event"].set()
        return await original_wait_for(awaitable, timeout)

    async def run_request():
        monkeypatch.setattr(bridge.asyncio, "wait_for", deny_pending_approval)
        return await bridge.execute_tool_proxy(request)

    response = asyncio.run(run_request())
    response_body = json.loads(response.body)

    assert response.status_code == 403
    assert response_body["error"] == "Action denied by administrator approval."
    assert verify_calls == []
    assert write_calls == []
    assert target.exists() == (existing_content is not None)
    if existing_content is not None:
        assert target.read_text(encoding="utf-8") == existing_content
