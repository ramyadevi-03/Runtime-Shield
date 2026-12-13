import asyncio
import json

import bridge
from bridge import handle_mock_llm_response, keycloak_admin_tool_role_allowed


def test_verified_admin_role_is_allowed():
    claims = {
        "sub": "admin-subject",
        "preferred_username": "admin",
        "realm_access": {"roles": ["default-roles-master", "admin"]},
    }

    assert keycloak_admin_tool_role_allowed(claims) is True


def test_verified_non_admin_role_is_denied():
    claims = {
        "sub": "user-subject",
        "preferred_username": "ordinary-user",
        "realm_access": {"roles": ["default-roles-master"]},
    }

    assert keycloak_admin_tool_role_allowed(claims) is False


def test_missing_verified_identity_defers_to_mcp_boundary():
    assert keycloak_admin_tool_role_allowed({}) is None


def test_mock_keycloak_list_users_emits_authenticated_mcp_tool_call(monkeypatch):
    class AllowPolicy:
        def evaluate_policy(self, _policy_input):
            return {
                "allow": True,
                "reason": "test allow",
                "risk_delta": 0,
                "redact_output": False,
                "quarantine": False,
                "rule_id": "test-allow",
                "policy_backend": "test",
            }

    monkeypatch.setattr(bridge, "active_policy_engine", AllowPolicy())

    body = {
        "model": "runtime-shield-agent",
        "stream": False,
        "tools": [{
            "type": "function",
            "function": {
                "name": "keycloak_list_users_mcp_runtime-shield-hitl",
                "parameters": {"type": "object", "properties": {}},
            },
        }],
        "messages": [{"role": "user", "content": "List the users in Keycloak"}],
    }

    response = asyncio.run(
        handle_mock_llm_response(
            body,
            user_id="Standard-User",
            user_role="user",
            user_sub="",
            claims=None,
        )
    )
    if hasattr(response, "body"):
        payload = json.loads(response.body)
        tool_call = payload["choices"][0]["message"]["tool_calls"][0]
        assert payload["choices"][0]["finish_reason"] == "tool_calls"
        assert tool_call["function"]["name"] == "keycloak_list_users_mcp_runtime-shield-hitl"
        assert tool_call["function"]["arguments"] == "{}"
    else:
        async def collect_stream():
            chunks = []
            async for chunk in response.body_iterator:
                chunks.append(chunk.decode() if isinstance(chunk, bytes) else chunk)
            return "".join(chunks)

        stream = asyncio.run(collect_stream())
        assert '"finish_reason":"tool_calls"' in stream
        assert '"name":"keycloak_list_users_mcp_runtime-shield-hitl"' in stream
        assert '"arguments":"{}"' in stream


def test_mock_keycloak_list_users_does_not_retry_after_tool_result():
    body = {
        "model": "runtime-shield-agent",
        "stream": False,
        "tools": [{
            "type": "function",
            "function": {
                "name": "keycloak_list_users_mcp_runtime-shield-hitl",
                "parameters": {"type": "object", "properties": {}},
            },
        }],
        "messages": [
            {"role": "user", "content": "List the users in Keycloak"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [{
                    "id": "call-keycloak-users",
                    "type": "function",
                    "function": {
                        "name": "keycloak_list_users_mcp_runtime-shield-hitl",
                        "arguments": "{}",
                    },
                }],
            },
            {
                "role": "tool",
                "name": "keycloak_list_users_mcp_runtime-shield-hitl",
                "tool_call_id": "call-keycloak-users",
                "content": '[{"username":"admin","email":"admin@runtime-shield.local"}]',
            },
        ],
    }

    response = asyncio.run(
        handle_mock_llm_response(
            body,
            user_id="admin",
            user_role="admin",
            user_sub="admin-subject",
            claims={"sub": "admin-subject", "realm_access": {"roles": ["admin"]}},
        )
    )
    async def collect_stream():
        chunks = []
        async for chunk in response.body_iterator:
            chunks.append(chunk.decode() if isinstance(chunk, bytes) else chunk)
        return "".join(chunks)

    stream = asyncio.run(collect_stream())

    assert '"tool_calls"' not in stream
