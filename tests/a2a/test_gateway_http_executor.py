from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import threading
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest

from src.a2a.approval import ApprovalAction, ApprovalStatus
from src.a2a.decision import DecisionStatus
from src.a2a.development_flow import (
    DEVELOPMENT_APPROVER_CREDENTIAL,
    DEVELOPMENT_CREDENTIAL,
    build_development_flow,
    build_synthetic_delegation,
)
from src.a2a.gateway_adapter import (
    GatewayPolicyRiskDecision,
    GatewayToolEnforcement,
)
from src.a2a.gateway_http import (
    GatewayHttpToolExecutor,
    VerifiedGatewayCredential,
)
from src.a2a.gateway_request_handler import (
    A2AGatewayPolicyRiskEvaluator,
    create_a2a_gateway_app,
)
from src.a2a.persistent_development import PersistentDevelopmentState
from src.a2a.policy import PolicyResult
from src.a2a.tool_mapping import A2AToolMapping, ConstrainedToolRequest
from src.gateway_enforcement import GatewayPolicyRiskResult


_FIXTURE_TOKEN = "header.payload.signature"
_TEST_CERTIFICATE = (
    "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----"
)
_TRACE_ID = "0123456789abcdef0123456789abcdef"
_ISSUER = "https://keycloak.test/realms/runtime-shield"
_AUDIENCE = "runtime-shield-gateway"
_TARGET_AGENT = "spiffe://runtime-shield/a2a-case-summarizer"
_TOOL_NAME = "sandbox.read_repository"
_TOOL_ARGUMENTS = {"repository": "runtime-shield/demo"}


class _ServerState:
    def __init__(self) -> None:
        self.status_code = 200
        self.response_override: dict | None = None
        self.close_connection = False
        self.requests: list[dict] = []


@pytest.fixture
def gateway_http_server():
    state = _ServerState()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            request_body = json.loads(self.rfile.read(length))
            state.requests.append(
                {
                    "path": self.path,
                    "body": request_body,
                    "trace_id": self.headers.get("X-Trace-ID"),
                    "spiffe_id": self.headers.get("X-SPIFFE-ID"),
                    "auth_present": self.headers.get("Authorization")
                    == f"Bearer {_FIXTURE_TOKEN}",
                    "certificate_present": bool(self.headers.get("X-SPIFFE-CERT")),
                }
            )
            if state.close_connection:
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.connection.close()
                return
            response_body = state.response_override or {
                "jsonrpc": "2.0",
                "id": request_body.get("id"),
                "result": {
                    "content": [
                        {"type": "text", "text": "isolated HTTP fixture result"}
                    ]
                },
            }
            encoded = json.dumps(response_body).encode("utf-8")
            self.send_response(state.status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, _format: str, *args) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class _CredentialProvider:
    def __init__(self, credential: VerifiedGatewayCredential | None) -> None:
        self.credential = credential
        self.requests: list[ConstrainedToolRequest] = []

    async def get_verified_credential(
        self, request: ConstrainedToolRequest
    ) -> VerifiedGatewayCredential | None:
        self.requests.append(request)
        return self.credential


class _ToolRegistry:
    def is_registered(self, tool_name: str) -> bool:
        return tool_name == _TOOL_NAME


class _FixedPolicy:
    def __init__(self, status: DecisionStatus = DecisionStatus.ALLOW) -> None:
        self.status = status

    async def evaluate(
        self, request: ConstrainedToolRequest
    ) -> GatewayPolicyRiskDecision:
        return GatewayPolicyRiskDecision(
            status=self.status,
            reason_code=f"gateway_test_{self.status.value.casefold()}",
            policy_id="gateway_test_policy",
            effective_permissions=request.required_scopes,
            risk_classification=(
                "high" if self.status is DecisionStatus.HITL_REQUIRED else "low"
            ),
        )


class _RecordingGatewayPath:
    def __init__(self) -> None:
        self.risk_agent_id = None
        self.authorization = None

    def current_risk_score(self, agent_id):
        self.risk_agent_id = agent_id
        return 0

    def authorize(self, **kwargs):
        self.authorization = kwargs
        policy = {
            "allow": True,
            "reason": "allow",
            "risk_delta": 0,
            "redact_output": False,
            "quarantine": False,
            "rule_id": "gateway_test_policy",
            "policy_backend": "opa",
        }
        return GatewayPolicyRiskResult(
            policy_decision=policy,
            decision=policy,
            final_action="allow",
            final_reason="allow",
            final_severity="low",
            fraud_blocked=False,
            requires_hitl=False,
        )


class _HitlGatewayPath(_RecordingGatewayPath):
    def authorize(self, **kwargs):
        self.authorization = kwargs
        policy = {
            "allow": True,
            "reason": "allow",
            "risk_delta": 0,
            "redact_output": False,
            "quarantine": False,
            "rule_id": "gateway_test_policy",
            "policy_backend": "opa",
        }
        return GatewayPolicyRiskResult(
            policy_decision=policy,
            decision=policy,
            final_action="allow",
            final_reason="allow",
            final_severity="low",
            fraud_blocked=False,
            requires_hitl=True,
        )


class _AllowA2APolicy:
    def evaluate(self, _policy_input) -> PolicyResult:
        return PolicyResult(
            DecisionStatus.ALLOW,
            "a2a_test_allowed",
            "a2a_test_policy",
        )


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _mapping(scenario) -> A2AToolMapping:
    return A2AToolMapping(
        action=scenario["action"],
        target_agent_id=scenario["target_agent_id"],
        resource=scenario["resource"],
        tool_name=_TOOL_NAME,
        required_scopes=frozenset(scenario["scopes"]),
        arguments=_TOOL_ARGUMENTS,
        synthetic=False,
    )


def _scenario_request(scenario, now, mapping) -> ConstrainedToolRequest:
    return replace(
        _request(now),
        request_id=str(uuid4()),
        grant_id=str(uuid4()),
        initiating_user_id=scenario["user_id"],
        source_agent_id=scenario["source_agent_id"],
        workload_identity=(
            "spiffe://runtime-shield/workload/"
            + scenario["source_agent_id"].rsplit("/", 1)[-1]
        ),
        target_agent_id=mapping.target_agent_id,
        delegated_scopes=frozenset(scenario["caller_scopes"]),
        required_scopes=mapping.required_scopes,
        audience=scenario["audience"],
        action=mapping.action,
        resource=mapping.resource,
        expires_at=now + timedelta(minutes=2),
    )


def _request(now: datetime | None = None) -> ConstrainedToolRequest:
    current = now or _now()
    return ConstrainedToolRequest(
        request_id=str(uuid4()),
        grant_id=str(uuid4()),
        initiating_user_id="test-user-001",
        source_agent_id="spiffe://runtime-shield/a2a-requestor",
        workload_identity="spiffe://runtime-shield/workload/a2a-requestor",
        target_agent_id=_TARGET_AGENT,
        delegated_scopes=frozenset({"repository:read"}),
        required_scopes=frozenset({"repository:read"}),
        audience="runtime-shield-a2a",
        action="repository.read",
        resource="repository/runtime-shield/demo",
        tool_name=_TOOL_NAME,
        arguments=_TOOL_ARGUMENTS,
        expires_at=current + timedelta(minutes=2),
        trace_id=_TRACE_ID,
    )


def _credential(
    request: ConstrainedToolRequest,
    *,
    subject: str | None = None,
    audiences: frozenset[str] = frozenset({_AUDIENCE}),
) -> VerifiedGatewayCredential:
    current = request.expires_at - timedelta(minutes=2)
    workload_id = (
        "spiffe://runtime-shield/workload/"
        + request.target_agent_id.rsplit("/", 1)[-1]
    )
    return VerifiedGatewayCredential(
        bearer_token=_FIXTURE_TOKEN,
        issuer=_ISSUER,
        audiences=audiences,
        subject=request.initiating_user_id if subject is None else subject,
        workload_id=workload_id,
        workload_svid_id=request.target_agent_id,
        workload_svid_pem=_TEST_CERTIFICATE,
        expires_at=current + timedelta(minutes=2),
        verified_at=current - timedelta(seconds=1),
        verification_method="keycloak_jwt+spiffe_svid",
    )


def _executor(
    base_url,
    request,
    *,
    provider=None,
    credential=None,
    missing_credentials=False,
    clock=None,
):
    credential_provider = (
        None
        if missing_credentials
        else provider
        if provider is not None
        else _CredentialProvider(
            credential if credential is not None else _credential(request)
        )
    )
    return GatewayHttpToolExecutor(
        base_url=base_url,
        credential_provider=credential_provider,
        mappings=(
            A2AToolMapping(
                action=request.action,
                target_agent_id=request.target_agent_id,
                resource=request.resource,
                tool_name=request.tool_name,
                required_scopes=request.required_scopes,
                arguments=request.arguments,
                synthetic=False,
            ),
        ),
        expected_issuer=_ISSUER,
        expected_audience=_AUDIENCE,
        clock=clock,
    )


def _boundary(executor, status=DecisionStatus.ALLOW, *, state=None):
    return GatewayToolEnforcement(
        _FixedPolicy(status),
        _ToolRegistry(),
        executor,
        execution_state_store=state,
    )


def test_forwards_exact_allowlisted_tool_over_http(gateway_http_server):
    base_url, server_state = gateway_http_server
    request = _request()
    executor = _executor(base_url, request)

    assert asyncio.run(executor.execute(request)) is True
    assert len(server_state.requests) == 1
    forwarded = server_state.requests[0]
    assert forwarded["path"] == "/v1/tool/execute"
    assert forwarded["body"] == {
        "jsonrpc": "2.0",
        "id": request.request_id,
        "method": "tools/call",
        "params": {"name": _TOOL_NAME, "arguments": _TOOL_ARGUMENTS},
    }
    assert forwarded["trace_id"] == request.trace_id
    assert forwarded["spiffe_id"] == _TARGET_AGENT
    assert forwarded["auth_present"] is True
    assert forwarded["certificate_present"] is True


def test_real_tool_gateway_policy_uses_target_workload_identity():
    request = _request()
    gateway_path = _RecordingGatewayPath()
    evaluator = A2AGatewayPolicyRiskEvaluator(
        gateway_path,
        allowed_tool_names={_TOOL_NAME},
    )

    decision = asyncio.run(evaluator.evaluate(request))
    expected_target_workload = (
        "spiffe://runtime-shield/a2a-case-summarizer"
    )
    assert decision.status is DecisionStatus.ALLOW
    assert gateway_path.risk_agent_id == expected_target_workload
    assert gateway_path.authorization["agent_id"] == expected_target_workload
    assert (
        gateway_path.authorization["policy_input"]["workload"]["spiffe_id"]
        == expected_target_workload
    )


def test_approved_gateway_hitl_satisfies_unchanged_fresh_hitl():
    request = _request()
    evaluator = A2AGatewayPolicyRiskEvaluator(
        _HitlGatewayPath(),
        allowed_tool_names={_TOOL_NAME},
    )

    pending = asyncio.run(evaluator.evaluate(request))
    approval_record = SimpleNamespace(
        status=ApprovalStatus.APPROVED,
        context=SimpleNamespace(
            phase="tool_boundary",
            request_id=request.request_id,
            grant_id=request.grant_id,
        ),
        approval_id="gateway-approval-test",
    )
    evaluator.authorize_approval(request, approval_record)

    reauthorized = asyncio.run(evaluator.evaluate(request))

    assert pending.status is DecisionStatus.HITL_REQUIRED
    assert reauthorized.status is DecisionStatus.ALLOW
    assert reauthorized.reason_code == "gateway_approval_reauthorized"


def test_missing_credentials_fail_closed_before_http(gateway_http_server):
    base_url, server_state = gateway_http_server
    request = _request()
    executor = _executor(base_url, request, missing_credentials=True)

    result = asyncio.run(_boundary(executor).enforce(request))
    assert result.decision.status is DecisionStatus.DENY
    assert result.decision.reason_code == "gateway_credentials_unavailable"
    assert result.execution_attempted is False
    assert server_state.requests == []


@pytest.mark.parametrize(
    ("status_code", "reason"),
    [
        (401, "gateway_authentication_failed"),
        (403, "gateway_policy_denied"),
    ],
)
def test_gateway_authentication_and_policy_rejections_are_not_success(
    gateway_http_server, status_code, reason
):
    base_url, server_state = gateway_http_server
    server_state.status_code = status_code
    request = _request()

    result = asyncio.run(_boundary(_executor(base_url, request)).enforce(request))
    assert result.decision.status is DecisionStatus.DENY
    assert result.decision.reason_code == reason
    assert result.execution_attempted is False
    assert result.execution_succeeded is None
    assert len(server_state.requests) == 1


def test_json_rpc_tool_error_is_not_reported_as_success(gateway_http_server):
    base_url, server_state = gateway_http_server
    request = _request()
    server_state.response_override = {
        "jsonrpc": "2.0",
        "id": request.request_id,
        "result": {
            "content": [{"type": "text", "text": "sandbox operation failed"}],
            "isError": True,
        },
    }

    result = asyncio.run(
        _boundary(_executor(base_url, request)).enforce(request)
    )
    assert result.execution_attempted is True
    assert result.execution_succeeded is False


def test_gateway_policy_deny_stops_before_http(gateway_http_server):
    base_url, server_state = gateway_http_server
    request = _request()

    result = asyncio.run(
        _boundary(
            _executor(base_url, request),
            status=DecisionStatus.DENY,
        ).enforce(request)
    )
    assert result.decision.status is DecisionStatus.DENY
    assert result.execution_attempted is False
    assert server_state.requests == []


@pytest.mark.parametrize(
    "credential_changes",
    [
        {"issuer": "https://other-issuer.test"},
        {"audiences": frozenset({"other-gateway"})},
        {"expires_at": _now() - timedelta(seconds=1)},
        {
            "workload_id": "spiffe://runtime-shield/workload/other-agent",
            "workload_svid_id": "spiffe://runtime-shield/other-agent",
        },
    ],
)
def test_invalid_gateway_identity_context_is_rejected(
    gateway_http_server, credential_changes
):
    base_url, server_state = gateway_http_server
    request = _request()
    credential = replace(_credential(request), **credential_changes)
    result = asyncio.run(
        _boundary(
            _executor(base_url, request, credential=credential)
        ).enforce(request)
    )

    assert result.decision.status is DecisionStatus.DENY
    assert result.execution_attempted is False
    assert server_state.requests == []


def test_identity_and_argument_binding_errors_do_not_dispatch(gateway_http_server):
    base_url, server_state = gateway_http_server
    request = _request()
    bad_credential = _credential(request, subject="different-user")
    executor = _executor(base_url, request, credential=bad_credential)
    identity_result = asyncio.run(_boundary(executor).enforce(request))

    tampered_request = replace(
        request,
        request_id=str(uuid4()),
        grant_id=str(uuid4()),
        arguments={"repository": "attacker/private"},
    )
    tampered_result = asyncio.run(
        _boundary(_executor(base_url, request)).enforce(tampered_request)
    )
    assert identity_result.decision.status is DecisionStatus.DENY
    assert identity_result.execution_attempted is False
    assert tampered_result.decision.status is DecisionStatus.DENY
    assert tampered_result.execution_attempted is False
    assert server_state.requests == []


def test_gateway_hitl_denial_never_reaches_http(
    scenarios, test_now, gateway_http_server
):
    scenario = scenarios["scenario_a_allow"]
    base_url, server_state = gateway_http_server
    mapping = _mapping(scenario)
    request = _scenario_request(scenario, test_now, mapping)
    executor = _executor(base_url, request, clock=lambda: test_now)
    flow = build_development_flow(
        scenario,
        test_now,
        _AllowA2APolicy(),
        gateway_evaluator=_FixedPolicy(DecisionStatus.HITL_REQUIRED),
        tool_mappings=(mapping,),
        tool_executor=executor,
        trace_id=_TRACE_ID,
    )
    app = create_a2a_gateway_app(
        flow.adapter, flow.approval_workflow, enabled=True
    )
    payload = build_synthetic_delegation(
        scenario,
        test_now,
        request_id=str(uuid4()),
        grant_id=str(uuid4()),
    )
    payload["issued_at"] = payload["issued_at"].isoformat()
    payload["expires_at"] = payload["expires_at"].isoformat()

    async def exercise():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://a2a-gateway.test",
        ) as client:
            headers = {"Authorization": f"Bearer {DEVELOPMENT_CREDENTIAL}"}
            pending = await client.post(
                "/a2a/execute", headers=headers, json=payload
            )
            approval_id = pending.json()["approval_id"]
            denied = await client.post(
                f"/a2a/approvals/{approval_id}/decision",
                headers={
                    "Authorization": f"Bearer {DEVELOPMENT_APPROVER_CREDENTIAL}"
                },
                json={"action": ApprovalAction.DENY.value},
            )
            resumed = await client.post(
                f"/a2a/approvals/{approval_id}/resume",
                headers=headers,
                json=payload,
            )
            return pending, denied, resumed

    pending, denied, resumed = asyncio.run(exercise())
    assert pending.status_code == 202
    assert denied.status_code == 200
    assert resumed.status_code == 403
    assert server_state.requests == []


def test_authorized_a2a_request_executes_through_injected_gateway_http(
    scenarios, test_now, gateway_http_server
):
    scenario = scenarios["scenario_a_allow"]
    base_url, server_state = gateway_http_server
    mapping = _mapping(scenario)
    request = _scenario_request(scenario, test_now, mapping)
    executor = _executor(base_url, request, clock=lambda: test_now)
    flow = build_development_flow(
        scenario,
        test_now,
        _AllowA2APolicy(),
        gateway_evaluator=_FixedPolicy(DecisionStatus.ALLOW),
        tool_mappings=(mapping,),
        tool_executor=executor,
        trace_id=_TRACE_ID,
    )
    app = create_a2a_gateway_app(
        flow.adapter, flow.approval_workflow, enabled=True
    )
    payload = build_synthetic_delegation(
        scenario,
        test_now,
        request_id=str(uuid4()),
        grant_id=str(uuid4()),
    )
    payload["issued_at"] = payload["issued_at"].isoformat()
    payload["expires_at"] = payload["expires_at"].isoformat()

    async def send():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://a2a-gateway.test",
        ) as client:
            return await client.post(
                "/a2a/execute",
                headers={"Authorization": f"Bearer {DEVELOPMENT_CREDENTIAL}"},
                json=payload,
            )

    response = asyncio.run(send())
    assert response.status_code == 200
    assert response.json()["execution_succeeded"] is True
    assert len(server_state.requests) == 1
    assert server_state.requests[0]["body"]["params"] == {
        "name": _TOOL_NAME,
        "arguments": _TOOL_ARGUMENTS,
    }


def test_unconfirmed_gateway_http_result_is_denied_to_a2a_caller(
    scenarios, test_now, gateway_http_server, tmp_path
):
    scenario = scenarios["scenario_a_allow"]
    base_url, server_state = gateway_http_server
    server_state.close_connection = True
    mapping = _mapping(scenario)
    request = _scenario_request(scenario, test_now, mapping)
    executor = _executor(base_url, request, clock=lambda: test_now)
    state = PersistentDevelopmentState(
        tmp_path / "gateway-http-a2a-unknown.sqlite3"
    )
    flow = build_development_flow(
        scenario,
        test_now,
        _AllowA2APolicy(),
        gateway_evaluator=_FixedPolicy(DecisionStatus.ALLOW),
        tool_mappings=(mapping,),
        tool_executor=executor,
        trace_id=_TRACE_ID,
        persistent_state=state,
    )
    app = create_a2a_gateway_app(
        flow.adapter, flow.approval_workflow, enabled=True
    )
    payload = build_synthetic_delegation(
        scenario,
        test_now,
        request_id=str(uuid4()),
        grant_id=str(uuid4()),
    )
    payload["issued_at"] = payload["issued_at"].isoformat()
    payload["expires_at"] = payload["expires_at"].isoformat()

    async def send():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://a2a-gateway.test",
        ) as client:
            return await client.post(
                "/a2a/execute",
                headers={"Authorization": f"Bearer {DEVELOPMENT_CREDENTIAL}"},
                json=payload,
            )

    response = asyncio.run(send())
    assert response.status_code == 403
    assert response.json()["decision"] == DecisionStatus.DENY.value
    assert response.json()["reason_code"] == "tool_execution_unknown"
    assert response.json()["execution_succeeded"] is None
    assert len(server_state.requests) == 1


def test_replay_after_new_boundary_instance_is_blocked(
    gateway_http_server, tmp_path
):
    base_url, server_state = gateway_http_server
    request = _request()
    from src.a2a.persistent_development import PersistentDevelopmentState

    state = PersistentDevelopmentState(tmp_path / "gateway-http-replay.sqlite3")
    first = asyncio.run(
        _boundary(_executor(base_url, request), state=state).enforce(request)
    )
    second = asyncio.run(
        _boundary(_executor(base_url, request), state=state).enforce(request)
    )

    assert first.execution_succeeded is True
    assert second.decision.status is DecisionStatus.DENY
    assert second.decision.reason_code == "gateway_replay_detected"
    assert second.execution_attempted is False
    assert len(server_state.requests) == 1


def test_network_failure_is_unknown_and_non_retryable(
    gateway_http_server, tmp_path
):
    base_url, server_state = gateway_http_server
    server_state.close_connection = True
    request = _request()
    state = PersistentDevelopmentState(tmp_path / "gateway-http-unknown.sqlite3")
    first = asyncio.run(
        _boundary(_executor(base_url, request), state=state).enforce(request)
    )
    second = asyncio.run(
        _boundary(_executor(base_url, request), state=state).enforce(request)
    )

    assert first.decision.status is DecisionStatus.ALLOW
    assert first.execution_attempted is True
    assert first.execution_succeeded is None
    assert second.decision.reason_code == "gateway_replay_detected"
    assert second.execution_attempted is False
    assert len(server_state.requests) == 1


def test_invalid_gateway_response_is_not_reported_as_success(
    gateway_http_server, tmp_path
):
    base_url, server_state = gateway_http_server
    request = _request()
    server_state.response_override = {
        "jsonrpc": "2.0",
        "id": "not-the-request-id",
        "result": {"content": [{"type": "text", "text": "fixture"}]},
    }
    state = PersistentDevelopmentState(tmp_path / "gateway-http-response.sqlite3")
    boundary = _boundary(_executor(base_url, request), state=state)

    first = asyncio.run(boundary.enforce(request))
    second = asyncio.run(
        _boundary(_executor(base_url, request), state=state).enforce(request)
    )
    assert first.decision.status is DecisionStatus.ALLOW
    assert first.execution_attempted is True
    assert first.execution_succeeded is None
    assert second.decision.status is DecisionStatus.DENY
    assert second.decision.reason_code == "gateway_replay_detected"
    assert len(server_state.requests) == 1
