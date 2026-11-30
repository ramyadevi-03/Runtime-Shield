from __future__ import annotations

import asyncio
from copy import deepcopy
from pathlib import Path

import pytest

from src.a2a.decision import DecisionStatus
from src.fraud_detection import FraudDetectionEngine
from src.gateway_enforcement import GatewayPolicyRiskPath
from src.gateway_route import (
    GatewayToolCall,
    GatewayToolRequestHandler,
    InMemoryGatewayRouteEventSink,
)


_AGENT = "spiffe://runtime-shield/workload/legacy-gateway-test"
_TOOLS = {"read_file", "write_file"}


class SyntheticGatewayPolicy:
    backend = "synthetic-gateway-test"

    def __init__(self, decisions=None, *, failure=False):
        self.decisions = list(decisions or [])
        self.failure = failure
        self.inputs = []

    def evaluate_policy(self, policy_input):
        self.inputs.append(deepcopy(policy_input))
        if self.failure:
            raise RuntimeError("synthetic evaluator failure")
        if self.decisions:
            return dict(self.decisions.pop(0))
        return {
            "allow": True,
            "reason": "Synthetic Gateway policy allow.",
            "risk_delta": 0,
            "redact_output": False,
            "quarantine": False,
            "rule_id": "legacy-gateway-allow",
            "policy_backend": self.backend,
        }


def _decision(*, allow=True, risk_delta=0, rule_id="legacy-gateway-allow"):
    return {
        "allow": allow,
        "reason": "Synthetic Gateway decision.",
        "risk_delta": risk_delta,
        "redact_output": False,
        "quarantine": False,
        "rule_id": rule_id,
        "policy_backend": "synthetic-gateway-test",
    }


def _call(
    *,
    request_id="legacy-request-1",
    tool_name="read_file",
    tool_args=None,
):
    args = tool_args or {"path": "secure-experiment-zone/synthetic.txt"}
    return GatewayToolCall(
        request_id=request_id,
        user_id="synthetic-gateway-user",
        user_role="user",
        agent_id=_AGENT,
        tool_name=tool_name,
        tool_args=args,
        policy_input={
            "user": {
                "id": "synthetic-gateway-user",
                "sub": "synthetic-gateway-user",
                "role": "user",
                "scopes": ["filesystem:read", "filesystem:write"],
            },
            "workload": {"spiffe_id": _AGENT, "id": _AGENT},
            "agent": {"id": _AGENT, "risk_score": 0},
            "mcp": {
                "server": "synthetic-filesystem",
                "tool": tool_name,
                "action": "call",
            },
            "resource": {"path": args.get("path", "")},
            "request": {
                "contains_pii": False,
                "prompt_injection_detected": False,
                "original_args": args,
            },
        },
        trace_id="a" * 32,
    )


def _handler(
    policy: SyntheticGatewayPolicy | None = None,
    *,
    audit=None,
    telemetry=None,
):
    engine = FraudDetectionEngine(start_decay_thread=False)
    policy = policy or SyntheticGatewayPolicy()
    path = GatewayPolicyRiskPath(policy, engine)
    handler = GatewayToolRequestHandler(
        path,
        tool_is_registered=lambda name: name in _TOOLS,
        audit_sink=audit,
        telemetry_sink=telemetry,
    )
    return handler, path, engine, policy


def _authorize_as_bridge(handler, path, call):
    policy_decision = path.evaluate_policy(
        user_id=call.user_id,
        user_role=call.user_role,
        tool_name=call.tool_name,
        policy_input=call.policy_input,
    )
    return handler.authorize(call, policy_decision=policy_decision)


def test_bridge_uses_the_injected_route_authorizer_and_reauthorizer():
    bridge_source = (
        Path(__file__).resolve().parents[1] / "bridge.py"
    ).read_text(encoding="utf-8")
    assert "gateway_tool_handler.authorize(" in bridge_source
    assert "gateway_tool_handler.reauthorize_after_approval(" in bridge_source


def test_normal_gateway_allow_uses_bridge_authorization_callable():
    handler, path, _, policy = _handler()
    call = _call()
    authorization = _authorize_as_bridge(handler, path, call)

    assert authorization.status is DecisionStatus.ALLOW
    assert authorization.risk_result is not None
    assert authorization.risk_result.decision["allow"] is True
    assert len(policy.inputs) == 1


def test_normal_gateway_policy_deny_never_reaches_mock_executor():
    handler, _, _, _ = _handler(
        SyntheticGatewayPolicy([_decision(allow=False, rule_id="legacy-deny")])
    )
    dispatched = []

    async def execute(call):
        dispatched.append(call.request_id)
        return True

    outcome = asyncio.run(handler.handle(_call(), execute=execute))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "runtime_policy_denied"
    assert outcome.execution_attempted is False
    assert dispatched == []


def test_unknown_tool_and_invalid_context_fail_before_policy_or_execution():
    handler, _, _, policy = _handler()
    dispatched = []

    async def execute(call):
        dispatched.append(call.request_id)
        return True

    unknown = asyncio.run(
        handler.handle(_call(tool_name="unknown_tool"), execute=execute)
    )
    call = _call()
    invalid_context = dict(call.policy_input)
    invalid_context["user"] = {
        **call.policy_input["user"],
        "id": "different-user",
    }
    invalid = asyncio.run(
        handler.handle(
            GatewayToolCall(
                request_id="legacy-invalid",
                user_id=call.user_id,
                user_role=call.user_role,
                agent_id=call.agent_id,
                tool_name=call.tool_name,
                tool_args=call.tool_args,
                policy_input=invalid_context,
            ),
            execute=execute,
        )
    )

    assert unknown.reason_code == "gateway_tool_unavailable"
    assert invalid.reason_code == "gateway_request_context_mismatch"
    assert policy.inputs == []
    assert dispatched == []


def test_policy_evaluator_failure_fails_closed():
    handler, _, _, _ = _handler(SyntheticGatewayPolicy(failure=True))
    dispatched = []

    async def execute(call):
        dispatched.append(call.request_id)
        return True

    outcome = asyncio.run(handler.handle(_call(), execute=execute))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.execution_attempted is False
    assert dispatched == []


def test_high_risk_approval_rechecks_policy_before_mock_dispatch():
    policy = SyntheticGatewayPolicy()
    handler, _, _, _ = _handler(policy)
    call = _call(
        tool_name="write_file",
        tool_args={
            "path": "secure-experiment-zone/synthetic.txt",
            "content": "synthetic-only",
        },
    )
    dispatched = []
    approvals = []

    async def approve(request, authorization):
        approvals.append((request.request_id, authorization.status))
        return True

    async def execute(request):
        dispatched.append(request.request_id)
        return True

    outcome = asyncio.run(
        handler.handle(call, approve=approve, execute=execute)
    )

    assert outcome.status is DecisionStatus.ALLOW
    assert outcome.reason_code == "gateway_execution_succeeded"
    assert len(policy.inputs) == 2
    assert approvals == [("legacy-request-1", DecisionStatus.HITL_REQUIRED)]
    assert dispatched == ["legacy-request-1"]


def test_approval_rejection_and_changed_policy_prevent_dispatch():
    rejected_handler, _, _, _ = _handler(SyntheticGatewayPolicy())
    dispatched = []

    async def reject(_call, _authorization):
        return False

    async def execute(call):
        dispatched.append(call.request_id)
        return True

    rejected = asyncio.run(
        rejected_handler.handle(
            _call(tool_name="write_file"),
            approve=reject,
            execute=execute,
        )
    )
    assert rejected.reason_code == "gateway_approval_rejected"

    changed_handler, _, _, changed_policy = _handler(
        SyntheticGatewayPolicy(
            [
                _decision(risk_delta=10, rule_id="before-approval"),
                _decision(risk_delta=10, rule_id="after-approval"),
            ]
        )
    )
    changed = asyncio.run(
        changed_handler.handle(
            _call(tool_name="write_file"),
            approve=lambda *_: asyncio.sleep(0, result=True),
            execute=execute,
        )
    )

    assert changed.status is DecisionStatus.DENY
    assert changed.reason_code == "gateway_reauthorization_changed"
    assert len(changed_policy.inputs) == 2
    assert dispatched == []


@pytest.mark.parametrize("tamper", ["arguments", "permissions"])
def test_approval_cannot_change_arguments_or_permissions(tamper):
    handler, _, _, _ = _handler(SyntheticGatewayPolicy())
    call = _call(tool_name="write_file")
    dispatched = []

    async def approve(request, _authorization):
        if tamper == "arguments":
            request.tool_args["path"] = "outside/target.txt"
        else:
            request.policy_input["user"]["scopes"].append("filesystem:admin")
        return True

    async def execute(request):
        dispatched.append(request.request_id)
        return True

    outcome = asyncio.run(
        handler.handle(call, approve=approve, execute=execute)
    )

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "gateway_approval_context_changed"
    assert dispatched == []


def test_risk_escalation_after_approval_blocks_gateway_execution():
    handler, _, engine, _ = _handler(SyntheticGatewayPolicy())
    call = _call(tool_name="write_file")
    dispatched = []

    async def approve(_request, _authorization):
        with engine.lock:
            engine.agent_risk_scores[_AGENT] = engine.RISK_THRESHOLD
        return True

    async def execute(request):
        dispatched.append(request.request_id)
        return True

    outcome = asyncio.run(
        handler.handle(call, approve=approve, execute=execute)
    )

    assert outcome.status is DecisionStatus.DENY
    assert outcome.execution_attempted is False
    assert dispatched == []


def test_execution_failure_is_unknown_and_request_cannot_be_replayed():
    handler, _, _, _ = _handler()

    async def fail(_call):
        raise RuntimeError("synthetic executor failure")

    first = asyncio.run(handler.handle(_call(), execute=fail))
    second = asyncio.run(handler.handle(_call(), execute=fail))

    assert first.reason_code == "gateway_execution_outcome_unknown"
    assert first.execution_attempted is True
    assert first.execution_succeeded is None
    assert second.reason_code == "gateway_replay_detected"
    assert second.execution_attempted is False


def test_redacted_audit_and_telemetry_are_correlated():
    audit = InMemoryGatewayRouteEventSink()
    telemetry = InMemoryGatewayRouteEventSink()
    handler, _, _, _ = _handler(audit=audit, telemetry=telemetry)
    call = _call(
        tool_args={
            "path": "secure-experiment-zone/private.txt",
            "content": "never retained in audit",
        }
    )

    async def execute(_call):
        return True

    outcome = asyncio.run(handler.handle(call, execute=execute))

    assert outcome.status is DecisionStatus.ALLOW
    assert audit.events
    assert [event["request_id"] for event in audit.events] == [
        event["request_id"] for event in telemetry.events
    ]
    assert {event["trace_id"] for event in audit.events} == {
        event["trace_id"] for event in telemetry.events
    }
    assert all(
        "content" not in repr(event) and "synthetic-gateway-user" not in repr(event)
        for event in audit.events
    )


def test_concurrent_duplicate_gateway_dispatches_execute_once():
    handler, _, _, _ = _handler()
    dispatched = []

    async def execute(call):
        await asyncio.sleep(0.01)
        dispatched.append(call.request_id)
        return True

    async def run():
        return await asyncio.gather(
            handler.handle(_call(), execute=execute),
            handler.handle(_call(), execute=execute),
        )

    outcomes = asyncio.run(run())
    assert sum(outcome.status is DecisionStatus.ALLOW for outcome in outcomes) == 1
    assert sum(
        outcome.reason_code == "gateway_replay_detected" for outcome in outcomes
    ) == 1
    assert dispatched == ["legacy-request-1"]
