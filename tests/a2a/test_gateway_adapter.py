from __future__ import annotations

import asyncio
from datetime import timedelta
import json

import pytest

from src.a2a.approval import (
    ApprovalAction,
    ApprovalStatus,
    FixtureApproverAuthenticator,
    InMemoryApprovalWorkflow,
    SimulatedApprover,
)
from src.a2a.decision import DecisionStatus
from src.a2a.enforcement import ToolBoundaryDecision, ToolBoundaryResult
from src.a2a.gateway_adapter import (
    GatewayPolicyRiskDecision,
    MockGatewayEnforcement,
)
from src.a2a.policy import PolicyResult
from src.a2a.telemetry import A2ATelemetryAdapter, InMemoryTelemetrySink
from src.a2a.tool_mapping import (
    A2AToolMapper,
    A2AToolMapping,
    AuthorizedDelegation,
)

from .conftest import make_request
from .test_enforcement import (
    TEST_TOKEN,
    FakeToolRegistry,
    FixedClock,
    build_adapter,
    invoke,
)


APPROVER_TOKEN = "synthetic-gateway-approver-token"
APPROVER_ID = "synthetic-gateway-approver"


class SequenceGatewayPolicyRisk:
    def __init__(self, decisions=(), *, error: Exception | None = None) -> None:
        self.decisions = list(decisions)
        self.error = error
        self.requests = []

    async def evaluate(self, request):
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        if not self.decisions:
            raise RuntimeError("no synthetic Gateway decision configured")
        if len(self.decisions) > 1:
            return self.decisions.pop(0)
        return self.decisions[0]


class RecordingSyntheticExecutor:
    def __init__(
        self,
        *,
        result: bool = True,
        error: Exception | None = None,
        delay: float = 0,
    ) -> None:
        self.result = result
        self.error = error
        self.delay = delay
        self.requests = []

    async def execute(self, request):
        self.requests.append(request)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error is not None:
            raise self.error
        return self.result


def gateway_decision(
    scenario,
    status: DecisionStatus = DecisionStatus.ALLOW,
    *,
    permissions=None,
    risk_delta: int = 0,
    risk_classification: str = "low",
    quarantine: bool = False,
    reason_code: str | None = None,
) -> GatewayPolicyRiskDecision:
    return GatewayPolicyRiskDecision(
        status=status,
        reason_code=reason_code or f"gateway_{status.value.lower()}",
        policy_id="mock-gateway-policy-risk-v1",
        effective_permissions=frozenset(
            scenario["scopes"] if permissions is None else permissions
        ),
        risk_delta=risk_delta,
        risk_classification=risk_classification,
        quarantine=quarantine,
    )


def build_gateway(
    scenario,
    now,
    decisions=(),
    *,
    error=None,
    executor=None,
    registry_tools=None,
    clock=None,
):
    tool_name = (
        "a2a.test.host_isolation_simulation"
        if scenario["action"] == "soc.host.isolate"
        else "a2a.test.case_summary"
    )
    policy_risk = SequenceGatewayPolicyRisk(decisions, error=error)
    synthetic_executor = executor or RecordingSyntheticExecutor()
    gateway = MockGatewayEnforcement(
        policy_risk,
        FakeToolRegistry(
            {tool_name} if registry_tools is None else registry_tools
        ),
        synthetic_executor,
        clock=clock or FixedClock(now),
    )
    return gateway, policy_risk, synthetic_executor


def build_approval_workflow(now, *, clock=None):
    approver = SimulatedApprover(
        APPROVER_ID,
        frozenset({"a2a:approve"}),
        now + timedelta(hours=1),
    )
    return InMemoryApprovalWorkflow(
        FixtureApproverAuthenticator({APPROVER_TOKEN: approver}),
        clock=clock or FixedClock(now),
    )


def approve(workflow, approval_id):
    record = asyncio.run(workflow.get(approval_id))
    return asyncio.run(
        workflow.decide(
            approval_id,
            APPROVER_TOKEN,
            ApprovalAction.APPROVE,
            approved_operation=record.operation,
        )
    )


def deny(workflow, approval_id):
    return asyncio.run(
        workflow.decide(approval_id, APPROVER_TOKEN, ApprovalAction.DENY)
    )


def test_a2a_and_gateway_allow_execute_only_fixed_synthetic_operation(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    gateway, policy_risk, executor = build_gateway(
        scenario, test_now, [gateway_decision(scenario)]
    )
    telemetry_sink = InMemoryTelemetrySink()
    telemetry = A2ATelemetryAdapter(
        telemetry_sink, clock=FixedClock(test_now)
    )
    adapter, audit = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        gateway,
        telemetry=telemetry,
    )

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.ALLOW
    assert outcome.execution_attempted is True
    assert outcome.execution_succeeded is True
    assert len(policy_risk.requests) == 1
    assert len(executor.requests) == 1
    request = executor.requests[0]
    assert request.action == scenario["action"]
    assert request.resource == scenario["resource"]
    assert request.delegated_scopes == frozenset(scenario["scopes"])
    assert request.tool_name == "a2a.test.case_summary"
    assert dict(request.arguments) == {"case_id": "LM-A2A-CASE-001"}
    event = audit.events[-1].to_dict()
    assert event["risk_delta"] == 0
    assert event["risk_classification"] == "low"
    assert event["quarantine"] is False
    telemetry_event = telemetry_sink.events[-1].to_dict()
    assert telemetry_event["risk_delta"] == 0
    assert telemetry_event["risk_classification"] == "low"
    assert telemetry_event["quarantine"] is False


def test_a2a_deny_stops_before_gateway_policy_or_execution(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_b_deny"]
    gateway, policy_risk, executor = build_gateway(
        scenario, test_now, [gateway_decision(scenario)]
    )
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, gateway)

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert policy_risk.requests == []
    assert executor.requests == []


def test_gateway_deny_overrides_a2a_allow(scenarios, test_now, opa_evaluator):
    scenario = scenarios["scenario_a_allow"]
    gateway, _, executor = build_gateway(
        scenario,
        test_now,
        [
            gateway_decision(
                scenario, DecisionStatus.DENY, reason_code="gateway_policy_denied"
            )
        ],
    )
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, gateway)

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "gateway_policy_denied"
    assert outcome.execution_attempted is False
    assert executor.requests == []


def test_gateway_must_retain_mapped_required_scopes(
    scenarios, test_now, opa_evaluator
):
    scenario = dict(scenarios["scenario_a_allow"])
    scenario["scopes"] = ["soc:case:read", "soc:case:write"]
    scenario["caller_scopes"] = list(scenario["scopes"])
    tool_name = "a2a.test.case_summary"
    mapper = A2AToolMapper(
        FakeToolRegistry({tool_name}),
        [
            A2AToolMapping(
                action=scenario["action"],
                target_agent_id=scenario["target_agent_id"],
                resource=scenario["resource"],
                tool_name=tool_name,
                required_scopes=frozenset({"soc:case:read"}),
                arguments={"case_id": "LM-A2A-CASE-001"},
                synthetic=True,
            )
        ],
        allow_synthetic=True,
    )
    gateway, policy_risk, executor = build_gateway(
        scenario,
        test_now,
        [
            gateway_decision(
                scenario,
                permissions={"soc:case:write"},
            )
        ],
    )
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        gateway,
        tool_mapper=mapper,
    )

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "gateway_required_permission_missing"
    assert len(policy_risk.requests) == 1
    assert policy_risk.requests[0].required_scopes == frozenset({"soc:case:read"})
    assert executor.requests == []


def test_gateway_hitl_is_a_separate_approval_and_reauthorizes(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    gateway, policy_risk, executor = build_gateway(
        scenario,
        test_now,
        [
            gateway_decision(scenario, DecisionStatus.HITL_REQUIRED),
            gateway_decision(scenario),
        ],
    )
    workflow = build_approval_workflow(test_now)
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        gateway,
        approval_workflow=workflow,
        clock=FixedClock(test_now),
    )
    payload = make_request(scenario, test_now)

    pending = invoke(adapter, payload)

    assert pending.status is DecisionStatus.HITL_REQUIRED
    assert pending.pending_context is not None
    assert pending.pending_context.phase == "tool_boundary"
    assert executor.requests == []
    assert len(policy_risk.requests) == 1
    assert asyncio.run(workflow.get(pending.approval_id)).status is ApprovalStatus.PENDING

    approve(workflow, pending.approval_id)
    resumed = asyncio.run(adapter.resume(TEST_TOKEN, payload, pending.approval_id))

    assert resumed.status is DecisionStatus.ALLOW
    assert resumed.execution_succeeded is True
    assert len(policy_risk.requests) == 2
    assert len(executor.requests) == 1
    assert asyncio.run(workflow.get(pending.approval_id)).status is ApprovalStatus.CONSUMED


def test_a2a_approval_does_not_satisfy_gateway_hitl(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_c_hitl"]
    gateway, _, executor = build_gateway(
        scenario,
        test_now,
        [gateway_decision(scenario, DecisionStatus.HITL_REQUIRED)],
    )
    workflow = build_approval_workflow(test_now)
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        gateway,
        approval_workflow=workflow,
        clock=FixedClock(test_now),
    )
    payload = make_request(scenario, test_now)
    a2a_pending = invoke(adapter, payload)
    assert a2a_pending.status is DecisionStatus.HITL_REQUIRED
    assert a2a_pending.pending_context.phase == "a2a"
    assert executor.requests == []

    approve(workflow, a2a_pending.approval_id)
    gateway_pending = asyncio.run(
        adapter.resume(TEST_TOKEN, payload, a2a_pending.approval_id)
    )

    assert gateway_pending.status is DecisionStatus.HITL_REQUIRED
    assert gateway_pending.approval_id != a2a_pending.approval_id
    assert gateway_pending.pending_context.phase == "tool_boundary"
    second_ticket = asyncio.run(workflow.get(gateway_pending.approval_id))
    assert second_ticket.status is ApprovalStatus.PENDING
    assert second_ticket.context.a2a_approval is not None
    assert executor.requests == []

    deny(workflow, gateway_pending.approval_id)
    denied = asyncio.run(
        adapter.resume(TEST_TOKEN, payload, gateway_pending.approval_id)
    )

    assert denied.status is DecisionStatus.DENY
    assert denied.reason_code == "approval_denied"
    assert executor.requests == []


def test_gateway_human_denial_never_executes(scenarios, test_now, opa_evaluator):
    scenario = scenarios["scenario_a_allow"]
    gateway, _, executor = build_gateway(
        scenario,
        test_now,
        [gateway_decision(scenario, DecisionStatus.HITL_REQUIRED)],
    )
    workflow = build_approval_workflow(test_now)
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        gateway,
        approval_workflow=workflow,
        clock=FixedClock(test_now),
    )
    payload = make_request(scenario, test_now)
    pending = invoke(adapter, payload)

    deny(workflow, pending.approval_id)
    outcome = asyncio.run(adapter.resume(TEST_TOKEN, payload, pending.approval_id))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "approval_denied"
    assert executor.requests == []


def test_high_risk_gateway_allow_requires_hitl(scenarios, test_now, opa_evaluator):
    scenario = scenarios["scenario_a_allow"]
    gateway, _, executor = build_gateway(
        scenario,
        test_now,
        [
            gateway_decision(scenario, risk_delta=10),
            gateway_decision(scenario),
        ],
    )
    workflow = build_approval_workflow(test_now)
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        gateway,
        approval_workflow=workflow,
        clock=FixedClock(test_now),
    )
    payload = make_request(scenario, test_now)
    pending = invoke(adapter, payload)

    assert pending.status is DecisionStatus.HITL_REQUIRED
    assert pending.reason_code == "gateway_risk_requires_hitl"
    assert executor.requests == []
    approve(workflow, pending.approval_id)
    resumed = asyncio.run(adapter.resume(TEST_TOKEN, payload, pending.approval_id))

    assert resumed.status is DecisionStatus.ALLOW
    assert len(executor.requests) == 1


def test_changed_gateway_policy_after_approval_blocks_execution(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    gateway, _, executor = build_gateway(
        scenario,
        test_now,
        [
            gateway_decision(scenario, DecisionStatus.HITL_REQUIRED),
            gateway_decision(
                scenario, DecisionStatus.DENY, reason_code="gateway_policy_changed"
            ),
        ],
    )
    workflow = build_approval_workflow(test_now)
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        gateway,
        approval_workflow=workflow,
        clock=FixedClock(test_now),
    )
    payload = make_request(scenario, test_now)
    pending = invoke(adapter, payload)
    approve(workflow, pending.approval_id)

    outcome = asyncio.run(adapter.resume(TEST_TOKEN, payload, pending.approval_id))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "gateway_policy_changed"
    assert executor.requests == []


def test_gateway_approval_does_not_skip_fresh_a2a_policy_evaluation(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]

    class ChangedA2APolicy:
        def __init__(self):
            self.calls = 0

        def evaluate(self, policy_input):
            self.calls += 1
            if self.calls == 1:
                return opa_evaluator.evaluate(policy_input)
            return PolicyResult(
                DecisionStatus.DENY,
                "a2a_policy_changed",
                "synthetic-a2a-policy-v2",
            )

    gateway, policy_risk, executor = build_gateway(
        scenario,
        test_now,
        [gateway_decision(scenario, DecisionStatus.HITL_REQUIRED)],
    )
    workflow = build_approval_workflow(test_now)
    adapter, _ = build_adapter(
        scenario,
        test_now,
        ChangedA2APolicy(),
        gateway,
        approval_workflow=workflow,
        clock=FixedClock(test_now),
    )
    payload = make_request(scenario, test_now)
    pending = invoke(adapter, payload)
    approve(workflow, pending.approval_id)

    resumed = asyncio.run(adapter.resume(TEST_TOKEN, payload, pending.approval_id))

    assert resumed.status is DecisionStatus.DENY
    assert resumed.reason_code == "approval_reauthorization_failed"
    assert len(policy_risk.requests) == 1
    assert executor.requests == []


def test_changed_gateway_risk_after_approval_blocks_execution(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    gateway, _, executor = build_gateway(
        scenario,
        test_now,
        [
            gateway_decision(scenario, DecisionStatus.HITL_REQUIRED),
            gateway_decision(scenario, risk_delta=10),
        ],
    )
    workflow = build_approval_workflow(test_now)
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        gateway,
        approval_workflow=workflow,
        clock=FixedClock(test_now),
    )
    payload = make_request(scenario, test_now)
    pending = invoke(adapter, payload)
    approve(workflow, pending.approval_id)

    changed = asyncio.run(adapter.resume(TEST_TOKEN, payload, pending.approval_id))

    assert changed.status is DecisionStatus.DENY
    assert changed.reason_code == "gateway_reauthorization_requires_hitl"
    assert changed.approval_id == pending.approval_id
    assert asyncio.run(workflow.get(pending.approval_id)).status is ApprovalStatus.CONSUMED
    assert executor.requests == []


def test_cleared_gateway_quarantine_after_approval_blocks_execution(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    gateway, policy_risk, executor = build_gateway(
        scenario,
        test_now,
        [
            gateway_decision(
                scenario, DecisionStatus.HITL_REQUIRED, quarantine=True
            ),
            gateway_decision(scenario, quarantine=False),
        ],
    )
    workflow = build_approval_workflow(test_now)
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        gateway,
        approval_workflow=workflow,
        clock=FixedClock(test_now),
    )
    payload = make_request(scenario, test_now)
    pending = invoke(adapter, payload)

    assert pending.status is DecisionStatus.HITL_REQUIRED
    assert executor.requests == []
    approve(workflow, pending.approval_id)

    outcome = asyncio.run(adapter.resume(TEST_TOKEN, payload, pending.approval_id))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "gateway_reauthorization_changed"
    assert len(policy_risk.requests) == 2
    assert executor.requests == []


def test_gateway_permission_expansion_is_blocked_before_execution(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    gateway, _, executor = build_gateway(
        scenario,
        test_now,
        [
            gateway_decision(
                scenario,
                permissions={"soc:case:read", "soc:case:write"},
            )
        ],
    )
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, gateway)

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.execution_attempted is False
    assert executor.requests == []


def test_policy_risk_failure_and_unknown_tool_fail_closed(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    gateway, _, executor = build_gateway(scenario, test_now, error=OSError("offline"))
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, gateway)

    evaluation_failure = invoke(adapter, make_request(scenario, test_now))

    assert evaluation_failure.status is DecisionStatus.DENY
    assert evaluation_failure.reason_code == "gateway_policy_evaluation_failed"
    assert executor.requests == []

    gateway, _, executor = build_gateway(
        scenario,
        test_now,
        [gateway_decision(scenario)],
        registry_tools=set(),
    )
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, gateway)
    unknown_tool = invoke(
        adapter,
        make_request(
            scenario,
            test_now,
            request_id="bd93ed3e-83ee-4b9e-9ef7-0c1a8e8ed84c",
            grant_id="3334bd35-44e1-4c0f-b544-a679c3a5296d",
        ),
    )

    assert unknown_tool.status is DecisionStatus.DENY
    assert unknown_tool.reason_code == "gateway_tool_unavailable"
    assert executor.requests == []


def test_request_cannot_supply_tool_or_approval_claims(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    gateway, policy_risk, executor = build_gateway(
        scenario, test_now, [gateway_decision(scenario)]
    )
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, gateway)
    payload = make_request(scenario, test_now)
    payload["tool_name"] = "unreviewed.tool"
    payload["arguments"] = {"case_id": "agent-selected-case"}
    payload["human_approved"] = True

    outcome = invoke(adapter, payload)

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "invalid_delegation_schema"
    assert policy_risk.requests == []
    assert executor.requests == []


def test_executor_exception_is_unknown_and_cannot_be_retried(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    executor = RecordingSyntheticExecutor(error=TimeoutError("synthetic timeout"))
    gateway, _, _ = build_gateway(
        scenario,
        test_now,
        [gateway_decision(scenario)],
        executor=executor,
    )
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, gateway)

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "tool_execution_unknown"
    assert outcome.execution_attempted is True
    assert outcome.execution_succeeded is None
    assert len(executor.requests) == 1
    replay = asyncio.run(gateway.enforce(executor.requests[0]))
    assert replay.decision.status is DecisionStatus.DENY
    assert replay.execution_attempted is False
    assert len(executor.requests) == 1


def test_unattempted_allow_is_not_reported_as_execution(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]

    class NoExecutionBoundary:
        async def enforce(self, request):
            decision = ToolBoundaryDecision(
                request_id=request.request_id,
                grant_id=request.grant_id,
                trace_id=request.trace_id,
                status=DecisionStatus.ALLOW,
                reason_code="gateway_allow",
                policy_id="mock_gateway_policy",
                authorized_user_id=request.initiating_user_id,
                authorized_agent_id=request.source_agent_id,
                authorized_workload_id=request.workload_identity,
                authorized_target_agent_id=request.target_agent_id,
                authorized_audience=request.audience,
                authorized_action=request.action,
                authorized_resource=request.resource,
                effective_permissions=request.delegated_scopes,
                risk_delta=0,
                risk_classification="low",
                quarantine=False,
                hitl_required=False,
            )
            return ToolBoundaryResult(decision, False)

    adapter, _ = build_adapter(
        scenario, test_now, opa_evaluator, NoExecutionBoundary()
    )

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "tool_execution_not_attempted"


def test_boundary_deduplicates_an_operation_after_dispatch(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    gateway, _, executor = build_gateway(
        scenario, test_now, [gateway_decision(scenario)]
    )
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, gateway)
    outcome = invoke(adapter, make_request(scenario, test_now))
    assert outcome.status is DecisionStatus.ALLOW

    replay = asyncio.run(gateway.enforce(executor.requests[0]))

    assert replay.decision.status is DecisionStatus.DENY
    assert replay.decision.reason_code == "gateway_replay_detected"
    assert replay.execution_attempted is False
    assert len(executor.requests) == 1


def test_simultaneous_identical_boundary_requests_dispatch_once(
    scenarios, test_now
):
    scenario = scenarios["scenario_a_allow"]
    tool_name = "a2a.test.case_summary"
    policy_risk = SequenceGatewayPolicyRisk([gateway_decision(scenario)])
    executor = RecordingSyntheticExecutor(delay=0.01)
    gateway = MockGatewayEnforcement(
        policy_risk,
        FakeToolRegistry({tool_name}),
        executor,
        clock=FixedClock(test_now),
    )
    request = A2AToolMapper(
        FakeToolRegistry({tool_name}),
        [
            A2AToolMapping(
                action=scenario["action"],
                target_agent_id=scenario["target_agent_id"],
                resource=scenario["resource"],
                tool_name=tool_name,
                required_scopes=frozenset(scenario["scopes"]),
                arguments={"case_id": "LM-A2A-CASE-001"},
                synthetic=True,
            )
        ],
        allow_synthetic=True,
    ).map(
        AuthorizedDelegation(
            request_id="4fe7bf27-4803-4f3d-b893-2970f3769291",
            grant_id="c70a0664-5680-47c7-a1ba-a0c9d4dbbf4b",
            initiating_user_id=scenario["user_id"],
            source_agent_id=scenario["source_agent_id"],
            workload_identity=(
                "spiffe://runtime-shield/workload/"
                + scenario["source_agent_id"].rsplit("/", 1)[-1]
            ),
            target_agent_id=scenario["target_agent_id"],
            delegated_scopes=frozenset(scenario["scopes"]),
            audience=scenario["audience"],
            action=scenario["action"],
            resource=scenario["resource"],
            expires_at=test_now + timedelta(minutes=2),
            trace_id="0123456789abcdef0123456789abcdef",
        )
    )

    async def concurrent_dispatch():
        return await asyncio.gather(
            gateway.enforce(request),
            gateway.enforce(request),
        )

    first, second = asyncio.run(concurrent_dispatch())

    assert sorted((first.decision.status.value, second.decision.status.value)) == [
        "ALLOW",
        "DENY",
    ]
    assert sum(result.execution_attempted for result in (first, second)) == 1
    assert len(executor.requests) == 1
    assert len(policy_risk.requests) == 1


def test_boundary_timeout_after_dispatch_is_not_retried(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    executor = RecordingSyntheticExecutor(delay=0.05)
    gateway, policy_risk, _ = build_gateway(
        scenario,
        test_now,
        [gateway_decision(scenario)],
        executor=executor,
    )
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        gateway,
        tool_timeout_seconds=0.001,
    )
    payload = make_request(scenario, test_now)

    async def timeout_then_replay():
        outcome = await adapter.enforce(TEST_TOKEN, payload)
        constrained_request = policy_risk.requests[0]
        replay = await gateway.enforce(constrained_request)
        return outcome, replay

    outcome, replay = asyncio.run(timeout_then_replay())

    assert outcome.status is DecisionStatus.DENY
    assert outcome.execution_attempted is None
    assert outcome.reason_code == "tool_enforcement_unavailable"
    assert replay.decision.reason_code == "gateway_replay_detected"
    assert replay.execution_attempted is False
    assert len(executor.requests) == 1


def test_gateway_approval_consumption_is_single_use_under_concurrency(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    gateway, _, executor = build_gateway(
        scenario,
        test_now,
        [
            gateway_decision(scenario, DecisionStatus.HITL_REQUIRED),
            gateway_decision(scenario),
        ],
    )
    workflow = build_approval_workflow(test_now)
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        gateway,
        approval_workflow=workflow,
        clock=FixedClock(test_now),
    )
    payload = make_request(scenario, test_now)
    pending = invoke(adapter, payload)
    approve(workflow, pending.approval_id)

    async def concurrent_resumes():
        return await asyncio.gather(
            adapter.resume(TEST_TOKEN, payload, pending.approval_id),
            adapter.resume(TEST_TOKEN, payload, pending.approval_id),
        )

    outcomes = asyncio.run(concurrent_resumes())

    assert sorted(item.status.value for item in outcomes) == ["ALLOW", "DENY"]
    assert len(executor.requests) == 1
    assert asyncio.run(workflow.get(pending.approval_id)).status is ApprovalStatus.CONSUMED


def test_consumed_approval_cannot_be_replayed_after_success(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    gateway, _, executor = build_gateway(
        scenario,
        test_now,
        [
            gateway_decision(scenario, DecisionStatus.HITL_REQUIRED),
            gateway_decision(scenario),
        ],
    )
    workflow = build_approval_workflow(test_now)
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        gateway,
        approval_workflow=workflow,
        clock=FixedClock(test_now),
    )
    payload = make_request(scenario, test_now)
    pending = invoke(adapter, payload)
    approve(workflow, pending.approval_id)

    first = asyncio.run(adapter.resume(TEST_TOKEN, payload, pending.approval_id))
    replay = asyncio.run(adapter.resume(TEST_TOKEN, payload, pending.approval_id))

    assert first.status is DecisionStatus.ALLOW
    assert replay.status is DecisionStatus.DENY
    assert replay.reason_code == "approval_consumed"
    assert len(executor.requests) == 1


def test_expired_gateway_approval_while_waiting_does_not_execute(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    clock = FixedClock(test_now)
    gateway, _, executor = build_gateway(
        scenario,
        test_now,
        [gateway_decision(scenario, DecisionStatus.HITL_REQUIRED)],
    )
    workflow = build_approval_workflow(test_now, clock=clock)
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        gateway,
        approval_workflow=workflow,
        clock=clock,
    )
    payload = make_request(scenario, test_now)
    pending = invoke(adapter, payload)
    clock.now = test_now + timedelta(minutes=3)

    resumed = asyncio.run(adapter.resume(TEST_TOKEN, payload, pending.approval_id))

    assert resumed.status is DecisionStatus.DENY
    assert resumed.reason_code == "approval_expired"
    assert asyncio.run(workflow.get(pending.approval_id)).status is ApprovalStatus.EXPIRED
    assert executor.requests == []


def test_changed_fixed_arguments_invalidate_gateway_approval(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    tool_name = "a2a.test.case_summary"
    mapper = A2AToolMapper(
        FakeToolRegistry({tool_name}),
        [
            A2AToolMapping(
                action=scenario["action"],
                target_agent_id=scenario["target_agent_id"],
                resource=scenario["resource"],
                tool_name=tool_name,
                required_scopes=frozenset(scenario["scopes"]),
                arguments={"case_id": "LM-A2A-CASE-001"},
                synthetic=True,
            )
        ],
        allow_synthetic=True,
    )
    gateway, _, executor = build_gateway(
        scenario,
        test_now,
        [gateway_decision(scenario, DecisionStatus.HITL_REQUIRED)],
    )
    workflow = build_approval_workflow(test_now)
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        gateway,
        tool_mapper=mapper,
        approval_workflow=workflow,
        clock=FixedClock(test_now),
    )
    payload = make_request(scenario, test_now)
    pending = invoke(adapter, payload)
    approve(workflow, pending.approval_id)
    mapper._mappings[(scenario["action"], scenario["resource"])] = A2AToolMapping(
        action=scenario["action"],
        target_agent_id=scenario["target_agent_id"],
        resource=scenario["resource"],
        tool_name=tool_name,
        required_scopes=frozenset(scenario["scopes"]),
        arguments={"case_id": "ALTERED-SYNTHETIC-CASE"},
        synthetic=True,
    )

    resumed = asyncio.run(adapter.resume(TEST_TOKEN, payload, pending.approval_id))

    assert resumed.status is DecisionStatus.DENY
    assert resumed.reason_code == "approved_operation_mismatch"
    assert executor.requests == []


def test_final_enforcement_audit_is_redacted(scenarios, test_now, opa_evaluator):
    scenario = scenarios["scenario_a_allow"]
    gateway, _, executor = build_gateway(
        scenario, test_now, [gateway_decision(scenario)]
    )
    adapter, audit = build_adapter(scenario, test_now, opa_evaluator, gateway)

    outcome = invoke(
        adapter,
        make_request(scenario, test_now, resource="soc://cases/LM-A2A-CASE-SECRET/summary"),
    )
    serialized = json.dumps([event.to_dict() for event in audit.events])

    assert outcome.status is DecisionStatus.DENY
    assert TEST_TOKEN not in serialized
    assert scenario["user_id"] not in serialized
    assert scenario["source_agent_id"] not in serialized
    assert "LM-A2A-CASE-SECRET" not in serialized
    assert executor.requests == []


def test_expired_constrained_request_never_reaches_gateway_policy(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    gateway, policy_risk, executor = build_gateway(
        scenario,
        test_now,
        [gateway_decision(scenario)],
        clock=FixedClock(test_now + timedelta(seconds=2)),
    )
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, gateway)
    payload = make_request(
        scenario,
        test_now,
        request_id="bc776740-7e78-46b4-9a65-1c0c6d62ff25",
        grant_id="1c62b13d-ea16-4334-a3ef-90a8220872c4",
        expires_at=test_now + timedelta(seconds=1),
    )
    outcome = invoke(adapter, payload)

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "delegation_expired"
    assert policy_risk.requests == []
    assert executor.requests == []


def test_reauthorization_hitl_required_denies_instead_of_looping(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    gateway, _, executor = build_gateway(
        scenario,
        test_now,
        [
            gateway_decision(scenario, DecisionStatus.HITL_REQUIRED),
            gateway_decision(scenario, DecisionStatus.HITL_REQUIRED),
        ],
    )
    workflow = build_approval_workflow(test_now)
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        gateway,
        approval_workflow=workflow,
        clock=FixedClock(test_now),
    )
    payload = make_request(scenario, test_now)
    pending = invoke(adapter, payload)
    approve(workflow, pending.approval_id)

    resumed = asyncio.run(adapter.resume(TEST_TOKEN, payload, pending.approval_id))

    assert resumed.status is DecisionStatus.DENY
    assert resumed.reason_code == "gateway_reauthorization_requires_hitl"
    assert executor.requests == []
