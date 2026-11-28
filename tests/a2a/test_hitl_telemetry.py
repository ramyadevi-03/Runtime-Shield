from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import timedelta
import json

import pytest

from src.a2a.approval import (
    ApprovalAction,
    ApprovalStateError,
    ApprovalStatus,
    FixtureApproverAuthenticator,
    InMemoryApprovalWorkflow,
    SimulatedApprover,
)
from src.a2a.decision import DecisionStatus
from src.a2a.identity import AuthenticatedCaller, FixtureAuthenticator
from src.a2a.policy import PolicyResult
from src.a2a.telemetry import A2ATelemetryAdapter, InMemoryTelemetrySink
from src.a2a.tool_mapping import A2AToolMapper

from .conftest import make_request
from .test_enforcement import (
    TEST_TOKEN,
    FakeToolEnforcement,
    FakeToolRegistry,
    FixedClock,
    build_adapter,
    invoke,
)


APPROVER_TOKEN = "simulated-approver-token"
APPROVER_ID = "synthetic-security-approver"


def build_hitl_flow(scenario, now, evaluator, status_sequence):
    clock = FixedClock(now)
    telemetry_sink = InMemoryTelemetrySink()
    telemetry = A2ATelemetryAdapter(telemetry_sink, clock=clock)
    approver = SimulatedApprover(
        APPROVER_ID,
        frozenset({"a2a:approve"}),
        now + timedelta(hours=1),
    )
    workflow = InMemoryApprovalWorkflow(
        FixtureApproverAuthenticator({APPROVER_TOKEN: approver}),
        telemetry=telemetry,
        clock=clock,
    )
    tool = FakeToolEnforcement(status_sequence=status_sequence)
    adapter, audit_sink = build_adapter(
        scenario,
        now,
        evaluator,
        tool,
        approval_workflow=workflow,
        telemetry=telemetry,
        clock=clock,
    )
    payload = make_request(scenario, now)
    initial = invoke(adapter, payload)
    return adapter, tool, workflow, telemetry_sink, audit_sink, clock, payload, initial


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


def deny_approval(workflow, approval_id):
    return asyncio.run(
        workflow.decide(
            approval_id, APPROVER_TOKEN, ApprovalAction.DENY
        )
    )


def resume(adapter, payload, approval_id, credential=TEST_TOKEN):
    return asyncio.run(adapter.resume(credential, payload, approval_id))


def test_approved_tool_hitl_is_reauthorized_and_consumed_once(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    adapter, tool, workflow, telemetry, _, _, payload, initial = build_hitl_flow(
        scenario,
        test_now,
        opa_evaluator,
        [DecisionStatus.HITL_REQUIRED, DecisionStatus.ALLOW],
    )

    assert initial.status is DecisionStatus.HITL_REQUIRED
    assert initial.approval_id is not None
    assert tool.execution_requests == []
    approved = approve(workflow, initial.approval_id)
    assert approved.status is ApprovalStatus.APPROVED

    outcome = resume(adapter, payload, initial.approval_id)

    assert outcome.status is DecisionStatus.ALLOW
    assert outcome.execution_succeeded is True
    assert outcome.approval_id == initial.approval_id
    assert len(tool.enforcement_requests) == 2
    assert len(tool.execution_requests) == 1
    assert tool.enforcement_requests[0].request_id == tool.enforcement_requests[1].request_id
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.CONSUMED
    assert {event.trace_id for event in telemetry.events} == {
        "0123456789abcdef0123456789abcdef"
    }


def test_human_denial_cannot_resume(scenarios, test_now, opa_evaluator):
    scenario = scenarios["scenario_a_allow"]
    adapter, tool, workflow, _, _, _, payload, initial = build_hitl_flow(
        scenario, test_now, opa_evaluator, [DecisionStatus.HITL_REQUIRED]
    )
    denied = deny_approval(workflow, initial.approval_id)

    outcome = resume(adapter, payload, initial.approval_id)

    assert denied.status is ApprovalStatus.DENIED
    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "approval_denied"
    assert len(tool.enforcement_requests) == 1
    assert tool.execution_requests == []


def test_expired_approval_cannot_resume(scenarios, test_now, opa_evaluator):
    scenario = scenarios["scenario_a_allow"]
    adapter, tool, workflow, _, _, clock, payload, initial = build_hitl_flow(
        scenario, test_now, opa_evaluator, [DecisionStatus.HITL_REQUIRED]
    )
    approve(workflow, initial.approval_id)
    clock.now = payload["expires_at"] + timedelta(seconds=1)

    outcome = resume(adapter, payload, initial.approval_id)

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "approval_expired"
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.EXPIRED
    assert len(tool.enforcement_requests) == 1
    assert tool.execution_requests == []


def test_consumed_approval_cannot_be_replayed(scenarios, test_now, opa_evaluator):
    scenario = scenarios["scenario_a_allow"]
    adapter, tool, workflow, _, _, _, payload, initial = build_hitl_flow(
        scenario,
        test_now,
        opa_evaluator,
        [DecisionStatus.HITL_REQUIRED, DecisionStatus.ALLOW],
    )
    approve(workflow, initial.approval_id)

    first = resume(adapter, payload, initial.approval_id)
    replay = resume(adapter, payload, initial.approval_id)

    assert first.status is DecisionStatus.ALLOW
    assert replay.status is DecisionStatus.DENY
    assert replay.reason_code == "approval_consumed"
    assert len(tool.enforcement_requests) == 2
    assert len(tool.execution_requests) == 1


@pytest.mark.parametrize(
    "override",
    [
        {"initiating_user_id": "synthetic-other-user"},
        {"source_agent_id": "spiffe://runtime-shield/a2a-cti-agent"},
        {"action": "soc.case.summary.export"},
        {"resource": "soc://cases/LM-A2A-CASE-OTHER"},
    ],
)
def test_changed_identity_action_or_resource_cannot_reuse_approval(
    scenarios, test_now, opa_evaluator, override
):
    scenario = scenarios["scenario_a_allow"]
    adapter, tool, workflow, _, _, _, payload, initial = build_hitl_flow(
        scenario, test_now, opa_evaluator, [DecisionStatus.HITL_REQUIRED]
    )
    approve(workflow, initial.approval_id)
    changed_payload = dict(payload)
    changed_payload.update(override)

    outcome = resume(adapter, changed_payload, initial.approval_id)

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "approval_context_mismatch"
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.APPROVED
    assert len(tool.enforcement_requests) == 1
    assert tool.execution_requests == []


@pytest.mark.parametrize("mismatch", ["user", "agent"])
def test_another_authenticated_caller_cannot_resume(
    scenarios, test_now, opa_evaluator, mismatch
):
    scenario = scenarios["scenario_a_allow"]
    caller = AuthenticatedCaller(
        user_id=scenario["user_id"],
        agent_id=scenario["source_agent_id"],
        scopes=frozenset(scenario["caller_scopes"]),
        audiences=frozenset({scenario["audience"]}),
        expires_at=test_now + timedelta(hours=1),
        workload_id="spiffe://runtime-shield/workload/"
        + scenario["source_agent_id"].rsplit("/", 1)[-1],
    )
    other_caller = AuthenticatedCaller(
        user_id="different-user" if mismatch == "user" else caller.user_id,
        agent_id=(
            "spiffe://runtime-shield/a2a-cti-agent"
            if mismatch == "agent"
            else caller.agent_id
        ),
        scopes=caller.scopes,
        audiences=caller.audiences,
        expires_at=caller.expires_at,
        workload_id=(
            "spiffe://runtime-shield/workload/a2a-cti-agent"
            if mismatch == "agent"
            else caller.workload_id
        ),
    )
    auth = FixtureAuthenticator({TEST_TOKEN: caller, "other-caller": other_caller})
    adapter, tool, workflow, _, _, _, payload, initial = build_hitl_flow(
        scenario,
        test_now,
        opa_evaluator,
        [DecisionStatus.HITL_REQUIRED],
    )
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        tool,
        approval_workflow=workflow,
        authenticator=auth,
        clock=FixedClock(test_now),
    )
    approve(workflow, initial.approval_id)

    outcome = resume(adapter, payload, initial.approval_id, "other-caller")

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "approval_reauthorization_failed"
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.DENIED
    assert len(tool.enforcement_requests) == 1
    assert tool.execution_requests == []
    assert tool.execution_requests == []


def test_revoked_delegation_is_reauthorized_and_invalidates_approval(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_c_hitl"]
    caller = AuthenticatedCaller(
        user_id=scenario["user_id"],
        agent_id=scenario["source_agent_id"],
        scopes=frozenset(scenario["caller_scopes"]),
        audiences=frozenset({scenario["audience"]}),
        expires_at=test_now + timedelta(hours=1),
        workload_id="spiffe://runtime-shield/workload/"
        + scenario["source_agent_id"].rsplit("/", 1)[-1],
    )

    class RotatingAuthenticator:
        current = caller

        def authenticate(self, credential, now):
            if credential != TEST_TOKEN:
                raise ValueError("fixture credential rejected")
            return self.current

    authenticator = RotatingAuthenticator()
    adapter, tool, workflow, _, _, _, payload, initial = build_hitl_flow(
        scenario,
        test_now,
        opa_evaluator,
        [DecisionStatus.HITL_REQUIRED],
    )
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        tool,
        approval_workflow=workflow,
        authenticator=authenticator,
        clock=FixedClock(test_now),
    )
    approve(workflow, initial.approval_id)
    authenticator.current = replace(caller, scopes=frozenset())

    outcome = resume(adapter, payload, initial.approval_id)

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "approval_reauthorization_failed"
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.DENIED
    assert tool.enforcement_requests == []
    assert tool.execution_requests == []


def test_tool_boundary_deny_after_approval_never_executes(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    adapter, tool, workflow, _, _, _, payload, initial = build_hitl_flow(
        scenario,
        test_now,
        opa_evaluator,
        [DecisionStatus.HITL_REQUIRED, DecisionStatus.DENY],
    )
    approve(workflow, initial.approval_id)

    outcome = resume(adapter, payload, initial.approval_id)

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "tool_deny"
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.CONSUMED
    assert len(tool.enforcement_requests) == 2
    assert tool.execution_requests == []


def test_approval_workflow_failure_fails_closed(scenarios, test_now, opa_evaluator):
    class FailingWorkflow:
        async def create_pending(self, context, operation):
            raise OSError("approval storage unavailable")

    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement(status_sequence=[DecisionStatus.HITL_REQUIRED])
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        tool,
        approval_workflow=FailingWorkflow(),
    )

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "approval_service_unavailable"
    assert tool.execution_requests == []


def test_agent_payload_cannot_self_approve(scenarios, test_now, opa_evaluator):
    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement()
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, tool)
    payload = make_request(scenario, test_now)
    payload["approval_decision"] = "APPROVE"

    outcome = invoke(adapter, payload)

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "invalid_delegation_schema"
    assert tool.enforcement_requests == []
    assert tool.execution_requests == []


def test_unauthenticated_approver_cannot_change_pending_ticket(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    adapter, tool, workflow, _, _, _, _, initial = build_hitl_flow(
        scenario, test_now, opa_evaluator, [DecisionStatus.HITL_REQUIRED]
    )

    with pytest.raises(ApprovalStateError, match="approver_authentication_failed"):
        asyncio.run(
            workflow.decide(
                initial.approval_id,
                "unknown-approver",
                ApprovalAction.APPROVE,
            )
        )
    outcome = resume(adapter, make_request(scenario, test_now), initial.approval_id)

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "approval_not_approved"
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.PENDING
    assert len(tool.enforcement_requests) == 1
    assert tool.execution_requests == []


def test_approval_consumption_timeout_fails_before_tool_boundary(
    scenarios, test_now, opa_evaluator
):
    class SlowConsumeWorkflow:
        def __init__(self, inner):
            self.inner = inner

        async def create_pending(self, context, operation):
            return await self.inner.create_pending(context, operation)

        async def get(self, approval_id):
            return await self.inner.get(approval_id)

        async def decide(self, *args, **kwargs):
            return await self.inner.decide(*args, **kwargs)

        async def consume(self, *args, **kwargs):
            await asyncio.sleep(0.1)
            return await self.inner.consume(*args, **kwargs)

        async def invalidate(self, *args, **kwargs):
            return await self.inner.invalidate(*args, **kwargs)

    scenario = scenarios["scenario_a_allow"]
    clock = FixedClock(test_now)
    telemetry = A2ATelemetryAdapter(InMemoryTelemetrySink(), clock=clock)
    workflow = InMemoryApprovalWorkflow(
        FixtureApproverAuthenticator(
            {
                APPROVER_TOKEN: SimulatedApprover(
                    APPROVER_ID,
                    frozenset({"a2a:approve"}),
                    test_now + timedelta(hours=1),
                )
            }
        ),
        telemetry=telemetry,
        clock=clock,
    )
    slow_workflow = SlowConsumeWorkflow(workflow)
    tool = FakeToolEnforcement(
        status_sequence=[DecisionStatus.HITL_REQUIRED, DecisionStatus.ALLOW]
    )
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        tool,
        approval_workflow=slow_workflow,
        telemetry=telemetry,
        clock=clock,
        approval_timeout_seconds=0.01,
    )
    payload = make_request(scenario, test_now)
    initial = invoke(adapter, payload)
    approve(workflow, initial.approval_id)

    outcome = resume(adapter, payload, initial.approval_id)

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "approval_service_unavailable"
    assert len(tool.enforcement_requests) == 1
    assert tool.execution_requests == []
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.APPROVED


def test_approver_cannot_expand_the_approved_operation(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    _, _, workflow, _, _, _, _, initial = build_hitl_flow(
        scenario, test_now, opa_evaluator, [DecisionStatus.HITL_REQUIRED]
    )
    record = asyncio.run(workflow.get(initial.approval_id))
    expanded = replace(record.operation, arguments={"case_id": "other-case"})

    with pytest.raises(ApprovalStateError, match="approved_operation_mismatch"):
        asyncio.run(
            workflow.decide(
                initial.approval_id,
                APPROVER_TOKEN,
                ApprovalAction.APPROVE,
                approved_operation=expanded,
            )
        )
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.PENDING


def test_concurrent_resumption_consumes_approval_once(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    adapter, tool, workflow, _, _, _, payload, initial = build_hitl_flow(
        scenario,
        test_now,
        opa_evaluator,
        [DecisionStatus.HITL_REQUIRED, DecisionStatus.ALLOW],
    )
    approve(workflow, initial.approval_id)

    async def concurrent_resumes():
        return await asyncio.gather(
            adapter.resume(TEST_TOKEN, payload, initial.approval_id),
            adapter.resume(TEST_TOKEN, payload, initial.approval_id),
        )

    outcomes = asyncio.run(concurrent_resumes())

    assert sorted(outcome.status.value for outcome in outcomes) == ["ALLOW", "DENY"]
    assert len(tool.enforcement_requests) == 2
    assert len(tool.execution_requests) == 1
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.CONSUMED


def test_pending_hitl_never_executes_without_approval(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    adapter, tool, _, _, _, _, payload, initial = build_hitl_flow(
        scenario, test_now, opa_evaluator, [DecisionStatus.HITL_REQUIRED]
    )

    outcome = resume(adapter, payload, initial.approval_id)

    assert initial.status is DecisionStatus.HITL_REQUIRED
    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "approval_not_approved"
    assert len(tool.enforcement_requests) == 1
    assert tool.execution_requests == []


def test_a2a_hitl_cannot_be_bypassed_by_approval(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_c_hitl"]
    adapter, tool, workflow, _, _, _, payload, initial = build_hitl_flow(
        scenario, test_now, opa_evaluator, [DecisionStatus.ALLOW]
    )
    assert initial.status is DecisionStatus.HITL_REQUIRED
    record = approve(workflow, initial.approval_id)
    assert record.trusted_a2a_approval() is not None

    outcome = resume(adapter, payload, initial.approval_id)

    assert outcome.status is DecisionStatus.ALLOW
    assert outcome.execution_permitted is True
    assert outcome.execution_succeeded is True
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.CONSUMED
    assert len(tool.enforcement_requests) == 1
    assert len(tool.execution_requests) == 1
    assert tool.execution_requests[0].tool_name == "a2a.test.host_isolation_simulation"


def test_a2a_hitl_human_denial_stops_without_execution(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_c_hitl"]
    adapter, tool, workflow, _, _, _, payload, initial = build_hitl_flow(
        scenario, test_now, opa_evaluator, []
    )
    denied = deny_approval(workflow, initial.approval_id)

    outcome = resume(adapter, payload, initial.approval_id)

    assert initial.status is DecisionStatus.HITL_REQUIRED
    assert denied.status is ApprovalStatus.DENIED
    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "approval_denied"
    assert tool.enforcement_requests == []
    assert tool.execution_requests == []


def test_a2a_hitl_expiry_stops_without_execution(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_c_hitl"]
    adapter, tool, workflow, _, _, clock, payload, initial = build_hitl_flow(
        scenario, test_now, opa_evaluator, []
    )
    approve(workflow, initial.approval_id)
    clock.now = payload["expires_at"] + timedelta(seconds=1)

    outcome = resume(adapter, payload, initial.approval_id)

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "approval_expired"
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.EXPIRED
    assert tool.enforcement_requests == []
    assert tool.execution_requests == []


def test_a2a_hitl_approval_reuse_is_rejected(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_c_hitl"]
    adapter, tool, workflow, _, _, _, payload, initial = build_hitl_flow(
        scenario, test_now, opa_evaluator, [DecisionStatus.ALLOW]
    )
    approve(workflow, initial.approval_id)

    first = resume(adapter, payload, initial.approval_id)
    replay = resume(adapter, payload, initial.approval_id)

    assert first.status is DecisionStatus.ALLOW
    assert replay.status is DecisionStatus.DENY
    assert replay.reason_code == "approval_consumed"
    assert len(tool.enforcement_requests) == 1
    assert len(tool.execution_requests) == 1


def test_a2a_approval_does_not_override_tool_boundary_deny(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_c_hitl"]
    adapter, tool, workflow, _, _, _, payload, initial = build_hitl_flow(
        scenario, test_now, opa_evaluator, [DecisionStatus.DENY]
    )
    approve(workflow, initial.approval_id)

    outcome = resume(adapter, payload, initial.approval_id)

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "tool_deny"
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.CONSUMED
    assert len(tool.enforcement_requests) == 1
    assert tool.execution_requests == []


def test_a2a_approval_does_not_override_tool_boundary_hitl(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_c_hitl"]
    adapter, tool, workflow, _, _, _, payload, initial = build_hitl_flow(
        scenario,
        test_now,
        opa_evaluator,
        [DecisionStatus.HITL_REQUIRED, DecisionStatus.ALLOW],
    )
    approve(workflow, initial.approval_id)

    pending = resume(adapter, payload, initial.approval_id)

    assert pending.status is DecisionStatus.HITL_REQUIRED
    assert pending.pending_approval is True
    assert pending.approval_id is not None
    assert pending.approval_id != initial.approval_id
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.CONSUMED
    second_ticket = asyncio.run(workflow.get(pending.approval_id))
    assert second_ticket.status is ApprovalStatus.PENDING
    assert second_ticket.context.a2a_approval is not None
    assert tool.execution_requests == []

    approve(workflow, pending.approval_id)
    resumed = resume(adapter, payload, pending.approval_id)

    assert resumed.status is DecisionStatus.ALLOW
    assert asyncio.run(workflow.get(pending.approval_id)).status is ApprovalStatus.CONSUMED
    assert len(tool.execution_requests) == 1


@pytest.mark.parametrize(
    "override",
    [
        {"initiating_user_id": "different-user"},
        {"source_agent_id": "spiffe://runtime-shield/a2a-investigation-agent"},
        {"action": "soc.host.unisolate"},
        {"resource": "soc://hosts/LM-A2A-HOST-OTHER"},
    ],
)
def test_a2a_approval_is_bound_to_exact_delegation(
    scenarios, test_now, opa_evaluator, override
):
    scenario = scenarios["scenario_c_hitl"]
    adapter, tool, workflow, _, _, _, payload, initial = build_hitl_flow(
        scenario, test_now, opa_evaluator, []
    )
    approve(workflow, initial.approval_id)
    changed = dict(payload)
    changed.update(override)

    outcome = resume(adapter, changed, initial.approval_id)

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "approval_context_mismatch"
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.APPROVED
    assert tool.enforcement_requests == []
    assert tool.execution_requests == []


def test_changed_policy_after_a2a_approval_fails_closed(
    scenarios, test_now, opa_evaluator
):
    class PolicyChanged:
        deny = False

        def evaluate(self, policy_input):
            if self.deny:
                return PolicyResult(
                    DecisionStatus.DENY,
                    "policy_changed",
                    "a2a-updated-policy",
                )
            return opa_evaluator.evaluate(policy_input)

    scenario = scenarios["scenario_c_hitl"]
    changed_policy = PolicyChanged()
    adapter, tool, workflow, _, _, _, payload, initial = build_hitl_flow(
        scenario, test_now, changed_policy, []
    )
    approve(workflow, initial.approval_id)
    changed_policy.deny = True

    outcome = resume(adapter, payload, initial.approval_id)

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "approval_reauthorization_failed"
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.DENIED
    assert tool.enforcement_requests == []
    assert tool.execution_requests == []


def test_unmapped_a2a_hitl_action_never_creates_approval(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_c_hitl"]
    tool = FakeToolEnforcement()
    mapper = A2AToolMapper(FakeToolRegistry())
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        tool,
        tool_mapper=mapper,
    )

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "action_not_mapped"
    assert outcome.approval_id is None
    assert tool.enforcement_requests == []
    assert tool.execution_requests == []


def test_concurrent_a2a_approval_resumption_executes_at_most_once(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_c_hitl"]
    adapter, tool, workflow, _, _, _, payload, initial = build_hitl_flow(
        scenario,
        test_now,
        opa_evaluator,
        [DecisionStatus.ALLOW],
    )
    approve(workflow, initial.approval_id)

    async def concurrent_resumes():
        return await asyncio.gather(
            adapter.resume(TEST_TOKEN, payload, initial.approval_id),
            adapter.resume(TEST_TOKEN, payload, initial.approval_id),
        )

    outcomes = asyncio.run(concurrent_resumes())

    assert sum(outcome.status is DecisionStatus.ALLOW for outcome in outcomes) == 1
    assert sum(outcome.status is DecisionStatus.DENY for outcome in outcomes) == 1
    assert len(tool.execution_requests) <= 1
    assert asyncio.run(workflow.get(initial.approval_id)).status is ApprovalStatus.CONSUMED


def test_hitl_approval_and_telemetry_are_redacted_and_correlated(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    adapter, tool, workflow, telemetry, audit, _, payload, initial = build_hitl_flow(
        scenario,
        test_now,
        opa_evaluator,
        [DecisionStatus.HITL_REQUIRED, DecisionStatus.ALLOW],
    )
    approve(workflow, initial.approval_id)
    resumed = resume(adapter, payload, initial.approval_id)
    telemetry_json = json.dumps([event.to_dict() for event in telemetry.events])
    audit_json = json.dumps([event.to_dict() for event in audit.events])
    all_events = [event.to_dict() for event in telemetry.events]

    assert resumed.status is DecisionStatus.ALLOW
    assert {event["hitl_status"] for event in all_events} >= {
        "PENDING",
        "APPROVED",
        "CONSUMED",
    }
    assert all(event["trace_id"] == "0123456789abcdef0123456789abcdef" for event in all_events)
    resume_events = [
        event for event in all_events if event["parent_request_id"] is not None
    ]
    assert resume_events
    assert all(event["parent_request_id"] == initial.pending_context.request_id for event in resume_events)
    assert any(event["mapping_decision"] == "mapped" for event in all_events)
    assert any(event["tool_boundary_decision"] == "HITL_REQUIRED" for event in all_events)
    assert any(event["final_execution_outcome"] == "succeeded" for event in all_events)
    assert len(tool.execution_requests) == 1
    for serialized in (telemetry_json, audit_json):
        assert TEST_TOKEN not in serialized
        assert APPROVER_TOKEN not in serialized
        assert scenario["user_id"] not in serialized
        assert scenario["source_agent_id"] not in serialized
        assert scenario["resource"] not in serialized
        assert scenarios["synthetic_case_record"]["summary"] not in serialized
        assert "LM-A2A-CASE-001" not in serialized


def test_approval_decisions_are_single_use_under_concurrency(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    _, _, workflow, _, _, _, _, initial = build_hitl_flow(
        scenario, test_now, opa_evaluator, [DecisionStatus.HITL_REQUIRED]
    )
    record = asyncio.run(workflow.get(initial.approval_id))

    async def concurrent_decisions():
        return await asyncio.gather(
            workflow.decide(
                initial.approval_id,
                APPROVER_TOKEN,
                ApprovalAction.APPROVE,
                approved_operation=record.operation,
            ),
            workflow.decide(
                initial.approval_id,
                APPROVER_TOKEN,
                ApprovalAction.DENY,
            ),
            return_exceptions=True,
        )

    results = asyncio.run(concurrent_decisions())

    assert sum(not isinstance(result, Exception) for result in results) == 1
    assert sum(isinstance(result, ApprovalStateError) for result in results) == 1
    final_record = asyncio.run(workflow.get(initial.approval_id))
    assert final_record.status in {ApprovalStatus.APPROVED, ApprovalStatus.DENIED}
