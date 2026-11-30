from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import timedelta
from uuid import uuid4

import pytest

from src.a2a.approval import ApprovalAction, ApprovalStateError, ApprovalStatus
from src.a2a.decision import DecisionStatus
from src.a2a.development_flow import (
    DEVELOPMENT_APPROVER_CREDENTIAL,
    DEVELOPMENT_CREDENTIAL,
    build_development_flow,
    build_synthetic_delegation,
)
from src.a2a.runtime_shield_gateway import (
    RuntimeShieldDockerOpaEvaluator,
    RuntimeShieldGatewayPolicyRiskEvaluator,
    RuntimeShieldRiskLedger,
)


@pytest.fixture(scope="session")
def gateway_opa():
    evaluator = RuntimeShieldDockerOpaEvaluator()
    try:
        yield evaluator
    finally:
        evaluator.close()


def _delegation(scenario, now, *, lifetime=timedelta(minutes=2)):
    return build_synthetic_delegation(
        scenario,
        now,
        request_id=str(uuid4()),
        grant_id=str(uuid4()),
        lifetime=lifetime,
    )


def _hitl_pair(flow, scenario, now):
    async def execute():
        payload = _delegation(scenario, now)
        a2a_pending = await flow.adapter.enforce(
            DEVELOPMENT_CREDENTIAL, payload
        )
        assert a2a_pending.status is DecisionStatus.HITL_REQUIRED
        assert a2a_pending.approval_id is not None
        a2a_record = await flow.approval_workflow.get(a2a_pending.approval_id)
        assert a2a_record.context.phase == "a2a"
        await flow.approval_workflow.decide(
            a2a_pending.approval_id,
            DEVELOPMENT_APPROVER_CREDENTIAL,
            ApprovalAction.APPROVE,
            approved_operation=a2a_record.operation,
        )

        gateway_pending = await flow.adapter.resume(
            DEVELOPMENT_CREDENTIAL, payload, a2a_pending.approval_id
        )
        assert gateway_pending.status is DecisionStatus.HITL_REQUIRED
        assert gateway_pending.approval_id is not None
        gateway_record = await flow.approval_workflow.get(
            gateway_pending.approval_id
        )
        assert gateway_record.context.phase == "tool_boundary"
        return payload, a2a_pending, gateway_pending, gateway_record

    return asyncio.run(execute())


def test_real_gateway_rego_allows_only_the_synthetic_case_summary(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    scenario = scenarios["scenario_a_allow"]
    flow = build_development_flow(
        scenario, test_now, opa_evaluator, gateway_opa=gateway_opa
    )
    payload = _delegation(scenario, test_now)

    outcome = asyncio.run(
        flow.adapter.enforce(DEVELOPMENT_CREDENTIAL, payload)
    )

    assert outcome.status is DecisionStatus.ALLOW
    assert outcome.execution_succeeded is True
    assert flow.executor.executions == [
        (payload["request_id"], "a2a.test.case_summary", scenario["action"])
    ]
    assert outcome.reason_code == "runtime_policy_allowed"


def test_gateway_rego_deny_overrides_a2a_allow_without_execution(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    scenario = scenarios["scenario_a_allow"]
    flow = build_development_flow(
        scenario,
        test_now,
        opa_evaluator,
        gateway_opa=gateway_opa,
        gateway_tool_name="a2a.test.gateway_denied",
    )

    outcome = asyncio.run(
        flow.adapter.enforce(
            DEVELOPMENT_CREDENTIAL, _delegation(scenario, test_now)
        )
    )

    assert outcome.status is DecisionStatus.DENY
    assert outcome.execution_attempted is False
    assert flow.executor.executions == []
    assert outcome.reason_code == "runtime_policy_denied"


def test_a2a_deny_never_calls_gateway_policy(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    class CountingOpa:
        def __init__(self, wrapped):
            self.wrapped = wrapped
            self.calls = 0

        def evaluate(self, policy_input):
            self.calls += 1
            return self.wrapped.evaluate(policy_input)

    scenario = scenarios["scenario_b_deny"]
    counted_opa = CountingOpa(gateway_opa)
    flow = build_development_flow(
        scenario, test_now, opa_evaluator, gateway_evaluator=counted_opa
    )

    outcome = asyncio.run(
        flow.adapter.enforce(
            DEVELOPMENT_CREDENTIAL, _delegation(scenario, test_now)
        )
    )

    assert outcome.status is DecisionStatus.DENY
    assert counted_opa.calls == 0
    assert flow.executor.executions == []


def test_gateway_hitl_is_independent_reauthorized_and_replay_safe(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    scenario = scenarios["scenario_c_hitl"]
    flow = build_development_flow(
        scenario, test_now, opa_evaluator, gateway_opa=gateway_opa
    )
    payload, a2a_pending, gateway_pending, gateway_record = _hitl_pair(
        flow, scenario, test_now
    )
    assert a2a_pending.approval_id != gateway_pending.approval_id

    async def approve_then_replay():
        await flow.approval_workflow.decide(
            gateway_pending.approval_id,
            DEVELOPMENT_APPROVER_CREDENTIAL,
            ApprovalAction.APPROVE,
            approved_operation=gateway_record.operation,
        )
        resumed = await flow.adapter.resume(
            DEVELOPMENT_CREDENTIAL, payload, gateway_pending.approval_id
        )
        replay = await flow.adapter.resume(
            DEVELOPMENT_CREDENTIAL, payload, gateway_pending.approval_id
        )
        return resumed, replay

    resumed, replay = asyncio.run(approve_then_replay())

    assert resumed.status is DecisionStatus.ALLOW
    assert resumed.execution_succeeded is True
    assert replay.status is DecisionStatus.DENY
    assert replay.reason_code == "approval_consumed"
    assert len(flow.executor.executions) == 1
    assert (
        asyncio.run(
            flow.approval_workflow.get(gateway_pending.approval_id)
        ).status
        is ApprovalStatus.CONSUMED
    )
    events = flow.enforcement_audit.events
    assert events
    assert {event.trace_id for event in events} == {
        event.trace_id for event in flow.telemetry_sink.events
    }
    assert {event.request_id for event in events} == {
        event.request_id for event in flow.telemetry_sink.events
    }
    serialized = repr([event.to_dict() for event in events])
    assert "LM-A2A-HOST-001" not in serialized
    assert "synthetic-dfir-user" not in serialized


def test_gateway_approval_rejection_never_executes(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    scenario = scenarios["scenario_c_hitl"]
    flow = build_development_flow(
        scenario, test_now, opa_evaluator, gateway_opa=gateway_opa
    )
    payload, _, gateway_pending, gateway_record = _hitl_pair(
        flow, scenario, test_now
    )

    async def reject():
        await flow.approval_workflow.decide(
            gateway_pending.approval_id,
            DEVELOPMENT_APPROVER_CREDENTIAL,
            ApprovalAction.DENY,
        )
        return await flow.adapter.resume(
            DEVELOPMENT_CREDENTIAL, payload, gateway_pending.approval_id
        )

    outcome = asyncio.run(reject())

    assert outcome.status is DecisionStatus.DENY
    assert outcome.execution_attempted is False
    assert flow.executor.executions == []
    assert gateway_record.operation.tool_name == "a2a.test.host_isolation_simulation"


def test_approval_rejects_tampered_tool_arguments(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    scenario = scenarios["scenario_c_hitl"]
    flow = build_development_flow(
        scenario, test_now, opa_evaluator, gateway_opa=gateway_opa
    )
    _, _, gateway_pending, gateway_record = _hitl_pair(
        flow, scenario, test_now
    )
    tampered_operation = replace(
        gateway_record.operation,
        arguments={"host_id": "LM-A2A-HOST-999"},
    )

    async def approve_tampered():
        with pytest.raises(
            ApprovalStateError, match="approved_operation_mismatch"
        ):
            await flow.approval_workflow.decide(
                gateway_pending.approval_id,
                DEVELOPMENT_APPROVER_CREDENTIAL,
                ApprovalAction.APPROVE,
                approved_operation=tampered_operation,
            )

    asyncio.run(approve_tampered())
    assert flow.executor.executions == []


def test_changed_gateway_policy_after_approval_denies(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    class ChangedPolicyOpa:
        def __init__(self, wrapped):
            self.wrapped = wrapped
            self.calls = 0

        def evaluate(self, policy_input):
            result = dict(self.wrapped.evaluate(policy_input))
            self.calls += 1
            if self.calls == 2:
                result["rule_id"] = "dev-a2a-policy-revised"
            return result

    scenario = scenarios["scenario_c_hitl"]
    flow = build_development_flow(
        scenario,
        test_now,
        opa_evaluator,
        gateway_evaluator=RuntimeShieldGatewayPolicyRiskEvaluator(
            ChangedPolicyOpa(gateway_opa)
        ),
    )
    payload, _, gateway_pending, gateway_record = _hitl_pair(
        flow, scenario, test_now
    )

    async def approve_and_resume():
        await flow.approval_workflow.decide(
            gateway_pending.approval_id,
            DEVELOPMENT_APPROVER_CREDENTIAL,
            ApprovalAction.APPROVE,
            approved_operation=gateway_record.operation,
        )
        return await flow.adapter.resume(
            DEVELOPMENT_CREDENTIAL, payload, gateway_pending.approval_id
        )

    outcome = asyncio.run(approve_and_resume())

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "gateway_reauthorization_changed"
    assert flow.executor.executions == []


def test_changed_gateway_risk_after_approval_denies(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    class ChangedRiskLedger(RuntimeShieldRiskLedger):
        def __init__(self):
            super().__init__()
            self.calls = 0

        def analyze(self, request, *, action, risk_delta, quarantine):
            assessment = super().analyze(
                request,
                action=action,
                risk_delta=risk_delta,
                quarantine=quarantine,
            )
            self.calls += 1
            if self.calls == 2:
                return replace(assessment, quarantine=True)
            return assessment

    scenario = scenarios["scenario_c_hitl"]
    flow = build_development_flow(
        scenario,
        test_now,
        opa_evaluator,
        gateway_opa=gateway_opa,
        risk_ledger=ChangedRiskLedger(),
    )
    payload, _, gateway_pending, gateway_record = _hitl_pair(
        flow, scenario, test_now
    )

    async def approve_and_resume():
        await flow.approval_workflow.decide(
            gateway_pending.approval_id,
            DEVELOPMENT_APPROVER_CREDENTIAL,
            ApprovalAction.APPROVE,
            approved_operation=gateway_record.operation,
        )
        return await flow.adapter.resume(
            DEVELOPMENT_CREDENTIAL, payload, gateway_pending.approval_id
        )

    outcome = asyncio.run(approve_and_resume())

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "gateway_reauthorization_changed"
    assert flow.executor.executions == []


def test_expired_delegation_never_reaches_gateway(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    class CountingOpa:
        def __init__(self, wrapped):
            self.wrapped = wrapped
            self.calls = 0

        def evaluate(self, policy_input):
            self.calls += 1
            return self.wrapped.evaluate(policy_input)

    scenario = scenarios["scenario_a_allow"]
    counted_opa = CountingOpa(gateway_opa)
    flow = build_development_flow(
        scenario, test_now, opa_evaluator, gateway_evaluator=counted_opa
    )
    payload = _delegation(scenario, test_now)
    payload["issued_at"] = test_now - timedelta(minutes=3)
    payload["expires_at"] = test_now - timedelta(seconds=1)

    outcome = asyncio.run(
        flow.adapter.enforce(DEVELOPMENT_CREDENTIAL, payload)
    )

    assert outcome.status is DecisionStatus.DENY
    assert counted_opa.calls == 0
    assert flow.executor.executions == []


def test_duplicate_delegation_cannot_execute_twice(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    scenario = scenarios["scenario_a_allow"]
    flow = build_development_flow(
        scenario, test_now, opa_evaluator, gateway_opa=gateway_opa
    )
    payload = _delegation(scenario, test_now)

    async def twice():
        first = await flow.adapter.enforce(DEVELOPMENT_CREDENTIAL, payload)
        second = await flow.adapter.enforce(DEVELOPMENT_CREDENTIAL, payload)
        return first, second

    first, second = asyncio.run(twice())

    assert first.status is DecisionStatus.ALLOW
    assert second.status is DecisionStatus.DENY
    assert len(flow.executor.executions) == 1


def test_unknown_gateway_tool_mapping_fails_closed(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    scenario = scenarios["scenario_a_allow"]
    flow = build_development_flow(
        scenario,
        test_now,
        opa_evaluator,
        gateway_opa=gateway_opa,
        gateway_tool_name="a2a.test.unknown",
    )

    outcome = asyncio.run(
        flow.adapter.enforce(
            DEVELOPMENT_CREDENTIAL, _delegation(scenario, test_now)
        )
    )

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "gateway_policy_evaluation_failed"
    assert flow.executor.executions == []


def test_gateway_policy_evaluator_failure_fails_closed(
    scenarios, test_now, opa_evaluator
):
    class FailedPolicyOpa:
        def evaluate(self, policy_input):
            raise RuntimeError("synthetic evaluator failure")

    scenario = scenarios["scenario_a_allow"]
    flow = build_development_flow(
        scenario,
        test_now,
        opa_evaluator,
        gateway_evaluator=RuntimeShieldGatewayPolicyRiskEvaluator(
            FailedPolicyOpa()
        ),
    )

    outcome = asyncio.run(
        flow.adapter.enforce(
            DEVELOPMENT_CREDENTIAL, _delegation(scenario, test_now)
        )
    )

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "gateway_policy_evaluation_failed"
    assert flow.executor.executions == []


def test_gateway_risk_evaluator_failure_fails_closed(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    class FailedRiskLedger(RuntimeShieldRiskLedger):
        def analyze(self, request, *, action, risk_delta, quarantine):
            raise RuntimeError("synthetic risk failure")

    scenario = scenarios["scenario_a_allow"]
    flow = build_development_flow(
        scenario,
        test_now,
        opa_evaluator,
        gateway_opa=gateway_opa,
        risk_ledger=FailedRiskLedger(),
    )

    outcome = asyncio.run(
        flow.adapter.enforce(
            DEVELOPMENT_CREDENTIAL, _delegation(scenario, test_now)
        )
    )

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "gateway_risk_evaluation_failed"
    assert flow.executor.executions == []
