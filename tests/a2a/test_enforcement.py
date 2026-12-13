from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
import json

import pytest

from src.a2a.audit import InMemoryAuditSink
from src.a2a.approval import ApprovalWorkflow
from src.a2a.authorization import A2AAuthorizer
from src.a2a.decision import DecisionStatus
from src.a2a.enforcement import (
    A2AEnforcementAdapter,
    InMemoryEnforcementAuditSink,
    ToolBoundaryDecision,
    ToolBoundaryResult,
)
from src.a2a.identity import AuthenticatedCaller, FixtureAuthenticator
from src.a2a.tool_mapping import A2AToolMapper, A2AToolMapping
from src.a2a.telemetry import A2ATelemetryAdapter

from .conftest import make_request


TEST_TOKEN = "test-fixture-token"
TRACE_ID = "0123456789abcdef0123456789abcdef"


class FixedClock:
    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


class FakeToolEnforcement:
    def __init__(
        self,
        status: DecisionStatus = DecisionStatus.ALLOW,
        *,
        status_sequence=None,
        enforce_error: Exception | None = None,
        execution_error: Exception | None = None,
        authorized_user_id: str | None = None,
        authorized_agent_id: str | None = None,
        authorized_workload_id: str | None = None,
        authorized_target_agent_id: str | None = None,
        authorized_audience: str | None = None,
        authorized_action: str | None = None,
        authorized_resource: str | None = None,
        effective_permissions: frozenset[str] | None = None,
        enforce_delay: float = 0,
        execution_delay: float = 0,
        execute_on_allow: bool = True,
        execution_succeeded: bool = True,
    ) -> None:
        self.status = status
        self.status_sequence = list(status_sequence or [])
        self.enforce_error = enforce_error
        self.execution_error = execution_error
        self.authorized_user_id = authorized_user_id
        self.authorized_agent_id = authorized_agent_id
        self.authorized_workload_id = authorized_workload_id
        self.authorized_target_agent_id = authorized_target_agent_id
        self.authorized_audience = authorized_audience
        self.authorized_action = authorized_action
        self.authorized_resource = authorized_resource
        self.effective_permissions = effective_permissions
        self.enforce_delay = enforce_delay
        self.execution_delay = execution_delay
        self.execute_on_allow = execute_on_allow
        self.execution_succeeded = execution_succeeded
        self.enforcement_requests = []
        self.execution_requests = []

    async def enforce(self, request):
        self.enforcement_requests.append(request)
        decision_status = (
            self.status_sequence.pop(0) if self.status_sequence else self.status
        )
        if self.enforce_delay:
            await asyncio.sleep(self.enforce_delay)
        if self.enforce_error:
            raise self.enforce_error
        decision = ToolBoundaryDecision(
            request_id=request.request_id,
            grant_id=request.grant_id,
            trace_id=request.trace_id,
            status=decision_status,
            reason_code=f"tool_{decision_status.value.lower()}",
            policy_id="mock-existing-tool-policy",
            authorized_user_id=self.authorized_user_id or request.initiating_user_id,
            authorized_agent_id=self.authorized_agent_id or request.source_agent_id,
            authorized_workload_id=(
                self.authorized_workload_id or request.workload_identity
            ),
            authorized_target_agent_id=(
                self.authorized_target_agent_id or request.target_agent_id
            ),
            authorized_audience=self.authorized_audience or request.audience,
            authorized_action=self.authorized_action or request.action,
            authorized_resource=self.authorized_resource or request.resource,
            effective_permissions=(
                self.effective_permissions
                if self.effective_permissions is not None
                else request.delegated_scopes
            ),
            risk_delta=0,
            risk_classification=(
                "high" if decision_status is DecisionStatus.HITL_REQUIRED else "low"
            ),
            quarantine=False,
            hitl_required=decision_status is DecisionStatus.HITL_REQUIRED,
        )
        execution_attempted = (
            decision_status is DecisionStatus.ALLOW and self.execute_on_allow
        )
        if execution_attempted:
            self.execution_requests.append(request)
            if self.execution_delay:
                await asyncio.sleep(self.execution_delay)
            if self.execution_error:
                raise self.execution_error
        return ToolBoundaryResult(
            decision,
            execution_attempted,
            execution_succeeded=(
                self.execution_succeeded if execution_attempted else None
            ),
        )


class FakeToolRegistry:
    def __init__(self, tool_names=()):
        self.tool_names = set(tool_names)
        self.lookup_requests = []

    def is_registered(self, tool_name):
        self.lookup_requests.append(tool_name)
        return tool_name in self.tool_names


def build_adapter(
    scenario,
    now,
    evaluator,
    tool_enforcement,
    audit_sink=None,
    *,
    tool_timeout_seconds=5.0,
    tool_mapper=None,
    approval_workflow: ApprovalWorkflow | None = None,
    telemetry: A2ATelemetryAdapter | None = None,
    authenticator=None,
    clock=None,
    approval_timeout_seconds=2.0,
):
    caller = AuthenticatedCaller(
        user_id=scenario["user_id"],
        agent_id=scenario["source_agent_id"],
        scopes=frozenset(scenario["caller_scopes"]),
        audiences=frozenset({scenario["audience"]}),
        expires_at=now + timedelta(hours=1),
        workload_id=(
            "spiffe://runtime-shield/workload/"
            + scenario["source_agent_id"].rsplit("/", 1)[-1]
        ),
    )
    authorizer = A2AAuthorizer(
        authenticator or FixtureAuthenticator({TEST_TOKEN: caller}),
        evaluator,
        InMemoryAuditSink(),
        clock=clock or FixedClock(now),
    )
    if tool_mapper is None:
        host_isolation = scenario["action"] == "soc.host.isolate"
        tool_name = (
            "a2a.test.host_isolation_simulation"
            if host_isolation
            else "a2a.test.case_summary"
        )
        tool_mapper = A2AToolMapper(
            FakeToolRegistry({tool_name}),
            [
                A2AToolMapping(
                    action=scenario["action"],
                    target_agent_id=scenario["target_agent_id"],
                    resource=scenario["resource"],
                    tool_name=tool_name,
                    required_scopes=frozenset(scenario["scopes"]),
                    arguments=(
                        {"host_id": "LM-A2A-HOST-001"}
                        if host_isolation
                        else {"case_id": "LM-A2A-CASE-001"}
                    ),
                    synthetic=True,
                )
            ],
            allow_synthetic=True,
        )
    enforcement_audit = audit_sink or InMemoryEnforcementAuditSink()
    adapter = A2AEnforcementAdapter(
        authorizer,
        tool_enforcement,
        tool_mapper,
        enforcement_audit,
        trace_id_provider=lambda: TRACE_ID,
        tool_timeout_seconds=tool_timeout_seconds,
        approval_workflow=approval_workflow,
        telemetry=telemetry,
        approval_timeout_seconds=approval_timeout_seconds,
    )
    return adapter, enforcement_audit


def invoke(adapter, payload):
    return asyncio.run(adapter.enforce(TEST_TOKEN, payload))


def test_a2a_allow_and_tool_allow_permit_constrained_handoff(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement()
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, tool)

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.ALLOW
    assert outcome.execution_permitted is True
    assert outcome.execution_attempted is True
    assert outcome.execution_succeeded is True
    assert outcome.pending_approval is False
    assert len(tool.enforcement_requests) == 1
    assert len(tool.execution_requests) == 1
    request = tool.enforcement_requests[0]
    assert request.initiating_user_id == scenario["user_id"]
    assert request.source_agent_id == scenario["source_agent_id"]
    assert request.workload_identity == (
        "spiffe://runtime-shield/workload/"
        + scenario["source_agent_id"].rsplit("/", 1)[-1]
    )
    assert request.target_agent_id == scenario["target_agent_id"]
    assert request.delegated_scopes == frozenset(scenario["scopes"])
    assert request.action == scenario["action"]
    assert request.resource == scenario["resource"]
    assert request.tool_name == "a2a.test.case_summary"
    assert request.arguments == {"case_id": "LM-A2A-CASE-001"}
    assert request.trace_id == TRACE_ID
    with pytest.raises(TypeError):
        request.arguments["case_id"] = "expanded-case"


def test_missing_mapping_denies_before_tool_boundary(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement()
    mapper = A2AToolMapper(FakeToolRegistry({"a2a.test.case_summary"}))
    adapter, _ = build_adapter(
        scenario, test_now, opa_evaluator, tool, tool_mapper=mapper
    )

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "action_not_mapped"
    assert tool.enforcement_requests == []
    assert tool.execution_requests == []


def test_a2a_allow_tool_deny_stops_before_execution(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement(DecisionStatus.DENY)
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, tool)

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.execution_permitted is False
    assert outcome.execution_attempted is False
    assert outcome.reason_code == "tool_deny"
    assert len(tool.enforcement_requests) == 1
    assert tool.execution_requests == []


def test_tool_execution_failure_is_distinct_from_authorization(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement(execution_succeeded=False)
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, tool)

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "tool_execution_failed"
    assert outcome.execution_attempted is True
    assert outcome.execution_succeeded is False


def test_a2a_deny_stops_before_tool_boundary(scenarios, test_now, opa_evaluator):
    scenario = scenarios["scenario_b_deny"]
    tool = FakeToolEnforcement()
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, tool)

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.execution_permitted is False
    assert outcome.execution_attempted is False
    assert outcome.reason_code == "no_matching_delegation"
    assert tool.enforcement_requests == []
    assert tool.execution_requests == []


def test_a2a_hitl_returns_scope_bound_pending_context(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_c_hitl"]
    tool = FakeToolEnforcement()
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, tool)
    payload = make_request(scenario, test_now)

    outcome = invoke(adapter, payload)

    assert outcome.status is DecisionStatus.HITL_REQUIRED
    assert outcome.pending_approval is True
    assert outcome.execution_permitted is False
    assert outcome.execution_attempted is False
    assert outcome.pending_context is not None
    assert outcome.pending_context.phase == "a2a"
    assert outcome.pending_context.initiating_user_id == scenario["user_id"]
    assert outcome.pending_context.source_agent_id == scenario["source_agent_id"]
    assert outcome.pending_context.workload_identity == (
        "spiffe://runtime-shield/workload/"
        + scenario["source_agent_id"].rsplit("/", 1)[-1]
    )
    assert outcome.pending_context.target_agent_id == scenario["target_agent_id"]
    assert outcome.pending_context.delegated_scopes == frozenset(scenario["scopes"])
    assert outcome.pending_context.expires_at == payload["expires_at"]
    assert tool.enforcement_requests == []
    assert tool.execution_requests == []


def test_tool_hitl_returns_scope_bound_pending_context_without_execution(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement(DecisionStatus.HITL_REQUIRED)
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, tool)

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.HITL_REQUIRED
    assert outcome.pending_approval is True
    assert outcome.execution_permitted is False
    assert outcome.execution_attempted is False
    assert outcome.pending_context is not None
    assert outcome.pending_context.phase == "tool_boundary"
    assert outcome.pending_context.effective_permissions == frozenset(
        scenario["scopes"]
    )
    assert len(tool.enforcement_requests) == 1
    assert tool.execution_requests == []


@pytest.mark.parametrize(
    "override",
    [
        {"source_agent_id": "not-a-trusted-agent-identity"},
        {"source_agent_id": "spiffe://runtime-shield/a2a-cti-agent"},
    ],
)
def test_invalid_identity_is_denied_before_tool_boundary(
    scenarios, test_now, opa_evaluator, override
):
    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement()
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, tool)

    outcome = invoke(adapter, make_request(scenario, test_now, **override))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.execution_permitted is False
    assert tool.enforcement_requests == []
    assert tool.execution_requests == []


@pytest.mark.parametrize("error", [TimeoutError("timeout"), OSError("unavailable")])
def test_tool_enforcement_errors_fail_closed(
    scenarios, test_now, opa_evaluator, error
):
    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement(enforce_error=error)
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, tool)

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "tool_enforcement_unavailable"
    assert outcome.execution_permitted is False
    assert outcome.execution_attempted is None
    assert tool.execution_requests == []


def test_stalled_tool_boundary_times_out_and_fails_closed(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement(enforce_delay=0.05)
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        tool,
        tool_timeout_seconds=0.001,
    )

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "tool_enforcement_unavailable"
    assert outcome.execution_attempted is None
    assert tool.execution_requests == []


@pytest.mark.parametrize(
    "tool",
    [
        FakeToolEnforcement(execution_error=TimeoutError("timeout")),
        FakeToolEnforcement(execution_delay=0.05),
    ],
)
def test_tool_handoff_failure_reports_unknown_execution_state(
    scenarios, test_now, opa_evaluator, tool
):
    scenario = scenarios["scenario_a_allow"]
    adapter, _ = build_adapter(
        scenario,
        test_now,
        opa_evaluator,
        tool,
        tool_timeout_seconds=0.001 if tool.execution_delay else 5.0,
    )

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "tool_enforcement_unavailable"
    assert outcome.execution_attempted is None
    assert len(tool.execution_requests) == 1


@pytest.mark.parametrize(
    ("override", "expected_reason"),
    [
        ({"scopes": ["soc:case:write"]}, "scope_not_granted"),
        ({"initiating_user_id": "synthetic-other-user"}, "initiating_user_mismatch"),
        (
            {"source_agent_id": "spiffe://runtime-shield/a2a-cti-agent"},
            "source_agent_mismatch",
        ),
    ],
)
def test_a2a_identity_and_scope_expansion_are_denied(
    scenarios, test_now, opa_evaluator, override, expected_reason
):
    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement()
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, tool)

    outcome = invoke(adapter, make_request(scenario, test_now, **override))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == expected_reason
    assert tool.enforcement_requests == []
    assert tool.execution_requests == []


@pytest.mark.parametrize(
    "override",
    [
        {"effective_permissions": frozenset({"soc:case:read", "soc:case:write"})},
        {"authorized_user_id": "another-user"},
        {"authorized_agent_id": "spiffe://runtime-shield/a2a-cti-agent"},
        {"authorized_workload_id": "spiffe://runtime-shield/workload/other"},
        {"authorized_target_agent_id": "spiffe://runtime-shield/a2a-cti-agent"},
        {"authorized_action": "soc.case.summary.write"},
        {"authorized_resource": "soc://cases/expanded"},
        {"authorized_audience": "other-audience"},
    ],
)
def test_tool_boundary_context_expansion_is_denied_before_execution(
    scenarios, test_now, opa_evaluator, override
):
    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement(execute_on_allow=False, **override)
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, tool)

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "tool_permission_expansion"
    assert outcome.execution_permitted is False
    assert outcome.execution_attempted is False
    assert tool.execution_requests == []


def test_replayed_request_is_rejected_before_second_tool_handoff(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement()
    adapter, _ = build_adapter(scenario, test_now, opa_evaluator, tool)
    payload = make_request(scenario, test_now)

    first = invoke(adapter, payload)
    replay = invoke(adapter, payload)

    assert first.status is DecisionStatus.ALLOW
    assert replay.status is DecisionStatus.DENY
    assert replay.reason_code == "replay_detected"
    assert len(tool.enforcement_requests) == 1
    assert len(tool.execution_requests) == 1


def test_enforcement_audit_keeps_trace_and_redacts_sensitive_values(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement()
    adapter, audit_sink = build_adapter(scenario, test_now, opa_evaluator, tool)

    outcome = invoke(adapter, make_request(scenario, test_now))
    event = audit_sink.events[-1].to_dict()
    serialized = json.dumps([item.to_dict() for item in audit_sink.events])

    assert outcome.status is DecisionStatus.ALLOW
    assert event["stage"] == "tool_boundary"
    assert event["trace_id"] == TRACE_ID
    assert event["a2a_decision"] == DecisionStatus.ALLOW.value
    assert event["tool_decision"] == DecisionStatus.ALLOW.value
    assert event["workload_ref"] is not None
    assert event["action"] == scenario["action"]
    assert event["tool_name"] == "a2a.test.case_summary"
    assert event["effective_permission_count"] == len(scenario["scopes"])
    assert event["execution_authorized"] is True
    assert event["execution_attempted"] is True
    assert event["execution_succeeded"] is True
    assert TEST_TOKEN not in serialized
    assert scenario["user_id"] not in serialized
    assert scenario["source_agent_id"] not in serialized
    expected_workload = (
        "spiffe://runtime-shield/workload/"
        + scenario["source_agent_id"].rsplit("/", 1)[-1]
    )
    assert expected_workload not in serialized
    assert scenario["resource"] not in serialized
    assert scenarios["synthetic_case_record"]["summary"] not in serialized


def test_audit_failure_blocks_tool_handoff(scenarios, test_now, opa_evaluator):
    class FailingAuditSink:
        def record(self, event):
            raise OSError("audit unavailable")

    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement()
    adapter, _ = build_adapter(
        scenario, test_now, opa_evaluator, tool, audit_sink=FailingAuditSink()
    )

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "enforcement_audit_failed"
    assert tool.enforcement_requests == []
    assert tool.execution_requests == []


def test_final_audit_failure_preserves_uncertain_execution_state(
    scenarios, test_now, opa_evaluator
):
    class FailFinalAuditSink:
        def __init__(self):
            self.calls = 0

        def record(self, event):
            self.calls += 1
            if self.calls == 2:
                raise OSError("final audit unavailable")

    scenario = scenarios["scenario_a_allow"]
    tool = FakeToolEnforcement()
    adapter, _ = build_adapter(
        scenario, test_now, opa_evaluator, tool, audit_sink=FailFinalAuditSink()
    )

    outcome = invoke(adapter, make_request(scenario, test_now))

    assert outcome.status is DecisionStatus.DENY
    assert outcome.reason_code == "enforcement_audit_failed"
    assert outcome.execution_attempted is True
    assert outcome.execution_succeeded is True
    assert len(tool.execution_requests) == 1
