"""Synthetic-only end-to-end A2A and Runtime Shield development flow."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from src.a2a.approval import (
    ApprovalAction,
    ApprovalWorkflow,
    FixtureApproverAuthenticator,
    InMemoryApprovalWorkflow,
    SimulatedApprover,
)
from src.a2a.audit import InMemoryAuditSink
from src.a2a.authorization import A2AAuthorizer
from src.a2a.enforcement import (
    A2AEnforcementAdapter,
    InMemoryEnforcementAuditSink,
)
from src.a2a.gateway_adapter import (
    GatewayOperationExecutor,
    GatewayToolEnforcement,
)
from src.a2a.identity import (
    AuthenticatedCaller,
    CallerAuthenticator,
    FixtureAuthenticator,
)
from src.a2a.runtime_shield_gateway import (
    OpaCli,
    RuntimeShieldGatewayPolicyRiskEvaluator,
    RuntimeShieldRiskLedger,
)
from src.a2a.persistent_development import (
    PersistentApprovalWorkflow,
    PersistentDevelopmentState,
)
from src.a2a.telemetry import A2ATelemetryAdapter, InMemoryTelemetrySink
from src.a2a.tool_mapping import (
    A2AToolMapper,
    A2AToolMapping,
    ToolRegistry,
)


DEVELOPMENT_CREDENTIAL = "synthetic-a2a-development-token"
DEVELOPMENT_APPROVER_CREDENTIAL = "synthetic-a2a-approver-token"
DEVELOPMENT_APPROVER_ID = "synthetic-independent-approver"
DEVELOPMENT_TRACE_ID = "4c3e0cfd61654c9484671640d54e9a1d"

_CASE_SUMMARY_TOOL = "a2a.test.case_summary"
_HOST_ISOLATION_TOOL = "a2a.test.host_isolation_simulation"
_GATEWAY_DENY_TOOL = "a2a.test.gateway_denied"


class SyntheticToolRegistry(ToolRegistry):
    def __init__(self, tool_names: set[str]) -> None:
        self._tool_names = frozenset(tool_names)

    def is_registered(self, tool_name: str) -> bool:
        return tool_name in self._tool_names


class SyntheticSocExecutor:
    """Records safe synthetic actions without retaining arguments or contacting tools."""

    def __init__(self) -> None:
        self.executions: list[tuple[str, str, str]] = []

    async def execute(self, request: Any) -> bool:
        if request.tool_name not in {_CASE_SUMMARY_TOOL, _HOST_ISOLATION_TOOL}:
            raise ValueError("tool is outside the synthetic executor allowlist")
        self.executions.append(
            (request.request_id, request.tool_name, request.action)
        )
        return True


@dataclass(frozen=True)
class DevelopmentFlow:
    adapter: A2AEnforcementAdapter
    gateway: GatewayToolEnforcement
    executor: GatewayOperationExecutor
    approval_workflow: ApprovalWorkflow
    authorization_audit: InMemoryAuditSink
    enforcement_audit: InMemoryEnforcementAuditSink
    telemetry_sink: InMemoryTelemetrySink
    telemetry: A2ATelemetryAdapter


def build_development_flow(
    scenario: Mapping[str, Any],
    now: datetime,
    a2a_evaluator: Any,
    *,
    gateway_opa: OpaCli | None = None,
    gateway_tool_name: str | None = None,
    gateway_evaluator: Any | None = None,
    risk_ledger: RuntimeShieldRiskLedger | None = None,
    caller_authenticator: CallerAuthenticator | None = None,
    tool_mappings: Sequence[A2AToolMapping] | None = None,
    trace_id_provider: Callable[[], str | None] | None = None,
    clock: Callable[[], datetime] | None = None,
    trace_id: str = DEVELOPMENT_TRACE_ID,
    persistent_state: PersistentDevelopmentState | None = None,
    tool_executor: GatewayOperationExecutor | None = None,
) -> DevelopmentFlow:
    """Compose the A2A adapter with an explicit synthetic or Gateway executor."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("development flow clock must be timezone aware")
    fixed_clock = clock or (lambda: now)
    if gateway_evaluator is not None and gateway_opa is not None:
        raise ValueError("select either a Gateway evaluator or its OPA CLI")

    is_isolation = scenario["action"] == "soc.host.isolate"
    tool_name = gateway_tool_name or (
        _HOST_ISOLATION_TOOL if is_isolation else _CASE_SUMMARY_TOOL
    )
    arguments = (
        {"host_id": "LM-A2A-HOST-001"}
        if is_isolation
        else {"case_id": "LM-A2A-CASE-001"}
    )
    if tool_mappings is None:
        if tool_executor is not None:
            raise ValueError("an injected Gateway executor requires explicit mappings")
        mappings = (
            A2AToolMapping(
                action=scenario["action"],
                target_agent_id=scenario["target_agent_id"],
                resource=scenario["resource"],
                tool_name=tool_name,
                required_scopes=frozenset(scenario["scopes"]),
                arguments=arguments,
                synthetic=True,
            ),
        )
    else:
        mappings = tuple(tool_mappings)
    if not mappings:
        raise ValueError("development flow requires at least one tool mapping")
    if tool_executor is None:
        if any(not mapping.synthetic for mapping in mappings):
            raise ValueError(
                "non-synthetic mappings require an explicitly injected Gateway executor"
            )
        executor: GatewayOperationExecutor = SyntheticSocExecutor()
    else:
        if any(mapping.synthetic for mapping in mappings):
            raise ValueError(
                "synthetic mappings cannot be sent to an injected Gateway executor"
            )
        executor = tool_executor
    registered_tools = {mapping.tool_name for mapping in mappings}
    registry = SyntheticToolRegistry(registered_tools)
    mapper = A2AToolMapper(registry, mappings, allow_synthetic=True)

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
    authorization_audit = InMemoryAuditSink()
    authorizer = A2AAuthorizer(
        caller_authenticator
        if caller_authenticator is not None
        else FixtureAuthenticator({DEVELOPMENT_CREDENTIAL: caller}),
        a2a_evaluator,
        authorization_audit,
        clock=fixed_clock,
        replay_guard=persistent_state,
    )

    telemetry_sink = InMemoryTelemetrySink()
    telemetry = A2ATelemetryAdapter(
        telemetry_sink,
        clock=fixed_clock,
        reference_key=b"synthetic-a2a-telemetry-reference",
    )
    approver = SimulatedApprover(
        DEVELOPMENT_APPROVER_ID,
        frozenset({"a2a:approve"}),
        now + timedelta(hours=1),
    )
    approver_authenticator = FixtureApproverAuthenticator(
        {DEVELOPMENT_APPROVER_CREDENTIAL: approver}
    )
    approval_workflow = (
        PersistentApprovalWorkflow(
            persistent_state,
            approver_authenticator,
            telemetry=telemetry,
            clock=fixed_clock,
        )
        if persistent_state is not None
        else InMemoryApprovalWorkflow(
            approver_authenticator,
            telemetry=telemetry,
            clock=fixed_clock,
        )
    )

    if gateway_evaluator is None:
        if gateway_opa is None:
            raise ValueError("Gateway OPA CLI evaluator is required")
        gateway_evaluator = RuntimeShieldGatewayPolicyRiskEvaluator(
            gateway_opa, risk_ledger=risk_ledger
        )
    gateway = GatewayToolEnforcement(
        gateway_evaluator,
        registry,
        executor,
        clock=fixed_clock,
        execution_state_store=persistent_state,
    )
    enforcement_audit = InMemoryEnforcementAuditSink()
    adapter = A2AEnforcementAdapter(
        authorizer,
        gateway,
        mapper,
        enforcement_audit,
        trace_id_provider=(
            trace_id_provider
            if trace_id_provider is not None
            else lambda: trace_id
        ),
        approval_workflow=approval_workflow,
        telemetry=telemetry,
        tool_timeout_seconds=10,
    )
    return DevelopmentFlow(
        adapter=adapter,
        gateway=gateway,
        executor=executor,
        approval_workflow=approval_workflow,
        authorization_audit=authorization_audit,
        enforcement_audit=enforcement_audit,
        telemetry_sink=telemetry_sink,
        telemetry=telemetry,
    )


def build_synthetic_delegation(
    scenario: Mapping[str, Any],
    now: datetime,
    *,
    request_id: str,
    grant_id: str,
    lifetime: timedelta = timedelta(minutes=2),
) -> dict[str, Any]:
    if lifetime <= timedelta(0):
        raise ValueError("delegation lifetime must be positive")
    return {
        "request_id": request_id,
        "grant_id": grant_id,
        "initiating_user_id": scenario["user_id"],
        "source_agent_id": scenario["source_agent_id"],
        "target_agent_id": scenario["target_agent_id"],
        "action": scenario["action"],
        "resource": scenario["resource"],
        "scopes": scenario["scopes"],
        "audience": scenario["audience"],
        "issued_at": now - timedelta(seconds=1),
        "expires_at": now + lifetime,
    }


async def approve_pending(
    flow: DevelopmentFlow,
    approval_id: str,
    *,
    approve: bool,
) -> None:
    record = await flow.approval_workflow.get(approval_id)
    await flow.approval_workflow.decide(
        approval_id,
        DEVELOPMENT_APPROVER_CREDENTIAL,
        ApprovalAction.APPROVE if approve else ApprovalAction.DENY,
        approved_operation=record.operation if approve else None,
    )
