"""Opt-in A2A handoff to an injected tool-enforcement boundary."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, replace
from datetime import datetime
import hashlib
import hmac
import logging
import math
import re
import secrets
from typing import Any, Callable, Protocol, runtime_checkable
from src.a2a.approval import (
    ApprovalRecord,
    ApprovalStateError,
    ApprovalStatus,
    ApprovalWorkflow,
    ApprovedOperation,
    PendingApprovalContext,
    operation_fingerprint,
)
from src.a2a.authorization import A2AAuthorizer, TrustedA2AApproval
from src.a2a.decision import AuthorizationDecision, DecisionStatus
from src.a2a.delegation import DelegationRequest
from src.a2a.telemetry import A2ATelemetryAdapter
from src.a2a.tool_mapping import (
    A2AToolMapper,
    AuthorizedDelegation,
    ConstrainedToolRequest,
    ToolMappingError,
)


logger = logging.getLogger(__name__)
_AUDIT_KEY = secrets.token_bytes(32)
_TRACE_ID_PATTERN = re.compile(r"\A[0-9a-f]{32}\Z")
_REASON_PATTERN = re.compile(r"\A[a-z][a-z0-9_.-]{0,95}\Z")


def _reference(value: str | None) -> str | None:
    if not value:
        return None
    return hmac.digest(_AUDIT_KEY, value.encode("utf-8"), hashlib.sha256).hex()[:16]


@dataclass(frozen=True)
class ToolBoundaryDecision:
    request_id: str
    grant_id: str
    trace_id: str | None
    status: DecisionStatus
    reason_code: str
    policy_id: str
    authorized_user_id: str
    authorized_agent_id: str
    authorized_workload_id: str
    authorized_target_agent_id: str
    authorized_audience: str
    authorized_action: str
    authorized_resource: str
    effective_permissions: frozenset[str]
    risk_delta: int
    risk_classification: str
    quarantine: bool
    hitl_required: bool

    def __post_init__(self) -> None:
        if not isinstance(self.status, DecisionStatus):
            raise ValueError("tool boundary status is invalid")
        if (
            not isinstance(self.reason_code, str)
            or _REASON_PATTERN.fullmatch(self.reason_code) is None
            or not isinstance(self.policy_id, str)
            or _REASON_PATTERN.fullmatch(self.policy_id) is None
        ):
            raise ValueError("tool boundary decision metadata is invalid")
        if not all(
            (
                self.request_id,
                self.grant_id,
                self.authorized_user_id,
                self.authorized_agent_id,
                self.authorized_workload_id,
                self.authorized_target_agent_id,
                self.authorized_audience,
                self.authorized_action,
                self.authorized_resource,
            )
        ):
            raise ValueError("tool boundary identity context is missing")
        if self.trace_id is not None and (
            not isinstance(self.trace_id, str)
            or _TRACE_ID_PATTERN.fullmatch(self.trace_id) is None
        ):
            raise ValueError("tool boundary trace context is invalid")
        if type(self.risk_delta) is not int or self.risk_delta < 0:
            raise ValueError("tool boundary risk delta is invalid")
        if self.risk_classification not in {"low", "medium", "high", "critical"}:
            raise ValueError("tool boundary risk classification is invalid")
        if type(self.quarantine) is not bool or type(self.hitl_required) is not bool:
            raise ValueError("tool boundary enforcement flags are invalid")
        if self.hitl_required is not (self.status is DecisionStatus.HITL_REQUIRED):
            raise ValueError("tool boundary HITL state is inconsistent")
        permissions = frozenset(self.effective_permissions)
        if any(not isinstance(permission, str) or not permission for permission in permissions):
            raise ValueError("tool boundary permissions are invalid")
        object.__setattr__(self, "effective_permissions", permissions)


@dataclass(frozen=True)
class ToolBoundaryResult:
    decision: ToolBoundaryDecision
    execution_attempted: bool
    execution_succeeded: bool | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.decision, ToolBoundaryDecision):
            raise ValueError("tool boundary result has no valid decision")
        if type(self.execution_attempted) is not bool:
            raise ValueError("tool boundary execution state is invalid")
        if self.execution_attempted and self.execution_succeeded is not None and type(
            self.execution_succeeded
        ) is not bool:
            raise ValueError("tool boundary execution result is invalid")
        if not self.execution_attempted and self.execution_succeeded is not None:
            raise ValueError("unattempted execution cannot have a success result")


class ExistingToolEnforcement(Protocol):
    """Atomic port to the existing policy-and-execution flow; no live adapter exists."""

    async def enforce(
        self, request: ConstrainedToolRequest
    ) -> ToolBoundaryResult:
        """Reauthorize the exact request and execute only within that same boundary call."""


@runtime_checkable
class ApprovalAwareToolEnforcement(Protocol):
    async def enforce_after_approval(
        self, request: ConstrainedToolRequest, approval_record: ApprovalRecord
    ) -> ToolBoundaryResult:
        """Reauthorize an approved tool-boundary operation before execution."""


class GatewayPolicyEvaluationError(RuntimeError):
    """The isolated Runtime Shield policy evaluator failed."""


class GatewayRiskEvaluationError(RuntimeError):
    """The isolated Runtime Shield risk evaluator failed."""


@dataclass(frozen=True)
class EnforcementAuditEvent:
    stage: str
    trace_id: str | None
    request_id: str | None
    grant_id: str | None
    a2a_decision: str
    a2a_reason_code: str
    tool_decision: str | None
    tool_reason_code: str | None
    final_decision: str
    final_reason_code: str
    subject_ref: str | None
    source_agent_ref: str | None
    workload_ref: str | None
    target_agent_ref: str | None
    resource_ref: str | None
    action: str | None
    tool_name: str | None
    risk_delta: int | None
    risk_classification: str | None
    quarantine: bool | None
    delegated_scope_count: int
    effective_permission_count: int
    execution_authorized: bool
    execution_attempted: bool | None
    execution_succeeded: bool | None

    def to_dict(self) -> dict[str, object]:
        return {
            "event": "a2a.tool_enforcement",
            "stage": self.stage,
            "trace_id": self.trace_id,
            "request_id": self.request_id,
            "grant_id": self.grant_id,
            "a2a_decision": self.a2a_decision,
            "a2a_reason_code": self.a2a_reason_code,
            "tool_decision": self.tool_decision,
            "tool_reason_code": self.tool_reason_code,
            "final_decision": self.final_decision,
            "final_reason_code": self.final_reason_code,
            "subject_ref": self.subject_ref,
            "source_agent_ref": self.source_agent_ref,
            "workload_ref": self.workload_ref,
            "target_agent_ref": self.target_agent_ref,
            "resource_ref": self.resource_ref,
            "action": self.action,
            "tool_name": self.tool_name,
            "risk_delta": self.risk_delta,
            "risk_classification": self.risk_classification,
            "quarantine": self.quarantine,
            "delegated_scope_count": self.delegated_scope_count,
            "effective_permission_count": self.effective_permission_count,
            "execution_authorized": self.execution_authorized,
            "execution_attempted": self.execution_attempted,
            "execution_succeeded": self.execution_succeeded,
        }


class EnforcementAuditSink(Protocol):
    def record(self, event: EnforcementAuditEvent) -> None:
        """Persist a redacted enforcement event or raise if recording fails."""


class InMemoryEnforcementAuditSink:
    """Test sink that retains redacted events only in the current process."""

    def __init__(self) -> None:
        self.events: list[EnforcementAuditEvent] = []

    def record(self, event: EnforcementAuditEvent) -> None:
        self.events.append(event)


@dataclass(frozen=True)
class EnforcementOutcome:
    status: DecisionStatus
    reason_code: str
    request_id: str | None
    execution_permitted: bool
    pending_approval: bool
    execution_attempted: bool | None = False
    pending_context: PendingApprovalContext | None = None
    execution_succeeded: bool | None = None
    approval_id: str | None = None


class A2AEnforcementAdapter:
    """Authorize delegation, map it explicitly, then use one atomic tool boundary."""

    def __init__(
        self,
        authorizer: A2AAuthorizer,
        tool_enforcement: ExistingToolEnforcement,
        tool_mapper: A2AToolMapper,
        audit_sink: EnforcementAuditSink,
        *,
        trace_id_provider: Callable[[], str | None] | None = None,
        tool_timeout_seconds: float = 5.0,
        approval_workflow: ApprovalWorkflow | None = None,
        telemetry: A2ATelemetryAdapter | None = None,
        approval_timeout_seconds: float = 2.0,
    ) -> None:
        if not math.isfinite(tool_timeout_seconds) or tool_timeout_seconds <= 0:
            raise ValueError("tool_timeout_seconds must be finite and positive")
        if not math.isfinite(approval_timeout_seconds) or approval_timeout_seconds <= 0:
            raise ValueError("approval_timeout_seconds must be finite and positive")
        self._authorizer = authorizer
        self._tool_enforcement = tool_enforcement
        self._tool_mapper = tool_mapper
        self._audit_sink = audit_sink
        self._trace_id_provider = trace_id_provider or (lambda: None)
        self._tool_timeout_seconds = tool_timeout_seconds
        self._approval_workflow = approval_workflow
        self._telemetry = telemetry
        self._approval_timeout_seconds = approval_timeout_seconds

    async def enforce(self, credential: str, payload: Any) -> EnforcementOutcome:
        return await self._enforce(credential, payload)

    async def resume(
        self, credential: str, payload: Any, approval_id: str
    ) -> EnforcementOutcome:
        if self._approval_workflow is None:
            return self._finish(
                EnforcementOutcome(
                    DecisionStatus.DENY,
                    "approval_workflow_unavailable",
                    None,
                    False,
                    False,
                ),
                None,
                stage="hitl",
                trace_id=None,
            )
        try:
            record = await asyncio.wait_for(
                self._approval_workflow.get(approval_id),
                timeout=self._approval_timeout_seconds,
            )
        except ApprovalStateError as exc:
            return self._finish(
                EnforcementOutcome(
                    DecisionStatus.DENY, exc.reason_code, None, False, False
                ),
                None,
                stage="hitl",
                trace_id=None,
            )
        except Exception:
            logger.error("A2A approval service unavailable; resumption denied")
            return self._finish(
                EnforcementOutcome(
                    DecisionStatus.DENY,
                    "approval_service_unavailable",
                    None,
                    False,
                    False,
                    approval_id=approval_id,
                ),
                None,
                stage="hitl",
                trace_id=None,
            )
        if not isinstance(record, ApprovalRecord):
            logger.error("A2A approval service returned an invalid ticket")
            return self._finish(
                EnforcementOutcome(
                    DecisionStatus.DENY,
                    "approval_service_unavailable",
                    None,
                    False,
                    False,
                    approval_id=approval_id,
                ),
                None,
                stage="hitl",
                trace_id=None,
            )
        if record.status is not ApprovalStatus.APPROVED:
            reason_code = (
                "approval_not_approved"
                if record.status is ApprovalStatus.PENDING
                else f"approval_{record.status.value.lower()}"
            )
            return self._finish(
                EnforcementOutcome(
                    DecisionStatus.DENY,
                    reason_code,
                    record.context.request_id,
                    False,
                    False,
                    pending_context=record.context,
                    approval_id=approval_id,
                ),
                None,
                stage="hitl",
                trace_id=record.context.trace_id,
                approval_record=record,
            )
        try:
            original_request = DelegationRequest.model_validate(payload)
        except (TypeError, ValueError):
            return self._finish(
                EnforcementOutcome(
                    DecisionStatus.DENY,
                    "approval_context_mismatch",
                    record.context.request_id,
                    False,
                    False,
                    approval_id=approval_id,
                ),
                None,
                stage="hitl",
                trace_id=record.context.trace_id,
                approval_record=record,
            )
        if not self._request_matches_context(record.context, original_request):
            return self._finish(
                EnforcementOutcome(
                    DecisionStatus.DENY,
                    "approval_context_mismatch",
                    record.context.request_id,
                    False,
                    False,
                    approval_id=approval_id,
                ),
                None,
                stage="hitl",
                trace_id=record.context.trace_id,
                approval_record=record,
            )
        resume_payload = original_request.model_dump(mode="python")
        return await self._enforce(
            credential,
            resume_payload,
            approval_record=record,
            original_request=original_request,
            trusted_approval=self._trusted_approval(record),
            resume_approval_id=record.approval_id,
            trace_id_override=record.context.trace_id,
            use_trace_override=True,
        )

    @staticmethod
    def _trusted_approval(
        record: ApprovalRecord,
    ) -> TrustedA2AApproval | None:
        try:
            return record.trusted_a2a_approval()
        except Exception:
            logger.error("A2A approval context is invalid; resumption denied")
            return None

    async def _enforce(
        self,
        credential: str,
        payload: Any,
        *,
        approval_record: ApprovalRecord | None = None,
        original_request: DelegationRequest | None = None,
        trusted_approval: TrustedA2AApproval | None = None,
        resume_approval_id: str | None = None,
        trace_id_override: str | None = None,
        use_trace_override: bool = False,
    ) -> EnforcementOutcome:
        try:
            trace_id = (
                trace_id_override if use_trace_override else self._trace_id()
            )
            if trace_id is not None and _TRACE_ID_PATTERN.fullmatch(trace_id) is None:
                raise ValueError("trace context is invalid")
        except Exception:
            logger.error("Trace context unavailable or invalid; tool handoff denied")
            return self._finish(
                EnforcementOutcome(
                    DecisionStatus.DENY,
                    "trace_context_unavailable",
                    None,
                    False,
                    False,
                ),
                None,
                stage="context",
                trace_id=None,
                approval_record=approval_record,
            )

        try:
            a2a_decision = self._authorizer.authorize(
                credential,
                payload,
                trusted_approval=trusted_approval,
                resume_approval_id=resume_approval_id,
            )
        except Exception:
            logger.error("A2A authorization raised; tool handoff denied")
            return self._finish(
                EnforcementOutcome(
                    DecisionStatus.DENY,
                    "a2a_authorization_failed",
                    None,
                    False,
                    False,
                ),
                None,
                stage="a2a",
                trace_id=trace_id,
                approval_record=approval_record,
            )

        if a2a_decision.status is not DecisionStatus.ALLOW:
            outcome = self._outcome_from_decision(a2a_decision, trace_id)
            if approval_record is not None:
                if a2a_decision.reason_code != "replay_detected":
                    await self._invalidate_approval(
                        approval_record, "reauthorization_changed"
                    )
                outcome = EnforcementOutcome(
                    DecisionStatus.DENY,
                    (
                        "approval_reauthorization_failed"
                        if a2a_decision.reason_code != "replay_detected"
                        else "replay_detected"
                    ),
                    a2a_decision.request_id,
                    False,
                    False,
                    approval_id=approval_record.approval_id,
                )
                return self._finish(
                    outcome,
                    a2a_decision,
                    stage="a2a",
                    trace_id=trace_id,
                    approval_record=approval_record,
                )
            if outcome.status is DecisionStatus.HITL_REQUIRED:
                pending_operation, mapping_reason = self._pending_operation(
                    outcome.pending_context
                )
                if pending_operation is None:
                    return self._finish(
                        EnforcementOutcome(
                            DecisionStatus.DENY,
                            mapping_reason,
                            a2a_decision.request_id,
                            False,
                            False,
                        ),
                        a2a_decision,
                        stage="mapping",
                        trace_id=trace_id,
                    )
                outcome = await self._attach_pending_approval(
                    outcome, pending_operation
                )
            return self._finish(
                outcome,
                a2a_decision,
                stage="a2a",
                trace_id=trace_id,
                approval_record=approval_record,
            )

        delegation = self._build_authorized_delegation(a2a_decision, trace_id)
        if delegation is None:
            return self._finish(
                EnforcementOutcome(
                    DecisionStatus.DENY,
                    "authorized_context_incomplete",
                    a2a_decision.request_id,
                    False,
                    False,
                ),
                a2a_decision,
                stage="mapping",
                trace_id=trace_id,
                approval_record=approval_record,
            )

        try:
            tool_request = self._tool_mapper.map(delegation)
        except ToolMappingError as exc:
            if approval_record is not None:
                await self._invalidate_approval(
                    approval_record, "approved_operation_changed"
                )
            return self._finish(
                EnforcementOutcome(
                    DecisionStatus.DENY,
                    exc.reason_code,
                    a2a_decision.request_id,
                    False,
                    False,
                ),
                a2a_decision,
                stage="mapping",
                trace_id=trace_id,
                approval_record=approval_record,
            )

        if approval_record is not None:
            if not self._decision_matches_context(
                approval_record.context, a2a_decision
            ):
                return self._finish(
                    EnforcementOutcome(
                        DecisionStatus.DENY,
                        "approval_identity_mismatch",
                        a2a_decision.request_id,
                        False,
                        False,
                        approval_id=approval_record.approval_id,
                    ),
                    a2a_decision,
                    tool_request=tool_request,
                    stage="mapping",
                    trace_id=trace_id,
                    approval_record=approval_record,
                )
            approved_operation = approval_record.operation
            mapped_operation = self._operation_from_tool_request(
                tool_request, approved_operation.effective_permissions
            )
            if (
                approved_operation.tool_name is None
                or not approved_operation.effective_permissions
                or operation_fingerprint(mapped_operation)
                != approval_record.operation_fingerprint
            ):
                await self._invalidate_approval(
                    approval_record, "approved_operation_changed"
                )
                return self._finish(
                    EnforcementOutcome(
                        DecisionStatus.DENY,
                        "approved_operation_mismatch",
                        a2a_decision.request_id,
                        False,
                        False,
                        approval_id=approval_record.approval_id,
                    ),
                    a2a_decision,
                    tool_request=tool_request,
                    stage="mapping",
                    trace_id=trace_id,
                    approval_record=approval_record,
                )
            tool_request = replace(
                tool_request,
                delegated_scopes=approved_operation.effective_permissions,
            )

        preflight = self._finish(
            EnforcementOutcome(
                DecisionStatus.ALLOW,
                "a2a_delegation_allowed",
                a2a_decision.request_id,
                False,
                False,
            ),
            a2a_decision,
            tool_request=tool_request,
            stage="preflight",
            trace_id=trace_id,
            approval_record=approval_record,
        )
        if preflight.status is not DecisionStatus.ALLOW:
            return preflight

        if approval_record is not None:
            if self._approval_workflow is None or original_request is None:
                return self._finish(
                    EnforcementOutcome(
                        DecisionStatus.DENY,
                        "approval_workflow_unavailable",
                        a2a_decision.request_id,
                        False,
                        False,
                        approval_id=approval_record.approval_id,
                    ),
                    a2a_decision,
                    tool_request=tool_request,
                    stage="hitl",
                    trace_id=trace_id,
                    approval_record=approval_record,
                )
            verified_context = self._pending_context(
                a2a_decision,
                trace_id,
                phase="tool_boundary",
                policy_id=a2a_decision.policy_id,
                reason_code="reauthorized",
                effective_permissions=approval_record.operation.effective_permissions,
            )
            if verified_context is None:
                return self._finish(
                    EnforcementOutcome(
                        DecisionStatus.DENY,
                        "approval_context_invalid",
                        a2a_decision.request_id,
                        False,
                        False,
                        approval_id=approval_record.approval_id,
                    ),
                    a2a_decision,
                    tool_request=tool_request,
                    stage="hitl",
                    trace_id=trace_id,
                    approval_record=approval_record,
                )
            try:
                await asyncio.wait_for(
                    self._approval_workflow.consume(
                        approval_record.approval_id,
                        original_request,
                        verified_context,
                        self._operation_from_tool_request(
                            tool_request,
                            approval_record.operation.effective_permissions,
                        ),
                    ),
                    timeout=self._approval_timeout_seconds,
                )
            except ApprovalStateError as exc:
                return self._finish(
                    EnforcementOutcome(
                        DecisionStatus.DENY,
                        exc.reason_code,
                        a2a_decision.request_id,
                        False,
                        False,
                        approval_id=approval_record.approval_id,
                    ),
                    a2a_decision,
                    tool_request=tool_request,
                    stage="hitl",
                    trace_id=trace_id,
                    approval_record=approval_record,
                )
            except Exception:
                logger.error("A2A approval consumption failed; tool handoff denied")
                return self._finish(
                    EnforcementOutcome(
                        DecisionStatus.DENY,
                        "approval_service_unavailable",
                        a2a_decision.request_id,
                        False,
                        False,
                        approval_id=approval_record.approval_id,
                    ),
                    a2a_decision,
                    tool_request=tool_request,
                    stage="hitl",
                    trace_id=trace_id,
                    approval_record=approval_record,
                )

        try:
            if (
                approval_record is not None
                and approval_record.context.phase == "tool_boundary"
                and isinstance(
                    self._tool_enforcement, ApprovalAwareToolEnforcement
                )
            ):
                boundary_call = self._tool_enforcement.enforce_after_approval(
                    tool_request, approval_record
                )
            else:
                boundary_call = self._tool_enforcement.enforce(tool_request)
            boundary_result = await asyncio.wait_for(
                boundary_call, timeout=self._tool_timeout_seconds
            )
            if not isinstance(boundary_result, ToolBoundaryResult):
                raise TypeError("tool boundary returned an invalid result")
        except (asyncio.TimeoutError, TimeoutError):
            logger.error("Tool enforcement timed out; handoff denied")
            return self._finish(
                EnforcementOutcome(
                    DecisionStatus.DENY,
                    "tool_enforcement_unavailable",
                    a2a_decision.request_id,
                    False,
                    False,
                    execution_attempted=None,
                ),
                a2a_decision,
                tool_request=tool_request,
                stage="tool_boundary",
                trace_id=trace_id,
                approval_record=approval_record,
            )
        except Exception:
            logger.error("Tool enforcement failed; handoff denied")
            return self._finish(
                EnforcementOutcome(
                    DecisionStatus.DENY,
                    "tool_enforcement_unavailable",
                    a2a_decision.request_id,
                    False,
                    False,
                    execution_attempted=None,
                ),
                a2a_decision,
                tool_request=tool_request,
                stage="tool_boundary",
                trace_id=trace_id,
                approval_record=approval_record,
            )

        tool_decision = boundary_result.decision
        if not self._tool_context_matches(tool_request, tool_decision):
            return self._finish(
                EnforcementOutcome(
                    DecisionStatus.DENY,
                    "tool_permission_expansion",
                    a2a_decision.request_id,
                    False,
                    False,
                    execution_attempted=boundary_result.execution_attempted,
                    execution_succeeded=boundary_result.execution_succeeded,
                ),
                a2a_decision,
                tool_request=tool_request,
                tool_decision=tool_decision,
                stage="tool_boundary",
                trace_id=trace_id,
                approval_record=approval_record,
            )

        if tool_decision.status is not DecisionStatus.ALLOW:
            if boundary_result.execution_attempted:
                outcome = EnforcementOutcome(
                    DecisionStatus.DENY,
                    "tool_boundary_contract_violation",
                    a2a_decision.request_id,
                    False,
                    False,
                    execution_attempted=True,
                    execution_succeeded=boundary_result.execution_succeeded,
                )
            elif tool_decision.status is DecisionStatus.HITL_REQUIRED:
                if (
                    approval_record is not None
                    and approval_record.context.phase == "tool_boundary"
                ):
                    outcome = EnforcementOutcome(
                        DecisionStatus.DENY,
                        "gateway_reauthorization_requires_hitl",
                        a2a_decision.request_id,
                        False,
                        False,
                        execution_attempted=False,
                        approval_id=approval_record.approval_id,
                    )
                    return self._finish(
                        outcome,
                        a2a_decision,
                        tool_request=tool_request,
                        tool_decision=tool_decision,
                        stage="tool_boundary",
                        trace_id=trace_id,
                        approval_record=approval_record,
                    )
                pending_context = self._pending_context(
                    a2a_decision,
                    trace_id,
                    phase="tool_boundary",
                    policy_id=tool_decision.policy_id,
                    reason_code=tool_decision.reason_code,
                    effective_permissions=tool_decision.effective_permissions,
                    a2a_approval=trusted_approval,
                )
                outcome = (
                    EnforcementOutcome(
                        DecisionStatus.HITL_REQUIRED,
                        tool_decision.reason_code,
                        a2a_decision.request_id,
                        False,
                        True,
                        pending_context=pending_context,
                    )
                    if pending_context is not None
                    else EnforcementOutcome(
                        DecisionStatus.DENY,
                        "pending_context_invalid",
                        a2a_decision.request_id,
                        False,
                        False,
                    )
                )
                if outcome.pending_context is not None:
                    outcome = await self._attach_pending_approval(
                        outcome,
                        self._operation_from_tool_request(
                            tool_request, tool_decision.effective_permissions
                        ),
                    )
            else:
                outcome = EnforcementOutcome(
                    DecisionStatus.DENY,
                    tool_decision.reason_code,
                    a2a_decision.request_id,
                    False,
                    False,
                    execution_attempted=boundary_result.execution_attempted,
                    execution_succeeded=boundary_result.execution_succeeded,
                    approval_id=(
                        approval_record.approval_id
                        if approval_record is not None
                        else None
                    ),
                )
            return self._finish(
                outcome,
                a2a_decision,
                tool_request=tool_request,
                tool_decision=tool_decision,
                stage="tool_boundary",
                trace_id=trace_id,
                approval_record=approval_record,
            )

        if not boundary_result.execution_attempted:
            outcome = EnforcementOutcome(
                DecisionStatus.DENY,
                "tool_execution_not_attempted",
                a2a_decision.request_id,
                False,
                False,
                execution_attempted=False,
                approval_id=(
                    approval_record.approval_id
                    if approval_record is not None
                    else None
                ),
            )
        elif boundary_result.execution_succeeded is True:
            outcome = EnforcementOutcome(
                DecisionStatus.ALLOW,
                tool_decision.reason_code,
                a2a_decision.request_id,
                True,
                False,
                execution_attempted=True,
                execution_succeeded=True,
                approval_id=(
                    approval_record.approval_id
                    if approval_record is not None
                    else None
                ),
            )
        else:
            outcome = EnforcementOutcome(
                DecisionStatus.DENY,
                (
                    "tool_execution_failed"
                    if boundary_result.execution_succeeded is False
                    else "tool_execution_unknown"
                ),
                a2a_decision.request_id,
                False,
                False,
                execution_attempted=True,
                execution_succeeded=boundary_result.execution_succeeded,
                approval_id=(
                    approval_record.approval_id
                    if approval_record is not None
                    else None
                ),
            )
        return self._finish(
            outcome,
            a2a_decision,
            tool_request=tool_request,
            tool_decision=tool_decision,
            stage="tool_boundary",
            trace_id=trace_id,
            approval_record=approval_record,
        )

    def _trace_id(self) -> str | None:
        trace_id = self._trace_id_provider()
        if trace_id is not None and (
            not isinstance(trace_id, str)
            or _TRACE_ID_PATTERN.fullmatch(trace_id) is None
        ):
            raise ValueError("trace context is invalid")
        return trace_id

    def _outcome_from_decision(
        self, decision: AuthorizationDecision, trace_id: str | None
    ) -> EnforcementOutcome:
        outcome = EnforcementOutcome(
            decision.status,
            decision.reason_code,
            decision.request_id,
            False,
            decision.status is DecisionStatus.HITL_REQUIRED,
        )
        if decision.status is not DecisionStatus.HITL_REQUIRED:
            return outcome
        pending_context = self._pending_context(
            decision,
            trace_id,
            phase="a2a",
            policy_id=decision.policy_id,
            reason_code=decision.reason_code,
        )
        if pending_context is None:
            return EnforcementOutcome(
                DecisionStatus.DENY,
                "pending_context_invalid",
                decision.request_id,
                False,
                False,
            )
        return EnforcementOutcome(
            outcome.status,
            outcome.reason_code,
            outcome.request_id,
            outcome.execution_permitted,
            outcome.pending_approval,
            pending_context=pending_context,
        )

    @staticmethod
    def _build_authorized_delegation(
        decision: AuthorizationDecision, trace_id: str | None
    ) -> AuthorizedDelegation | None:
        request_id = decision.request_id
        grant_id = decision.grant_id
        user_id = decision.authenticated_user_id
        source_agent_id = decision.calling_agent_identity
        workload_identity = decision.authenticated_workload_id
        target_agent_id = decision.target_agent
        action = decision.action
        resource = decision.resource
        audience = decision.audience
        expires_at = decision.delegation_expires_at
        if (
            not isinstance(request_id, str)
            or not request_id
            or not isinstance(grant_id, str)
            or not grant_id
            or not isinstance(user_id, str)
            or not user_id
            or not isinstance(source_agent_id, str)
            or not source_agent_id
            or not isinstance(workload_identity, str)
            or not workload_identity
            or not isinstance(target_agent_id, str)
            or not target_agent_id
            or not isinstance(action, str)
            or not action
            or not isinstance(resource, str)
            or not resource
            or not isinstance(audience, str)
            or not audience
            or not isinstance(expires_at, datetime)
            or expires_at.tzinfo is None
            or expires_at.utcoffset() is None
            or not decision.delegated_scopes
        ):
            return None
        return AuthorizedDelegation(
            request_id=request_id,
            grant_id=grant_id,
            initiating_user_id=user_id,
            source_agent_id=source_agent_id,
            workload_identity=workload_identity,
            target_agent_id=target_agent_id,
            delegated_scopes=frozenset(decision.delegated_scopes),
            audience=audience,
            action=action,
            resource=resource,
            expires_at=expires_at,
            trace_id=trace_id,
        )

    @staticmethod
    def _tool_context_matches(
        request: ConstrainedToolRequest, decision: ToolBoundaryDecision
    ) -> bool:
        return (
            decision.request_id == request.request_id
            and decision.grant_id == request.grant_id
            and decision.trace_id == request.trace_id
            and decision.authorized_user_id == request.initiating_user_id
            and decision.authorized_agent_id == request.source_agent_id
            and decision.authorized_workload_id == request.workload_identity
            and decision.authorized_target_agent_id == request.target_agent_id
            and decision.authorized_audience == request.audience
            and decision.authorized_action == request.action
            and decision.authorized_resource == request.resource
            and decision.effective_permissions.issubset(request.delegated_scopes)
        )

    @staticmethod
    def _pending_context(
        decision: AuthorizationDecision,
        trace_id: str | None,
        *,
        phase: str,
        policy_id: str,
        reason_code: str,
        effective_permissions: frozenset[str] = frozenset(),
        a2a_approval: TrustedA2AApproval | None = None,
    ) -> PendingApprovalContext | None:
        if (
            not decision.request_id
            or not decision.grant_id
            or not decision.authenticated_user_id
            or not decision.calling_agent_identity
            or not decision.authenticated_workload_id
            or not decision.target_agent
            or not decision.audience
            or not decision.action
            or not decision.resource
            or not decision.delegated_scopes
            or not isinstance(decision.delegation_issued_at, datetime)
            or not isinstance(decision.delegation_expires_at, datetime)
        ):
            return None
        try:
            return PendingApprovalContext(
                request_id=decision.request_id,
                grant_id=decision.grant_id,
                initiating_user_id=decision.authenticated_user_id,
                source_agent_id=decision.calling_agent_identity,
                workload_identity=decision.authenticated_workload_id,
                target_agent_id=decision.target_agent,
                audience=decision.audience,
                action=decision.action,
                resource=decision.resource,
                delegated_scopes=frozenset(decision.delegated_scopes),
                effective_permissions=effective_permissions,
                issued_at=decision.delegation_issued_at,
                expires_at=decision.delegation_expires_at,
                trace_id=trace_id,
                phase=phase,
                policy_id=policy_id,
                reason_code=reason_code,
                a2a_approval=a2a_approval,
            )
        except (TypeError, ValueError):
            return None

    async def _attach_pending_approval(
        self,
        outcome: EnforcementOutcome,
        operation: ApprovedOperation | None,
    ) -> EnforcementOutcome:
        if self._approval_workflow is None:
            return outcome
        if outcome.pending_context is None or operation is None:
            return replace(
                outcome,
                status=DecisionStatus.DENY,
                reason_code="pending_context_invalid",
                pending_approval=False,
            )
        try:
            record = await asyncio.wait_for(
                self._approval_workflow.create_pending(
                    outcome.pending_context, operation
                ),
                timeout=self._approval_timeout_seconds,
            )
        except Exception as exc:
            logger.error(
                "A2A approval request could not be stored (%s); failing closed",
                type(exc).__name__,
            )
            return replace(
                outcome,
                status=DecisionStatus.DENY,
                reason_code="approval_service_unavailable",
                pending_approval=False,
            )
        return replace(outcome, approval_id=record.approval_id)

    async def _invalidate_approval(
        self, record: ApprovalRecord, reason_code: str
    ) -> None:
        if self._approval_workflow is None:
            return
        try:
            await asyncio.wait_for(
                self._approval_workflow.invalidate(record.approval_id, reason_code),
                timeout=self._approval_timeout_seconds,
            )
        except Exception:
            logger.error("A2A approval invalidation failed; execution remains denied")

    def _pending_operation(
        self, context: PendingApprovalContext | None
    ) -> tuple[ApprovedOperation | None, str]:
        if context is None:
            return None, "pending_context_invalid"
        try:
            delegation = AuthorizedDelegation(
                request_id=context.request_id,
                grant_id=context.grant_id,
                initiating_user_id=context.initiating_user_id,
                source_agent_id=context.source_agent_id,
                workload_identity=context.workload_identity,
                target_agent_id=context.target_agent_id,
                delegated_scopes=context.delegated_scopes,
                audience=context.audience,
                action=context.action,
                resource=context.resource,
                expires_at=context.expires_at,
                trace_id=context.trace_id,
            )
            tool_request = self._tool_mapper.map(delegation)
            return ApprovedOperation(
                action=tool_request.action,
                resource=tool_request.resource,
                target_agent_id=tool_request.target_agent_id,
                tool_name=tool_request.tool_name,
                arguments=tool_request.arguments,
                effective_permissions=tool_request.delegated_scopes,
            ), "mapped"
        except ToolMappingError as exc:
            return None, exc.reason_code
        except (TypeError, ValueError):
            return None, "pending_context_invalid"

    @staticmethod
    def _operation_from_tool_request(
        request: ConstrainedToolRequest, effective_permissions: frozenset[str]
    ) -> ApprovedOperation:
        return ApprovedOperation(
            action=request.action,
            resource=request.resource,
            target_agent_id=request.target_agent_id,
            tool_name=request.tool_name,
            arguments=request.arguments,
            effective_permissions=effective_permissions,
        )

    @staticmethod
    def _request_matches_context(
        context: PendingApprovalContext, request: DelegationRequest
    ) -> bool:
        return (
            context.request_id == str(request.request_id)
            and context.grant_id == str(request.grant_id)
            and context.initiating_user_id == request.initiating_user_id
            and context.source_agent_id == request.source_agent_id
            and context.target_agent_id == request.target_agent_id
            and context.action == request.action
            and context.resource == request.resource
            and context.delegated_scopes == frozenset(request.scopes)
            and context.audience == request.audience
            and context.issued_at == request.issued_at
            and context.expires_at == request.expires_at
        )

    @staticmethod
    def _decision_matches_context(
        context: PendingApprovalContext, decision: AuthorizationDecision
    ) -> bool:
        return (
            context.initiating_user_id == decision.authenticated_user_id
            and context.source_agent_id == decision.calling_agent_identity
            and context.workload_identity == decision.authenticated_workload_id
            and context.target_agent_id == decision.target_agent
            and context.audience == decision.audience
            and context.action == decision.action
            and context.resource == decision.resource
            and context.delegated_scopes == frozenset(decision.delegated_scopes)
            and context.issued_at == decision.delegation_issued_at
            and context.expires_at == decision.delegation_expires_at
        )

    def _finish(
        self,
        outcome: EnforcementOutcome,
        a2a_decision: AuthorizationDecision | None,
        *,
        tool_request: ConstrainedToolRequest | None = None,
        tool_decision: ToolBoundaryDecision | None = None,
        stage: str,
        trace_id: str | None,
        approval_record: ApprovalRecord | None = None,
    ) -> EnforcementOutcome:
        event = EnforcementAuditEvent(
            stage=stage,
            trace_id=trace_id,
            request_id=outcome.request_id,
            grant_id=a2a_decision.grant_id if a2a_decision else None,
            a2a_decision=(
                a2a_decision.status.value if a2a_decision else DecisionStatus.DENY.value
            ),
            a2a_reason_code=(
                a2a_decision.reason_code if a2a_decision else "a2a_authorization_failed"
            ),
            tool_decision=tool_decision.status.value if tool_decision else None,
            tool_reason_code=tool_decision.reason_code if tool_decision else None,
            final_decision=outcome.status.value,
            final_reason_code=outcome.reason_code,
            subject_ref=_reference(
                a2a_decision.authenticated_user_id if a2a_decision else None
            ),
            source_agent_ref=_reference(
                a2a_decision.calling_agent_identity if a2a_decision else None
            ),
            workload_ref=_reference(
                a2a_decision.authenticated_workload_id if a2a_decision else None
            ),
            target_agent_ref=_reference(
                a2a_decision.target_agent if a2a_decision else None
            ),
            resource_ref=_reference(a2a_decision.resource if a2a_decision else None),
            action=tool_request.action if tool_request else (
                a2a_decision.action if a2a_decision else None
            ),
            tool_name=tool_request.tool_name if tool_request else None,
            risk_delta=tool_decision.risk_delta if tool_decision else None,
            risk_classification=(
                tool_decision.risk_classification if tool_decision else None
            ),
            quarantine=tool_decision.quarantine if tool_decision else None,
            delegated_scope_count=(
                len(a2a_decision.delegated_scopes) if a2a_decision else 0
            ),
            effective_permission_count=(
                len(tool_decision.effective_permissions) if tool_decision else 0
            ),
            execution_authorized=outcome.execution_permitted,
            execution_attempted=outcome.execution_attempted,
            execution_succeeded=outcome.execution_succeeded,
        )
        try:
            self._audit_sink.record(event)
        except Exception:
            logger.error("A2A enforcement audit failed; tool handoff denied")
            return EnforcementOutcome(
                DecisionStatus.DENY,
                "enforcement_audit_failed",
                outcome.request_id,
                False,
                False,
                execution_attempted=outcome.execution_attempted,
                execution_succeeded=outcome.execution_succeeded,
                approval_id=outcome.approval_id,
            )
        if self._telemetry is not None:
            policy_id = a2a_decision.policy_id if a2a_decision else None
            validation_outcome = (
                "not_run"
                if a2a_decision is None
                else (
                    "rejected"
                    if policy_id in {"a2a-validation", "a2a-authentication", "a2a-audit"}
                    else "validated"
                )
            )
            execution_outcome = (
                "succeeded"
                if outcome.execution_succeeded is True
                else (
                    "failed"
                    if outcome.execution_succeeded is False
                    else (
                        "unknown"
                        if outcome.execution_attempted is None
                        or outcome.execution_attempted is True
                        else "not_attempted"
                    )
                )
            )
            hitl_status = (
                "pending"
                if outcome.pending_approval
                else (
                    "consumed"
                    if approval_record is not None and stage == "tool_boundary"
                    else (
                        "invalidated"
                        if approval_record is not None
                        and outcome.status is not DecisionStatus.ALLOW
                        else (
                            "approved"
                            if approval_record is not None
                            else "not_required"
                        )
                    )
                )
            )
            try:
                self._telemetry.record(
                    stage=stage,
                    trace_id=trace_id,
                    request_id=outcome.request_id,
                    grant_id=a2a_decision.grant_id if a2a_decision else None,
                    parent_request_id=(
                        approval_record.context.request_id
                        if approval_record is not None
                        else None
                    ),
                    parent_grant_id=(
                        approval_record.context.grant_id
                        if approval_record is not None
                        else None
                    ),
                    source_agent_id=(
                        a2a_decision.calling_agent_identity
                        if a2a_decision
                        else None
                    ),
                    target_agent_id=(
                        a2a_decision.target_agent if a2a_decision else None
                    ),
                    workload_identity=(
                        a2a_decision.authenticated_workload_id
                        if a2a_decision
                        else None
                    ),
                    user_id=(
                        a2a_decision.authenticated_user_id
                        if a2a_decision
                        else None
                    ),
                    resource=a2a_decision.resource if a2a_decision else None,
                    action=(
                        tool_request.action
                        if tool_request
                        else (a2a_decision.action if a2a_decision else None)
                    ),
                    tool_name=tool_request.tool_name if tool_request else None,
                    validation_outcome=validation_outcome,
                    a2a_policy_decision=(
                        a2a_decision.status.value
                        if a2a_decision
                        else DecisionStatus.DENY.value
                    ),
                    mapping_decision=(
                        "denied"
                        if stage == "mapping"
                        else ("mapped" if tool_request else "not_run")
                    ),
                    tool_boundary_decision=(
                        tool_decision.status.value if tool_decision else None
                    ),
                    risk_delta=tool_decision.risk_delta if tool_decision else None,
                    risk_classification=(
                        tool_decision.risk_classification if tool_decision else None
                    ),
                    quarantine=tool_decision.quarantine if tool_decision else None,
                    hitl_status=hitl_status,
                    final_execution_outcome=execution_outcome,
                    approval_id=(
                        outcome.approval_id
                        or (
                            approval_record.approval_id
                            if approval_record is not None
                            else None
                        )
                    ),
                    reason_code=outcome.reason_code,
                    delegated_scope_count=(
                        len(a2a_decision.delegated_scopes) if a2a_decision else 0
                    ),
                    effective_permission_count=(
                        len(tool_decision.effective_permissions)
                        if tool_decision
                        else 0
                    ),
                )
            except Exception:
                logger.error("A2A telemetry failed; tool handoff denied")
                return EnforcementOutcome(
                    DecisionStatus.DENY,
                    "telemetry_recording_failed",
                    outcome.request_id,
                    False,
                    False,
                    execution_attempted=outcome.execution_attempted,
                    execution_succeeded=outcome.execution_succeeded,
                    approval_id=outcome.approval_id,
                )
        return outcome
