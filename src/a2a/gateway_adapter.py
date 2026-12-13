"""Isolated mock Gateway policy/risk and atomic synthetic execution boundary."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import re
from collections.abc import Callable
from typing import Protocol

from src.a2a.approval import (
    ApprovalRecord,
    ApprovalStatus,
    ApprovedOperation,
    operation_fingerprint,
)
from src.a2a.decision import DecisionStatus
from src.a2a.enforcement import (
    ExistingToolEnforcement,
    GatewayPolicyEvaluationError,
    GatewayRiskEvaluationError,
    ToolBoundaryDecision,
    ToolBoundaryResult,
)
from src.a2a.identity import AuthenticatedCaller, is_valid_agent_identity
from src.a2a.tool_mapping import ConstrainedToolRequest, ToolRegistry


logger = logging.getLogger(__name__)
_REASON_PATTERN = re.compile(r"\A[a-z][a-z0-9_.-]{0,95}\Z")
_TRACE_ID_PATTERN = re.compile(r"\A[0-9a-f]{32}\Z")
_ACTION_PATTERN = re.compile(r"\A[a-z][a-z0-9_.-]{1,95}\Z")
_RISK_CLASSIFICATIONS = {"low", "medium", "high", "critical"}
_MOCK_POLICY_ID = "mock-gateway-policy-risk-v1"


def gateway_reauthorization_is_safe(
    previous: GatewayPolicyRiskDecision,
    current: GatewayPolicyRiskDecision,
) -> bool:
    risk_rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    return (
        current.status
        in {DecisionStatus.ALLOW, DecisionStatus.HITL_REQUIRED}
        and previous.policy_id == current.policy_id
        and previous.effective_permissions == current.effective_permissions
        and current.risk_delta <= previous.risk_delta
        and risk_rank[current.risk_classification]
        <= risk_rank[previous.risk_classification]
        and previous.quarantine == current.quarantine
    )


@dataclass(frozen=True)
class GatewayPolicyRiskDecision:
    """Gateway policy and risk result used by the A2A tool boundary."""

    status: DecisionStatus
    reason_code: str
    policy_id: str
    effective_permissions: frozenset[str]
    risk_delta: int = 0
    risk_classification: str = "low"
    quarantine: bool = False

    def __post_init__(self) -> None:
        permissions = frozenset(self.effective_permissions)
        if not isinstance(self.status, DecisionStatus):
            raise ValueError("Gateway policy status is invalid")
        if (
            not isinstance(self.reason_code, str)
            or _REASON_PATTERN.fullmatch(self.reason_code) is None
            or not isinstance(self.policy_id, str)
            or _REASON_PATTERN.fullmatch(self.policy_id) is None
        ):
            raise ValueError("Gateway policy metadata is invalid")
        if any(not isinstance(value, str) or not value for value in permissions):
            raise ValueError("Gateway effective permissions are invalid")
        if type(self.risk_delta) is not int or self.risk_delta < 0:
            raise ValueError("Gateway risk delta is invalid")
        if (
            not isinstance(self.risk_classification, str)
            or self.risk_classification not in _RISK_CLASSIFICATIONS
        ):
            raise ValueError("Gateway risk classification is invalid")
        if type(self.quarantine) is not bool:
            raise ValueError("Gateway quarantine state is invalid")
        object.__setattr__(self, "effective_permissions", permissions)


class GatewayPolicyRiskEvaluator(Protocol):
    async def evaluate(
        self, request: ConstrainedToolRequest
    ) -> GatewayPolicyRiskDecision:
        """Return a fresh policy/risk result for this exact operation."""


class GatewayOperationExecutor(Protocol):
    async def execute(self, request: ConstrainedToolRequest) -> bool:
        """Execute the operation represented by the constrained request."""


class SyntheticOperationExecutor(GatewayOperationExecutor, Protocol):
    """Compatibility protocol for the existing synthetic executor."""


class GatewayExecutionNotStarted(RuntimeError):
    """A definitive pre-execution failure safe to report as not dispatched."""

    def __init__(self, reason_code: str) -> None:
        if _REASON_PATTERN.fullmatch(reason_code) is None:
            raise ValueError("Gateway execution failure reason is invalid")
        super().__init__(reason_code)
        self.reason_code = reason_code


class PersistentExecutionStore(Protocol):
    def claim_execution(self, request: ConstrainedToolRequest) -> bool:
        """Atomically claim a request before dispatching its operation."""

    def finish_execution(
        self, request_id: str, grant_id: str, state: str
    ) -> None:
        """Record a terminal state without making an execution retryable."""


class GatewayToolEnforcement(ExistingToolEnforcement):
    """Fail-closed atomic policy/risk, approval, replay, and tool boundary.

    Policy/risk evaluation and operation dispatch share one locked call.
    The instance remembers any operation whose dispatch began, including an
    operation with an uncertain result, so it cannot dispatch that request
    again.
    """

    def __init__(
        self,
        policy_risk_evaluator: GatewayPolicyRiskEvaluator,
        tool_registry: ToolRegistry,
        executor: GatewayOperationExecutor,
        *,
        risk_hitl_threshold: int = 10,
        clock: Callable[[], datetime] | None = None,
        execution_state_store: PersistentExecutionStore | None = None,
    ) -> None:
        if type(risk_hitl_threshold) is not int or risk_hitl_threshold < 1:
            raise ValueError("risk_hitl_threshold must be a positive integer")
        self._policy_risk_evaluator = policy_risk_evaluator
        self._tool_registry = tool_registry
        self._executor = executor
        self._risk_hitl_threshold = risk_hitl_threshold
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._execution_state_store = execution_state_store
        self._lock = asyncio.Lock()
        self._dispatched: set[tuple[str, str]] = set()
        self._pending_gateway_approvals: dict[
            tuple[str, str], GatewayPolicyRiskDecision
        ] = {}

    async def enforce(
        self,
        request: ConstrainedToolRequest,
        *,
        gateway_approval: ApprovalRecord | None = None,
    ) -> ToolBoundaryResult:
        if not isinstance(request, ConstrainedToolRequest):
            raise TypeError("Gateway boundary requires a constrained request")

        async with self._lock:
            key = (request.request_id, request.grant_id)
            if key in self._dispatched:
                return self._result(
                    request,
                    DecisionStatus.DENY,
                    "gateway_replay_detected",
                    attempted=False,
                )

            previous_approval_decision = (
                self._pending_gateway_approvals.pop(key, None)
                if gateway_approval is not None
                else None
            )
            self._validate_request(request)
            now = self._clock()
            if now.tzinfo is None or now.utcoffset() is None:
                return self._result(
                    request,
                    DecisionStatus.DENY,
                    "gateway_clock_invalid",
                    attempted=False,
                )
            if gateway_approval is not None and not self._approval_matches_request(
                request, gateway_approval, now
            ):
                return self._result(
                    request,
                    DecisionStatus.DENY,
                    "gateway_approval_invalid",
                    attempted=False,
                )
            if request.expires_at <= now:
                return self._result(
                    request,
                    DecisionStatus.DENY,
                    "delegation_expired",
                    attempted=False,
                )

            try:
                registered = self._tool_registry.is_registered(request.tool_name)
            except Exception as exc:
                logger.error(
                    "Gateway tool registry failed (%s); operation denied",
                    type(exc).__name__,
                )
                return self._result(
                    request,
                    DecisionStatus.DENY,
                    "gateway_tool_registry_unavailable",
                    attempted=False,
                )
            if registered is not True:
                return self._result(
                    request,
                    DecisionStatus.DENY,
                    "gateway_tool_unavailable",
                    attempted=False,
                )

            approval_aware = getattr(
                self._policy_risk_evaluator, "authorize_approval", None
            )
            if gateway_approval is not None and callable(approval_aware):
                try:
                    persisted_decision = approval_aware(
                        request, gateway_approval
                    )
                    if (
                        previous_approval_decision is None
                        and isinstance(
                            persisted_decision, GatewayPolicyRiskDecision
                        )
                    ):
                        previous_approval_decision = persisted_decision
                except Exception as exc:
                    logger.error(
                        "Gateway approval could not be bound to the operation (%s)",
                        type(exc).__name__,
                    )
                    return self._result(
                        request,
                        DecisionStatus.DENY,
                        "gateway_approval_invalid",
                        attempted=False,
                    )

            try:
                policy = await self._policy_risk_evaluator.evaluate(request)
            except GatewayPolicyEvaluationError as exc:
                logger.error(
                    "Gateway policy evaluation failed (%s); operation denied",
                    type(exc).__name__,
                )
                return self._result(
                    request,
                    DecisionStatus.DENY,
                    "gateway_policy_evaluation_failed",
                    attempted=False,
                )
            except GatewayRiskEvaluationError as exc:
                logger.error(
                    "Gateway risk evaluation failed (%s); operation denied",
                    type(exc).__name__,
                )
                return self._result(
                    request,
                    DecisionStatus.DENY,
                    "gateway_risk_evaluation_failed",
                    attempted=False,
                )
            except Exception as exc:
                logger.error(
                    "Gateway policy/risk evaluation failed (%s); operation denied",
                    type(exc).__name__,
                )
                return self._result(
                    request,
                    DecisionStatus.DENY,
                    "gateway_policy_evaluation_failed",
                    attempted=False,
                )
            if not isinstance(policy, GatewayPolicyRiskDecision):
                return self._result(
                    request,
                    DecisionStatus.DENY,
                    "gateway_policy_result_invalid",
                    attempted=False,
                )
            if not policy.effective_permissions.issubset(request.delegated_scopes):
                return self._result(
                    request,
                    DecisionStatus.DENY,
                    "gateway_permission_expansion",
                    attempted=False,
                    policy=policy,
                )

            if policy.status is DecisionStatus.DENY:
                return self._result(
                    request,
                    DecisionStatus.DENY,
                    policy.reason_code,
                    attempted=False,
                    policy=policy,
                )
            if not request.required_scopes.issubset(policy.effective_permissions):
                return self._result(
                    request,
                    DecisionStatus.DENY,
                    "gateway_required_permission_missing",
                    attempted=False,
                    policy=policy,
                )

            risk_requires_hitl = (
                policy.risk_delta >= self._risk_hitl_threshold
                or policy.quarantine
                or policy.risk_classification in {"high", "critical"}
            )
            approved_reauthorization = (
                gateway_approval is not None
                and policy.status is DecisionStatus.ALLOW
            )
            if gateway_approval is not None and (
                policy.status is not DecisionStatus.ALLOW
                or previous_approval_decision is None
                or not gateway_reauthorization_is_safe(
                    previous_approval_decision, policy
                )
            ):
                return self._result(
                    request,
                    DecisionStatus.DENY,
                    (
                        "gateway_reauthorization_requires_hitl"
                        if risk_requires_hitl
                        or policy.status is DecisionStatus.HITL_REQUIRED
                        else "gateway_reauthorization_changed"
                    ),
                    attempted=False,
                    policy=policy,
                )
            if policy.status is DecisionStatus.HITL_REQUIRED or (
                risk_requires_hitl and not approved_reauthorization
            ):
                if gateway_approval is None:
                    self._pending_gateway_approvals[key] = policy
                return self._result(
                    request,
                    DecisionStatus.HITL_REQUIRED,
                    (
                        policy.reason_code
                        if policy.status is DecisionStatus.HITL_REQUIRED
                        else "gateway_risk_requires_hitl"
                    ),
                    attempted=False,
                    policy=policy,
                )

            if gateway_approval is None:
                self._pending_gateway_approvals.pop(key, None)
            decision = self._decision(
                request,
                DecisionStatus.ALLOW,
                policy.reason_code,
                policy,
            )
            if self._execution_state_store is not None:
                try:
                    claimed = self._execution_state_store.claim_execution(request)
                except Exception as exc:
                    logger.error(
                        "Persistent execution claim failed (%s); dispatch denied",
                        type(exc).__name__,
                    )
                    return self._result(
                        request,
                        DecisionStatus.DENY,
                        "execution_state_unavailable",
                        attempted=False,
                        policy=policy,
                    )
                if claimed is not True:
                    return self._result(
                        request,
                        DecisionStatus.DENY,
                        "gateway_replay_detected",
                        attempted=False,
                        policy=policy,
                    )
            self._dispatched.add(key)
            try:
                succeeded = await self._executor.execute(request)
            except GatewayExecutionNotStarted as exc:
                logger.warning(
                    "Gateway operation was not dispatched (%s)",
                    exc.reason_code,
                )
                if not self._finish_execution(request, "FAILED"):
                    return ToolBoundaryResult(decision, False, None)
                return self._result(
                    request,
                    DecisionStatus.DENY,
                    exc.reason_code,
                    attempted=False,
                    policy=policy,
                )
            except Exception as exc:
                logger.error(
                    "Gateway operation result is unknown (%s); request is not retryable",
                    type(exc).__name__,
                )
                self._finish_execution(request, "UNKNOWN")
                return ToolBoundaryResult(decision, True, None)
            if type(succeeded) is not bool:
                logger.error(
                    "Gateway executor returned an invalid result; request is not retryable"
                )
                self._finish_execution(request, "UNKNOWN")
                return ToolBoundaryResult(decision, True, None)
            if not self._finish_execution(
                request, "SUCCEEDED" if succeeded else "FAILED"
            ):
                return ToolBoundaryResult(decision, True, None)
            return ToolBoundaryResult(decision, True, succeeded)

    async def enforce_after_approval(
        self, request: ConstrainedToolRequest, approval_record: ApprovalRecord
    ) -> ToolBoundaryResult:
        return await self.enforce(request, gateway_approval=approval_record)

    @staticmethod
    def _approval_matches_request(
        request: ConstrainedToolRequest,
        record: ApprovalRecord,
        now: datetime,
    ) -> bool:
        if not isinstance(record, ApprovalRecord):
            return False
        context = record.context
        operation = record.operation
        try:
            fingerprint = operation_fingerprint(
                ApprovedOperation(
                    action=request.action,
                    resource=request.resource,
                    target_agent_id=request.target_agent_id,
                    tool_name=request.tool_name,
                    arguments=request.arguments,
                    effective_permissions=request.delegated_scopes,
                )
            )
        except (TypeError, ValueError):
            return False
        return (
            record.status is ApprovalStatus.APPROVED
            and context.phase == "tool_boundary"
            and context.request_id == request.request_id
            and context.grant_id == request.grant_id
            and context.initiating_user_id == request.initiating_user_id
            and context.source_agent_id == request.source_agent_id
            and context.workload_identity == request.workload_identity
            and context.target_agent_id == request.target_agent_id
            and context.audience == request.audience
            and context.action == request.action
            and context.resource == request.resource
            and context.expires_at == request.expires_at
            and context.trace_id == request.trace_id
            and record.approver_id is not None
            and record.approver_id != request.initiating_user_id
            and "a2a:approve" in record.approver_permissions
            and record.approved_at is not None
            and record.approved_at.tzinfo is not None
            and record.approved_at.utcoffset() is not None
            and record.approved_at <= now
            and context.expires_at > now
            and operation.action == request.action
            and operation.resource == request.resource
            and operation.target_agent_id == request.target_agent_id
            and operation.tool_name == request.tool_name
            and record.operation_fingerprint == fingerprint
            and operation.effective_permissions == request.delegated_scopes
            and request.required_scopes.issubset(
                operation.effective_permissions
            )
            and operation.effective_permissions.issubset(
                context.delegated_scopes
            )
            and operation.effective_permissions == context.effective_permissions
        )

    def _finish_execution(
        self, request: ConstrainedToolRequest, state: str
    ) -> bool:
        if self._execution_state_store is None:
            return True
        try:
            self._execution_state_store.finish_execution(
                request.request_id, request.grant_id, state
            )
        except Exception as exc:
            logger.error(
                "Persistent execution outcome is uncertain (%s)",
                type(exc).__name__,
            )
            return False
        return True

    @staticmethod
    def _validate_request(request: ConstrainedToolRequest) -> None:
        if (
            not request.request_id
            or not request.grant_id
            or not request.initiating_user_id
            or not is_valid_agent_identity(request.source_agent_id)
            or not request.workload_identity
            or not is_valid_agent_identity(request.target_agent_id)
            or not request.audience
            or _ACTION_PATTERN.fullmatch(request.action) is None
            or not request.resource
            or not request.tool_name
            or not request.delegated_scopes
            or not request.required_scopes
            or not request.required_scopes.issubset(request.delegated_scopes)
            or request.expires_at.tzinfo is None
            or request.expires_at.utcoffset() is None
            or (
                request.trace_id is not None
                and _TRACE_ID_PATTERN.fullmatch(request.trace_id) is None
            )
        ):
            raise ValueError("constrained Gateway request context is invalid")
        AuthenticatedCaller(
            user_id=request.initiating_user_id,
            agent_id=request.source_agent_id,
            scopes=request.delegated_scopes,
            audiences=frozenset({request.audience}),
            expires_at=request.expires_at,
            workload_id=request.workload_identity,
        )

    @classmethod
    def _result(
        cls,
        request: ConstrainedToolRequest,
        status: DecisionStatus,
        reason_code: str,
        *,
        attempted: bool,
        policy: GatewayPolicyRiskDecision | None = None,
    ) -> ToolBoundaryResult:
        decision = cls._decision(
            request,
            status,
            reason_code,
            policy,
        )
        return ToolBoundaryResult(decision, attempted)

    @staticmethod
    def _decision(
        request: ConstrainedToolRequest,
        status: DecisionStatus,
        reason_code: str,
        policy: GatewayPolicyRiskDecision | None,
    ) -> ToolBoundaryDecision:
        return ToolBoundaryDecision(
            request_id=request.request_id,
            grant_id=request.grant_id,
            trace_id=request.trace_id,
            status=status,
            reason_code=reason_code,
            policy_id=policy.policy_id if policy else _MOCK_POLICY_ID,
            authorized_user_id=request.initiating_user_id,
            authorized_agent_id=request.source_agent_id,
            authorized_workload_id=request.workload_identity,
            authorized_target_agent_id=request.target_agent_id,
            authorized_audience=request.audience,
            authorized_action=request.action,
            authorized_resource=request.resource,
            effective_permissions=(
                policy.effective_permissions if policy else request.delegated_scopes
            ),
            risk_delta=policy.risk_delta if policy else 0,
            risk_classification=(
                policy.risk_classification if policy else "low"
            ),
            quarantine=policy.quarantine if policy else False,
            hitl_required=status is DecisionStatus.HITL_REQUIRED,
        )


class MockGatewayEnforcement(GatewayToolEnforcement):
    """Compatibility name for the isolated synthetic development boundary."""
