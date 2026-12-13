"""In-memory, scope-bound HITL approval workflow for isolated A2A tests."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import re
from types import MappingProxyType
from typing import Callable, Protocol
from uuid import uuid4

from src.a2a.authorization import TrustedA2AApproval
from src.a2a.decision import DecisionStatus
from src.a2a.delegation import DelegationRequest
from src.a2a.telemetry import A2ATelemetryAdapter


_OPERATION_FINGERPRINT_PATTERN = re.compile(r"\A[0-9a-f]{64}\Z")


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"
    CONSUMED = "CONSUMED"


class ApprovalAction(str, Enum):
    APPROVE = "APPROVE"
    DENY = "DENY"


@dataclass(frozen=True)
class PendingApprovalContext:
    request_id: str
    grant_id: str
    initiating_user_id: str
    source_agent_id: str
    workload_identity: str
    target_agent_id: str
    audience: str
    action: str
    resource: str
    delegated_scopes: frozenset[str]
    effective_permissions: frozenset[str]
    issued_at: datetime
    expires_at: datetime
    trace_id: str | None
    phase: str
    policy_id: str
    reason_code: str
    a2a_approval: TrustedA2AApproval | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "delegated_scopes", frozenset(self.delegated_scopes))
        object.__setattr__(
            self, "effective_permissions", frozenset(self.effective_permissions)
        )
        if (
            self.issued_at.tzinfo is None
            or self.issued_at.utcoffset() is None
            or self.expires_at.tzinfo is None
            or self.expires_at.utcoffset() is None
            or self.expires_at <= self.issued_at
            or self.phase not in {"a2a", "tool_boundary"}
            or not self.request_id
            or not self.grant_id
            or not self.delegated_scopes
            or (
                self.a2a_approval is not None
                and not isinstance(self.a2a_approval, TrustedA2AApproval)
            )
        ):
            raise ValueError("pending approval context is invalid")


@dataclass(frozen=True)
class ApprovedOperation:
    action: str
    resource: str
    target_agent_id: str
    tool_name: str | None
    arguments: Mapping[str, str]
    effective_permissions: frozenset[str]

    def __post_init__(self) -> None:
        arguments = dict(self.arguments)
        permissions = frozenset(self.effective_permissions)
        if not self.action or not self.resource or not self.target_agent_id:
            raise ValueError("approved operation context is incomplete")
        if self.tool_name is None and (arguments or permissions):
            raise ValueError("unmapped operations cannot carry tool permissions")
        if self.tool_name is not None and not self.tool_name:
            raise ValueError("approved tool name is invalid")
        if any(
            not isinstance(key, str)
            or not isinstance(value, str)
            or not key
            for key, value in arguments.items()
        ):
            raise ValueError("approved operation arguments are invalid")
        if any(not isinstance(permission, str) or not permission for permission in permissions):
            raise ValueError("approved operation permissions are invalid")
        object.__setattr__(self, "arguments", MappingProxyType(arguments))
        object.__setattr__(self, "effective_permissions", permissions)


@dataclass(frozen=True)
class SimulatedApprover:
    user_id: str
    permissions: frozenset[str]
    expires_at: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "permissions", frozenset(self.permissions))
        if (
            not self.user_id
            or self.expires_at.tzinfo is None
            or self.expires_at.utcoffset() is None
        ):
            raise ValueError("simulated approver identity is invalid")


class ApproverAuthenticationError(ValueError):
    pass


class ApproverAuthenticator(Protocol):
    def authenticate(self, credential: str, now: datetime) -> SimulatedApprover:
        """Return approver identity only from the injected trusted interface."""


class FixtureApproverAuthenticator:
    """Explicit test fixture authenticator; never suitable for production use."""

    def __init__(self, credentials: Mapping[str, SimulatedApprover]) -> None:
        self._credentials = dict(credentials)

    def authenticate(self, credential: str, now: datetime) -> SimulatedApprover:
        approver = self._credentials.get(credential)
        if (
            approver is None
            or not credential
            or approver.expires_at <= now
            or "a2a:approve" not in approver.permissions
        ):
            raise ApproverAuthenticationError("approver_authentication_failed")
        return approver


@dataclass(frozen=True)
class ApprovalRecord:
    approval_id: str
    status: ApprovalStatus
    context: PendingApprovalContext
    operation: ApprovedOperation
    created_at: datetime
    updated_at: datetime
    approver_id: str | None = None
    approver_permissions: frozenset[str] = frozenset()
    approved_at: datetime | None = None
    reason_code: str = "approval_pending"
    operation_fingerprint: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "approver_permissions", frozenset(self.approver_permissions)
        )
        fingerprint = self.operation_fingerprint or operation_fingerprint(self.operation)
        if _OPERATION_FINGERPRINT_PATTERN.fullmatch(fingerprint) is None:
            raise ValueError("approved operation fingerprint is invalid")
        object.__setattr__(self, "operation_fingerprint", fingerprint)

    def trusted_a2a_approval(self) -> TrustedA2AApproval | None:
        if self.context.phase == "tool_boundary":
            return self.context.a2a_approval
        if (
            self.status not in {ApprovalStatus.APPROVED, ApprovalStatus.CONSUMED}
            or not self.approver_id
            or self.approved_at is None
        ):
            return None
        return TrustedA2AApproval(
            approval_id=self.approval_id,
            status="APPROVED",
            approver_id=self.approver_id,
            approver_permissions=self.approver_permissions,
            approver_authenticated=True,
            approved_at=self.approved_at,
            request_id=self.context.request_id,
            grant_id=self.context.grant_id,
            initiating_user_id=self.context.initiating_user_id,
            source_agent_id=self.context.source_agent_id,
            workload_identity=self.context.workload_identity,
            target_agent_id=self.context.target_agent_id,
            audience=self.context.audience,
            action=self.context.action,
            resource=self.context.resource,
            scopes=self.context.delegated_scopes,
            expires_at=self.context.expires_at,
            approved_operation_digest=self.operation_fingerprint,
        )


def operation_fingerprint(operation: ApprovedOperation) -> str:
    canonical = json.dumps(
        {
            "action": operation.action,
            "resource": operation.resource,
            "target_agent_id": operation.target_agent_id,
            "tool_name": operation.tool_name,
            "arguments": dict(operation.arguments),
            "effective_permissions": sorted(operation.effective_permissions),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class ApprovalStateError(ValueError):
    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


class ApprovalWorkflow(Protocol):
    async def create_pending(
        self, context: PendingApprovalContext, operation: ApprovedOperation
    ) -> ApprovalRecord:
        """Create or return the single pending approval for this delegation."""

    async def get(self, approval_id: str) -> ApprovalRecord:
        """Return a ticket, updating it to EXPIRED when its deadline has passed."""

    async def decide(
        self,
        approval_id: str,
        credential: str,
        action: ApprovalAction,
        *,
        approved_operation: ApprovedOperation | None = None,
        approved_operation_fingerprint: str | None = None,
    ) -> ApprovalRecord:
        """Apply an authenticated approver's decision to a pending ticket."""

    async def consume(
        self,
        approval_id: str,
        original_request: DelegationRequest,
        verified_context: PendingApprovalContext,
        operation: ApprovedOperation,
    ) -> ApprovalRecord:
        """Atomically consume the approved ticket for one exact authorized operation."""

    async def invalidate(self, approval_id: str, reason_code: str) -> None:
        """Invalidate an approval after a changed authorization result."""


class InMemoryApprovalWorkflow:
    """Single-process test store; not a distributed or production approval store."""

    def __init__(
        self,
        approver_authenticator: ApproverAuthenticator,
        *,
        telemetry: A2ATelemetryAdapter | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._approver_authenticator = approver_authenticator
        self._telemetry = telemetry
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = asyncio.Lock()
        self._records: dict[str, ApprovalRecord] = {}
        self._by_delegation: dict[tuple[str, str, str], str] = {}

    async def create_pending(
        self, context: PendingApprovalContext, operation: ApprovedOperation
    ) -> ApprovalRecord:
        now = self._now()
        self._validate_operation(context, operation)
        if context.expires_at <= now:
            raise ApprovalStateError("approval_expired")
        key = (context.request_id, context.grant_id, context.phase)
        async with self._lock:
            existing_id = self._by_delegation.get(key)
            if existing_id is not None:
                existing = self._records[existing_id]
                if (
                    existing.context != context
                    or existing.operation_fingerprint != operation_fingerprint(operation)
                ):
                    raise ApprovalStateError("approval_context_conflict")
                return existing
            record = ApprovalRecord(
                approval_id=str(uuid4()),
                status=ApprovalStatus.PENDING,
                context=context,
                operation=operation,
                created_at=now,
                updated_at=now,
            )
            self._emit(record, "PENDING", "approval_created")
            self._records[record.approval_id] = record
            self._by_delegation[key] = record.approval_id
            return record

    async def get(self, approval_id: str) -> ApprovalRecord:
        async with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                raise ApprovalStateError("approval_not_found")
            record = self._expire_if_needed(record, self._now())
            self._records[approval_id] = record
            return record

    async def decide(
        self,
        approval_id: str,
        credential: str,
        action: ApprovalAction,
        *,
        approved_operation: ApprovedOperation | None = None,
        approved_operation_fingerprint: str | None = None,
    ) -> ApprovalRecord:
        now = self._now()
        try:
            approver = self._approver_authenticator.authenticate(credential, now)
        except ApproverAuthenticationError as exc:
            raise ApprovalStateError("approver_authentication_failed") from exc
        except Exception as exc:
            raise ApprovalStateError("approver_authentication_unavailable") from exc
        if not isinstance(approver, SimulatedApprover):
            raise ApprovalStateError("approver_identity_invalid")
        if (
            approver.expires_at <= now
            or "a2a:approve" not in approver.permissions
        ):
            raise ApprovalStateError("approver_authority_invalid")
        if not isinstance(action, ApprovalAction):
            raise ApprovalStateError("invalid_approval_action")

        async with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                raise ApprovalStateError("approval_not_found")
            record = self._expire_if_needed(record, now)
            self._records[approval_id] = record
            if record.status is not ApprovalStatus.PENDING:
                raise ApprovalStateError("approval_not_pending")
            if approver.user_id == record.context.initiating_user_id:
                raise ApprovalStateError("approver_must_be_independent")
            supplied_fingerprint = approved_operation_fingerprint
            if approved_operation is not None:
                calculated_fingerprint = operation_fingerprint(approved_operation)
                if (
                    supplied_fingerprint is not None
                    and supplied_fingerprint != calculated_fingerprint
                ):
                    raise ApprovalStateError("approved_operation_mismatch")
                supplied_fingerprint = calculated_fingerprint
            if action is ApprovalAction.APPROVE:
                if supplied_fingerprint != record.operation_fingerprint:
                    raise ApprovalStateError("approved_operation_mismatch")
                next_status = ApprovalStatus.APPROVED
                reason_code = "human_approved"
            else:
                if (
                    supplied_fingerprint is not None
                    and supplied_fingerprint != record.operation_fingerprint
                ):
                    raise ApprovalStateError("approved_operation_mismatch")
                next_status = ApprovalStatus.DENIED
                reason_code = "human_denied"
            updated = replace(
                record,
                status=next_status,
                updated_at=now,
                approver_id=approver.user_id,
                approver_permissions=approver.permissions,
                approved_at=now if action is ApprovalAction.APPROVE else None,
                reason_code=reason_code,
            )
            self._emit(updated, next_status.value, reason_code)
            self._records[approval_id] = updated
            return updated

    async def consume(
        self,
        approval_id: str,
        original_request: DelegationRequest,
        verified_context: PendingApprovalContext,
        operation: ApprovedOperation,
    ) -> ApprovalRecord:
        now = self._now()
        async with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                raise ApprovalStateError("approval_not_found")
            record = self._expire_if_needed(record, now)
            self._records[approval_id] = record
            if record.status is not ApprovalStatus.APPROVED:
                raise ApprovalStateError("approval_not_approved")
            if not self._request_matches(record.context, original_request):
                raise ApprovalStateError("approval_context_mismatch")
            if not self._verified_context_matches(record.context, verified_context):
                raise ApprovalStateError("approval_identity_mismatch")
            if operation_fingerprint(operation) != record.operation_fingerprint:
                raise ApprovalStateError("approved_operation_mismatch")
            updated = replace(
                record,
                status=ApprovalStatus.CONSUMED,
                updated_at=now,
                reason_code="approval_consumed",
            )
            self._emit(updated, ApprovalStatus.CONSUMED.value, "approval_consumed")
            self._records[approval_id] = updated
            return updated

    async def invalidate(self, approval_id: str, reason_code: str) -> None:
        now = self._now()
        async with self._lock:
            record = self._records.get(approval_id)
            if record is None or record.status is not ApprovalStatus.APPROVED:
                return
            record = self._expire_if_needed(record, now)
            if record.status is not ApprovalStatus.APPROVED:
                self._records[approval_id] = record
                return
            updated = replace(
                record,
                status=ApprovalStatus.DENIED,
                updated_at=now,
                reason_code=reason_code,
            )
            self._records[approval_id] = updated
            self._emit(updated, ApprovalStatus.DENIED.value, reason_code)

    def _expire_if_needed(
        self, record: ApprovalRecord, now: datetime
    ) -> ApprovalRecord:
        if (
            record.status in {ApprovalStatus.PENDING, ApprovalStatus.APPROVED}
            and record.context.expires_at <= now
        ):
            updated = replace(
                record,
                status=ApprovalStatus.EXPIRED,
                updated_at=now,
                reason_code="approval_expired",
            )
            self._emit(updated, ApprovalStatus.EXPIRED.value, "approval_expired")
            return updated
        return record

    @staticmethod
    def _validate_operation(
        context: PendingApprovalContext, operation: ApprovedOperation
    ) -> None:
        if (
            operation.action != context.action
            or operation.resource != context.resource
            or operation.target_agent_id != context.target_agent_id
            or not operation.effective_permissions.issubset(context.delegated_scopes)
            or (
                context.phase == "tool_boundary"
                and operation.effective_permissions != context.effective_permissions
            )
        ):
            raise ApprovalStateError("approved_operation_context_mismatch")

    @staticmethod
    def _request_matches(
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
    def _verified_context_matches(
        expected: PendingApprovalContext, actual: PendingApprovalContext
    ) -> bool:
        return (
            expected.initiating_user_id == actual.initiating_user_id
            and expected.source_agent_id == actual.source_agent_id
            and expected.workload_identity == actual.workload_identity
            and expected.target_agent_id == actual.target_agent_id
            and expected.audience == actual.audience
            and expected.action == actual.action
            and expected.resource == actual.resource
            and expected.delegated_scopes == actual.delegated_scopes
            and expected.issued_at == actual.issued_at
            and expected.expires_at == actual.expires_at
        )

    def _emit(self, record: ApprovalRecord, status: str, reason_code: str) -> None:
        if self._telemetry is None:
            return
        context = record.context
        self._telemetry.record(
            stage="hitl",
            trace_id=context.trace_id,
            request_id=context.request_id,
            grant_id=context.grant_id,
            source_agent_id=context.source_agent_id,
            target_agent_id=context.target_agent_id,
            workload_identity=context.workload_identity,
            user_id=context.initiating_user_id,
            resource=context.resource,
            action=context.action,
            tool_name=record.operation.tool_name,
            validation_outcome="validated",
            a2a_policy_decision=(
                DecisionStatus.HITL_REQUIRED.value
                if context.phase == "a2a"
                else DecisionStatus.ALLOW.value
            ),
            mapping_decision=(
                "mapped" if record.operation.tool_name is not None else "not_run"
            ),
            hitl_status=status,
            final_execution_outcome="not_attempted",
            approval_id=record.approval_id,
            reason_code=reason_code,
            delegated_scope_count=len(context.delegated_scopes),
            effective_permission_count=len(record.operation.effective_permissions),
        )

    def _now(self) -> datetime:
        now = self._clock()
        if now.tzinfo is None or now.utcoffset() is None:
            raise ApprovalStateError("invalid_approval_clock")
        return now
