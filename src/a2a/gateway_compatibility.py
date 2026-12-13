"""Typed, offline compatibility contract for a future Runtime Shield adapter."""

from __future__ import annotations

from collections.abc import Mapping, Set
from dataclasses import dataclass, replace
from datetime import datetime
from enum import Enum
import hashlib
import json
import re
from types import MappingProxyType
from typing import Protocol


_TRACE_ID = re.compile(r"\A[0-9a-f]{32}\Z")
_SPIFFE_ID = re.compile(
    r"\Aspiffe://runtime-shield/(?:workload/)?[a-z][a-z0-9-]{0,62}\Z"
)
_IDENTIFIER = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,255}\Z")
_REASON = re.compile(r"\A[a-z][a-z0-9_.-]{0,95}\Z")


class GatewayContractError(ValueError):
    """A trusted Gateway compatibility context is missing or inconsistent."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


class GatewayPolicyAction(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REDACT = "redact"
    PROMPT = "prompt"
    ALERT = "alert"


class GatewayRiskClassification(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class GatewayApprovalStatus(str, Enum):
    NOT_REQUIRED = "not_required"
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    CONSUMED = "consumed"


class GatewayApprovalProvenance(str, Enum):
    GATEWAY_HITL_ADMIN_SESSION = "gateway_hitl_admin_session"


class GatewayFinalStatus(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    PENDING = "pending"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class GatewayIdentityEvidence:
    """Server-derived identity evidence; never deserialize this from agent JSON."""

    user_id: str
    user_subject: str
    user_role: str
    user_scopes: frozenset[str]
    source_agent_id: str
    workload_spiffe_id: str
    user_verification_method: str
    user_verification_ref: str
    user_verified_at: datetime
    identity_registry_ref: str
    workload_verification_method: str
    workload_verification_ref: str
    workload_verified_at: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "user_scopes", frozenset(self.user_scopes))
        if (
            not _IDENTIFIER.fullmatch(self.user_id)
            or not _IDENTIFIER.fullmatch(self.user_subject)
            or not _IDENTIFIER.fullmatch(self.user_role)
            or not self.user_scopes
            or any(not isinstance(scope, str) or not scope for scope in self.user_scopes)
            or not _SPIFFE_ID.fullmatch(self.source_agent_id)
            or not _SPIFFE_ID.fullmatch(self.workload_spiffe_id)
            or not self.workload_spiffe_id.startswith(
                "spiffe://runtime-shield/workload/"
            )
            or self.user_verification_method != "keycloak_jwt"
            or not _IDENTIFIER.fullmatch(self.user_verification_ref)
            or not _IDENTIFIER.fullmatch(self.identity_registry_ref)
            or self.workload_verification_method != "spiffe_svid"
            or not _IDENTIFIER.fullmatch(self.workload_verification_ref)
            or not _aware(self.user_verified_at)
            or not _aware(self.workload_verified_at)
        ):
            raise GatewayContractError("identity_evidence_invalid")


@dataclass(frozen=True)
class GatewayDelegationReference:
    grant_id: str
    audience: str
    scopes: frozenset[str]
    expires_at: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "scopes", frozenset(self.scopes))
        if (
            not _IDENTIFIER.fullmatch(self.grant_id)
            or not _IDENTIFIER.fullmatch(self.audience)
            or not self.scopes
            or any(not isinstance(scope, str) or not scope for scope in self.scopes)
            or not _aware(self.expires_at)
        ):
            raise GatewayContractError("delegation_reference_invalid")


@dataclass(frozen=True)
class GatewayToolBinding:
    """Reviewed server-side mapping from an A2A action to a fixed Gateway tool."""

    target_agent_id: str
    action: str
    resource: str
    tool_name: str
    required_permissions: frozenset[str]
    arguments: Mapping[str, str]

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "required_permissions", frozenset(self.required_permissions)
        )
        args = dict(self.arguments)
        if (
            not _SPIFFE_ID.fullmatch(self.target_agent_id)
            or not _IDENTIFIER.fullmatch(self.action)
            or not _IDENTIFIER.fullmatch(self.resource)
            or not _IDENTIFIER.fullmatch(self.tool_name)
            or not self.required_permissions
            or any(
                not isinstance(permission, str) or not permission
                for permission in self.required_permissions
            )
            or any(
                not isinstance(key, str)
                or not _IDENTIFIER.fullmatch(key)
                or not isinstance(value, str)
                for key, value in args.items()
            )
        ):
            raise GatewayContractError("tool_binding_invalid")
        object.__setattr__(self, "arguments", MappingProxyType(args))


@dataclass(frozen=True)
class GatewayEnforcementRequest:
    """Trusted, server-bound Gateway request; agent JSON is not this type."""

    identity: GatewayIdentityEvidence
    delegation: GatewayDelegationReference
    request_id: str
    trace_id: str
    target_agent_id: str
    action: str
    resource: str
    tool_name: str
    arguments: Mapping[str, str]
    required_permissions: frozenset[str]

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "required_permissions", frozenset(self.required_permissions)
        )
        args = dict(self.arguments)
        if (
            not isinstance(self.identity, GatewayIdentityEvidence)
            or not isinstance(self.delegation, GatewayDelegationReference)
            or not _IDENTIFIER.fullmatch(self.request_id)
            or not isinstance(self.trace_id, str)
            or not _TRACE_ID.fullmatch(self.trace_id)
            or not _SPIFFE_ID.fullmatch(self.target_agent_id)
            or not _IDENTIFIER.fullmatch(self.action)
            or not _IDENTIFIER.fullmatch(self.resource)
            or not _IDENTIFIER.fullmatch(self.tool_name)
            or not self.required_permissions
            or not self.required_permissions.issubset(self.delegation.scopes)
            or not self.delegation.scopes.issubset(self.identity.user_scopes)
            or any(
                not isinstance(permission, str) or not permission
                for permission in self.required_permissions
            )
            or any(
                not isinstance(key, str)
                or not _IDENTIFIER.fullmatch(key)
                or not isinstance(value, str)
                for key, value in args.items()
            )
        ):
            raise GatewayContractError("enforcement_request_invalid")
        object.__setattr__(self, "arguments", MappingProxyType(args))


@dataclass(frozen=True)
class GatewayPolicyDecision:
    """Shape observed from src/policy_engine.py, with explicit risk fields."""

    allowed: bool
    action: GatewayPolicyAction
    reason: str
    risk_delta: int
    redact_output: bool
    quarantine: bool
    requires_hitl: bool
    rule_id: str
    policy_backend: str
    risk_classification: GatewayRiskClassification
    effective_permissions: frozenset[str]

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "effective_permissions", frozenset(self.effective_permissions)
        )
        if (
            type(self.allowed) is not bool
            or not isinstance(self.action, GatewayPolicyAction)
            or not isinstance(self.reason, str)
            or type(self.risk_delta) is not int
            or self.risk_delta < 0
            or type(self.redact_output) is not bool
            or type(self.quarantine) is not bool
            or type(self.requires_hitl) is not bool
            or not _REASON.fullmatch(self.rule_id)
            or not _IDENTIFIER.fullmatch(self.policy_backend)
            or not isinstance(
                self.risk_classification, GatewayRiskClassification
            )
            or any(
                not isinstance(permission, str) or not permission
                for permission in self.effective_permissions
            )
            or (self.action is GatewayPolicyAction.DENY and self.allowed)
            or (self.action is GatewayPolicyAction.ALLOW and not self.allowed)
            or (
                self.allowed
                and (self.risk_delta >= 10 or self.quarantine)
                and not self.requires_hitl
            )
            or (
                self.action is GatewayPolicyAction.PROMPT
                and not self.requires_hitl
            )
        ):
            raise GatewayContractError("policy_decision_invalid")


@dataclass(frozen=True)
class GatewayRiskAssessment:
    risk_delta: int
    risk_classification: GatewayRiskClassification
    quarantine: bool
    blocked: bool
    reason_code: str

    def __post_init__(self) -> None:
        if (
            type(self.risk_delta) is not int
            or self.risk_delta < 0
            or not isinstance(
                self.risk_classification, GatewayRiskClassification
            )
            or type(self.quarantine) is not bool
            or type(self.blocked) is not bool
            or not _REASON.fullmatch(self.reason_code)
        ):
            raise GatewayContractError("risk_assessment_invalid")


class GatewayPolicyEvaluator(Protocol):
    def evaluate(
        self, request: GatewayEnforcementRequest
    ) -> GatewayPolicyDecision:
        """Return the validated Gateway policy result."""


class GatewayRiskEvaluator(Protocol):
    def evaluate(
        self,
        request: GatewayEnforcementRequest,
        policy: GatewayPolicyDecision,
    ) -> GatewayRiskAssessment:
        """Return the Gateway risk-engine assessment for the same request."""


@dataclass(frozen=True)
class GatewayAuthorizationEvaluation:
    policy: GatewayPolicyDecision
    risk: GatewayRiskAssessment
    effective_decision: GatewayPolicyDecision


def evaluate_gateway_policy_and_risk(
    request: GatewayEnforcementRequest,
    policy_evaluator: GatewayPolicyEvaluator,
    risk_evaluator: GatewayRiskEvaluator,
) -> GatewayAuthorizationEvaluation:
    """Evaluate separate Gateway policy/risk sources and fail closed on errors."""
    try:
        policy = policy_evaluator.evaluate(request)
    except Exception:
        raise GatewayContractError("gateway_policy_evaluation_failed") from None
    if not isinstance(policy, GatewayPolicyDecision):
        raise GatewayContractError("gateway_policy_result_invalid")

    try:
        risk = risk_evaluator.evaluate(request, policy)
    except Exception:
        raise GatewayContractError("gateway_risk_evaluation_failed") from None
    if not isinstance(risk, GatewayRiskAssessment):
        raise GatewayContractError("gateway_risk_result_invalid")

    requires_hitl = not risk.blocked and (
        policy.requires_hitl or risk.risk_delta >= 10 or risk.quarantine
    )
    effective = replace(
        policy,
        allowed=policy.allowed and not risk.blocked,
        action=(
            GatewayPolicyAction.DENY
            if risk.blocked
            else policy.action
        ),
        reason=risk.reason_code if risk.blocked else policy.reason,
        risk_delta=risk.risk_delta,
        risk_classification=risk.risk_classification,
        quarantine=risk.quarantine,
        requires_hitl=requires_hitl,
    )
    return GatewayAuthorizationEvaluation(policy, risk, effective)


@dataclass(frozen=True)
class GatewayApprovalEvidence:
    """Trusted approval state, bound to an exact operation fingerprint."""

    status: GatewayApprovalStatus
    provenance: GatewayApprovalProvenance | None = None
    approval_id: str | None = None
    approver_subject: str | None = None
    operation_fingerprint: str | None = None
    approved_at: datetime | None = None
    expires_at: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.status, GatewayApprovalStatus):
            raise GatewayContractError("approval_status_invalid")
        if self.status in {
            GatewayApprovalStatus.APPROVED,
            GatewayApprovalStatus.CONSUMED,
        }:
            if (
                self.provenance
                is not GatewayApprovalProvenance.GATEWAY_HITL_ADMIN_SESSION
                or not isinstance(self.approval_id, str)
                or not _IDENTIFIER.fullmatch(self.approval_id)
                or not isinstance(self.approver_subject, str)
                or not _IDENTIFIER.fullmatch(self.approver_subject)
                or not isinstance(self.operation_fingerprint, str)
                or not re.fullmatch(r"[0-9a-f]{64}", self.operation_fingerprint)
                or not _aware(self.approved_at)
                or not _aware(self.expires_at)
                or self.expires_at <= self.approved_at
            ):
                raise GatewayContractError("trusted_approval_evidence_invalid")
        elif any(
            value is not None
            for value in (
                self.provenance,
                self.approval_id,
                self.approver_subject,
                self.operation_fingerprint,
                self.approved_at,
                self.expires_at,
            )
        ):
            raise GatewayContractError("unapproved_state_has_approval_claims")


@dataclass(frozen=True)
class GatewayEnforcementOutcome:
    status: GatewayFinalStatus
    policy: GatewayPolicyDecision
    approval: GatewayApprovalEvidence
    execution_attempted: bool
    execution_succeeded: bool | None
    reason_code: str

    def __post_init__(self) -> None:
        if (
            not isinstance(self.status, GatewayFinalStatus)
            or not isinstance(self.policy, GatewayPolicyDecision)
            or not isinstance(self.approval, GatewayApprovalEvidence)
            or type(self.execution_attempted) is not bool
            or (
                self.execution_succeeded is not None
                and type(self.execution_succeeded) is not bool
            )
            or not _REASON.fullmatch(self.reason_code)
            or (
                self.execution_succeeded is not None
                and not self.execution_attempted
            )
            or (
                self.status is GatewayFinalStatus.ALLOW
                and (
                    not self.policy.allowed
                    or self.policy.action
                    not in {
                        GatewayPolicyAction.ALLOW,
                        GatewayPolicyAction.REDACT,
                        GatewayPolicyAction.ALERT,
                    }
                    or not self.execution_attempted
                    or self.execution_succeeded is not True
                    or (
                        self.policy.requires_hitl
                        and self.approval.status
                        is not GatewayApprovalStatus.CONSUMED
                    )
                    or (
                        not self.policy.requires_hitl
                        and self.approval.status
                        is not GatewayApprovalStatus.NOT_REQUIRED
                    )
                )
            )
            or (
                self.status is GatewayFinalStatus.PENDING
                and (
                    not self.policy.allowed
                    or not self.policy.requires_hitl
                    or self.execution_attempted
                    or self.execution_succeeded is not None
                    or self.approval.status is not GatewayApprovalStatus.PENDING
                )
            )
            or (
                self.status is GatewayFinalStatus.DENY
                and self.execution_succeeded is True
            )
        ):
            raise GatewayContractError("enforcement_outcome_invalid")


def validate_request_binding(
    request: GatewayEnforcementRequest,
    binding: GatewayToolBinding,
    *,
    registered_tools: Set[str],
    registered_targets: Set[str],
    now: datetime,
) -> None:
    """Reject any caller/mapping/registry mismatch before policy evaluation."""
    if not _aware(now):
        raise GatewayContractError("gateway_clock_invalid")
    if request.delegation.expires_at <= now:
        raise GatewayContractError("delegation_expired")
    if (
        request.request_id == request.delegation.grant_id
        or request.identity.user_verified_at > now
        or request.identity.workload_verified_at > now
    ):
        raise GatewayContractError("identity_or_request_context_conflict")
    if request.target_agent_id not in registered_targets:
        raise GatewayContractError("target_not_registered")
    if request.tool_name not in registered_tools:
        raise GatewayContractError("tool_not_registered")
    if (
        request.target_agent_id != binding.target_agent_id
        or request.action != binding.action
        or request.resource != binding.resource
        or request.tool_name != binding.tool_name
        or request.arguments != binding.arguments
        or request.required_permissions != binding.required_permissions
    ):
        raise GatewayContractError("operation_binding_mismatch")
    if not request.required_permissions.issubset(request.delegation.scopes):
        raise GatewayContractError("required_permission_missing")


def validate_gateway_decision(
    request: GatewayEnforcementRequest, decision: GatewayPolicyDecision
) -> None:
    """Ensure Gateway policy cannot expand scope or remove required permissions."""
    if not decision.effective_permissions.issubset(request.delegation.scopes):
        raise GatewayContractError("gateway_permission_expansion")
    if not request.required_permissions.issubset(
        decision.effective_permissions
    ):
        raise GatewayContractError("gateway_required_permission_missing")


def operation_fingerprint(
    request: GatewayEnforcementRequest,
) -> str:
    """Return a canonical digest for approval binding; never audit raw arguments."""
    payload = {
        "request_id": request.request_id,
        "grant_id": request.delegation.grant_id,
        "user_subject": request.identity.user_subject,
        "source_agent_id": request.identity.source_agent_id,
        "workload_spiffe_id": request.identity.workload_spiffe_id,
        "target_agent_id": request.target_agent_id,
        "audience": request.delegation.audience,
        "scopes": sorted(request.delegation.scopes),
        "expires_at": request.delegation.expires_at.isoformat(),
        "action": request.action,
        "resource": request.resource,
        "tool_name": request.tool_name,
        "arguments": dict(request.arguments),
        "required_permissions": sorted(request.required_permissions),
    }
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def validate_gateway_approval(
    request: GatewayEnforcementRequest,
    approval: GatewayApprovalEvidence,
    *,
    now: datetime,
) -> None:
    if approval.status is not GatewayApprovalStatus.APPROVED:
        raise GatewayContractError("approval_not_approved")
    if not _aware(now) or approval.expires_at is None or approval.expires_at <= now:
        raise GatewayContractError("approval_expired")
    if approval.approver_subject == request.identity.user_subject:
        raise GatewayContractError("approver_not_independent")
    if approval.operation_fingerprint != operation_fingerprint(request):
        raise GatewayContractError("approval_operation_mismatch")


def _aware(value: datetime | None) -> bool:
    return (
        isinstance(value, datetime)
        and value.tzinfo is not None
        and value.utcoffset() is not None
    )
