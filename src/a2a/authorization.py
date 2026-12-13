"""Fail-closed A2A authorization orchestration without tool execution."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
import re
from typing import Any
from uuid import UUID, uuid5

from pydantic import ValidationError

from src.a2a.audit import AuditSink, build_audit_event
from src.a2a.decision import AuthorizationDecision, DecisionStatus
from src.a2a.delegation import (
    DelegationRequest,
    DelegationValidationError,
    ReplayClaim,
    ReplayGuard,
    datetime_to_ns,
    validate_delegation,
)
from src.a2a.identity import AuthenticationError, AuthenticatedCaller, CallerAuthenticator
from src.a2a.policy import PolicyEvaluationError, PolicyEvaluator, PolicyResult


logger = logging.getLogger(__name__)
DEFAULT_AUDIENCE = "runtime-shield-a2a"
DEFAULT_MAX_DELEGATION_LIFETIME = timedelta(minutes=5)
_APPROVAL_DIGEST_PATTERN = re.compile(r"\A[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class TrustedA2AApproval:
    """Approval assertion supplied only by the injected trusted approval workflow."""

    approval_id: str
    status: str
    approver_id: str
    approver_permissions: frozenset[str]
    approver_authenticated: bool
    approved_at: datetime
    request_id: str
    grant_id: str
    initiating_user_id: str
    source_agent_id: str
    workload_identity: str
    target_agent_id: str
    audience: str
    action: str
    resource: str
    scopes: frozenset[str]
    expires_at: datetime
    approved_operation_digest: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "approver_permissions", frozenset(self.approver_permissions))
        object.__setattr__(self, "scopes", frozenset(self.scopes))
        if (
            not all(
                isinstance(value, str) and value
                for value in (
                    self.approval_id,
                    self.approver_id,
                    self.request_id,
                    self.grant_id,
                    self.initiating_user_id,
                    self.source_agent_id,
                    self.workload_identity,
                    self.target_agent_id,
                    self.audience,
                    self.action,
                    self.resource,
                )
            )
            or not self.scopes
            or self.status != "APPROVED"
            or type(self.approver_authenticated) is not bool
            or not isinstance(self.approved_at, datetime)
            or self.approved_at.tzinfo is None
            or self.approved_at.utcoffset() is None
            or not isinstance(self.expires_at, datetime)
            or self.expires_at.tzinfo is None
            or self.expires_at.utcoffset() is None
            or not isinstance(self.approved_operation_digest, str)
            or _APPROVAL_DIGEST_PATTERN.fullmatch(self.approved_operation_digest) is None
        ):
            raise ValueError("trusted A2A approval context is invalid")


class A2AAuthorizer:
    """Authenticate, validate, evaluate with OPA, and emit a redacted audit event."""

    def __init__(
        self,
        authenticator: CallerAuthenticator,
        policy_evaluator: PolicyEvaluator,
        audit_sink: AuditSink,
        *,
        audience: str = DEFAULT_AUDIENCE,
        max_delegation_lifetime: timedelta = DEFAULT_MAX_DELEGATION_LIFETIME,
        clock: Callable[[], datetime] | None = None,
        replay_guard: ReplayGuard | None = None,
    ) -> None:
        if not audience:
            raise ValueError("audience is required")
        if max_delegation_lifetime <= timedelta(0):
            raise ValueError("max_delegation_lifetime must be positive")
        self._authenticator = authenticator
        self._policy_evaluator = policy_evaluator
        self._audit_sink = audit_sink
        self._audience = audience
        self._max_delegation_lifetime = max_delegation_lifetime
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._replay_guard = replay_guard or ReplayGuard()

    def authorize(
        self,
        credential: str,
        payload: Any,
        *,
        trusted_approval: TrustedA2AApproval | None = None,
        resume_approval_id: str | None = None,
    ) -> AuthorizationDecision:
        now = self._clock()
        request: DelegationRequest | None = None
        caller: AuthenticatedCaller | None = None
        try:
            request = DelegationRequest.model_validate(payload)
        except (ValidationError, TypeError, ValueError):
            return self._finish(
                AuthorizationDecision(
                    DecisionStatus.DENY, "invalid_delegation_schema", "a2a-validation"
                ),
                now=now,
            )

        request_id = str(request.request_id)
        grant_id = str(request.grant_id)
        try:
            caller = self._authenticator.authenticate(credential, now)
        except AuthenticationError:
            return self._finish(
                AuthorizationDecision(
                    DecisionStatus.DENY,
                    "authentication_failed",
                    "a2a-authentication",
                    request_id,
                    grant_id,
                ),
                request=request,
                now=now,
            )
        except Exception:
            logger.error("A2A authentication provider failed; request denied")
            return self._finish(
                AuthorizationDecision(
                    DecisionStatus.DENY,
                    "authentication_provider_failed",
                    "a2a-authentication",
                    request_id,
                    grant_id,
                ),
                request=request,
                now=now,
            )

        try:
            validate_delegation(
                request,
                caller,
                now,
                expected_audience=self._audience,
                max_lifetime=self._max_delegation_lifetime,
            )
        except DelegationValidationError as exc:
            return self._finish(
                AuthorizationDecision(
                    DecisionStatus.DENY,
                    exc.reason_code,
                    "a2a-validation",
                    request_id,
                    grant_id,
                ),
                request=request,
                caller=caller,
                now=now,
            )

        if trusted_approval is not None:
            approval_reason = self._validate_trusted_approval(
                trusted_approval, request, caller, now
            )
            if approval_reason is not None:
                return self._finish(
                    AuthorizationDecision(
                        DecisionStatus.DENY,
                        approval_reason,
                        "a2a-approval-validation",
                        request_id,
                        grant_id,
                    ),
                    request=request,
                    caller=caller,
                    now=now,
                )

        resume_namespace: UUID | None = None
        if resume_approval_id is not None:
            try:
                resume_namespace = UUID(resume_approval_id)
            except (TypeError, ValueError):
                return self._finish(
                    AuthorizationDecision(
                        DecisionStatus.DENY,
                        "approval_context_invalid",
                        "a2a-approval-validation",
                        request_id,
                        grant_id,
                    ),
                    request=request,
                    caller=caller,
                    now=now,
                )

        now_ns = datetime_to_ns(now)
        replay_request_id = request.request_id
        replay_grant_id = request.grant_id
        if resume_namespace is not None:
            replay_request_id = uuid5(resume_namespace, "runtime-shield-a2a-request")
            replay_grant_id = uuid5(resume_namespace, "runtime-shield-a2a-grant")
        replay = self._replay_guard.claim(
            replay_request_id,
            replay_grant_id,
            datetime_to_ns(request.expires_at),
            now_ns,
        )
        if replay is not ReplayClaim.CLAIMED:
            reason_code = (
                "replay_detected" if replay is ReplayClaim.REPLAY else "replay_guard_full"
            )
            return self._finish(
                AuthorizationDecision(
                    DecisionStatus.DENY,
                    reason_code,
                    "a2a-validation",
                    request_id,
                    grant_id,
                ),
                request=request,
                caller=caller,
                now=now,
            )

        policy_input = self._policy_input(request, caller, now_ns, trusted_approval)
        try:
            policy_result = self._policy_evaluator.evaluate(policy_input)
            if not isinstance(policy_result, PolicyResult):
                raise PolicyEvaluationError("OPA evaluator returned an invalid result")
        except Exception:
            logger.error("A2A policy evaluation failed; request denied")
            return self._finish(
                AuthorizationDecision(
                    DecisionStatus.DENY,
                    "policy_evaluation_failed",
                    "a2a-policy",
                    request_id,
                    grant_id,
                ),
                request=request,
                caller=caller,
                now=now,
            )

        decision = AuthorizationDecision(
            policy_result.status,
            policy_result.reason_code,
            policy_result.policy_id,
            request_id,
            grant_id,
        )
        return self._finish(decision, request=request, caller=caller, now=now)

    def _policy_input(
        self,
        request: DelegationRequest,
        caller: AuthenticatedCaller,
        now_ns: int,
        trusted_approval: TrustedA2AApproval | None,
    ) -> dict[str, Any]:
        policy_input: dict[str, Any] = {
            "now_ns": now_ns,
            "auth": {
                "authenticated": True,
                "user_id": caller.user_id,
                "source_agent_id": caller.agent_id,
                "workload_id": caller.workload_id or "",
                "scopes": sorted(caller.scopes),
                "audiences": sorted(caller.audiences),
                "expires_at_ns": datetime_to_ns(caller.expires_at),
            },
            "delegation": {
                "grant_id": str(request.grant_id),
                "request_id": str(request.request_id),
                "initiating_user_id": request.initiating_user_id,
                "source_agent_id": request.source_agent_id,
                "target_agent_id": request.target_agent_id,
                "action": request.action,
                "resource": request.resource,
                "scopes": list(request.scopes),
                "audience": request.audience,
                "issued_at_ns": datetime_to_ns(request.issued_at),
                "expires_at_ns": datetime_to_ns(request.expires_at),
            },
        }
        if trusted_approval is not None:
            policy_input["trusted_approval"] = {
                "verified": trusted_approval.approver_authenticated,
                "status": trusted_approval.status,
                "approval_id": trusted_approval.approval_id,
                "approver_id": trusted_approval.approver_id,
                "approver_permissions": sorted(
                    trusted_approval.approver_permissions
                ),
                "approved_at_ns": datetime_to_ns(trusted_approval.approved_at),
                "request_id": trusted_approval.request_id,
                "grant_id": trusted_approval.grant_id,
                "initiating_user_id": trusted_approval.initiating_user_id,
                "source_agent_id": trusted_approval.source_agent_id,
                "workload_identity": trusted_approval.workload_identity,
                "target_agent_id": trusted_approval.target_agent_id,
                "audience": trusted_approval.audience,
                "action": trusted_approval.action,
                "resource": trusted_approval.resource,
                "scopes": sorted(trusted_approval.scopes),
                "expires_at_ns": datetime_to_ns(trusted_approval.expires_at),
                "approved_operation_digest": (
                    trusted_approval.approved_operation_digest
                ),
            }
        return policy_input

    @staticmethod
    def _validate_trusted_approval(
        approval: TrustedA2AApproval,
        request: DelegationRequest,
        caller: AuthenticatedCaller,
        now: datetime,
    ) -> str | None:
        if not isinstance(approval, TrustedA2AApproval):
            return "approval_context_invalid"
        if (
            not approval.approval_id
            or not approval.approver_id
            or not approval.approver_authenticated
            or "a2a:approve" not in approval.approver_permissions
            or approval.approver_id == caller.user_id
            or approval.approved_at > now
            or approval.expires_at <= now
        ):
            return "approval_authority_invalid"
        try:
            UUID(approval.approval_id)
        except (TypeError, ValueError):
            return "approval_context_invalid"
        if (
            approval.request_id != str(request.request_id)
            or approval.grant_id != str(request.grant_id)
            or approval.initiating_user_id != caller.user_id
            or approval.source_agent_id != caller.agent_id
            or approval.workload_identity != caller.workload_id
            or approval.target_agent_id != request.target_agent_id
            or approval.audience != request.audience
            or approval.action != request.action
            or approval.resource != request.resource
            or approval.scopes != frozenset(request.scopes)
            or approval.expires_at != request.expires_at
        ):
            return "approval_context_mismatch"
        return None

    def _finish(
        self,
        decision: AuthorizationDecision,
        *,
        request: DelegationRequest | None = None,
        caller: AuthenticatedCaller | None = None,
        now: datetime,
    ) -> AuthorizationDecision:
        try:
            self._audit_sink.record(
                build_audit_event(decision, request, caller, now=now)
            )
        except Exception:
            logger.error("A2A audit recording failed; request denied")
            decision = AuthorizationDecision(
                DecisionStatus.DENY,
                "audit_recording_failed",
                "a2a-audit",
                decision.request_id,
                decision.grant_id,
            )
        return replace(
            decision,
            calling_agent_identity=caller.agent_id if caller else None,
            target_agent=request.target_agent_id if request else None,
            action=request.action if request else None,
            resource=request.resource if request else None,
            authenticated_user_id=caller.user_id if caller else None,
            delegated_scopes=tuple(request.scopes) if request else (),
            audience=request.audience if request else None,
            delegation_issued_at=request.issued_at if request else None,
            delegation_expires_at=request.expires_at if request else None,
            authenticated_workload_id=caller.workload_id if caller else None,
        )
