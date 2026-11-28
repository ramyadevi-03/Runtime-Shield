"""Redacted authorization audit events and an in-memory test sink."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hmac
import secrets
from typing import Protocol

from src.a2a.decision import AuthorizationDecision
from src.a2a.delegation import DelegationRequest
from src.a2a.identity import AuthenticatedCaller


_REFERENCE_KEY = secrets.token_bytes(32)


def _reference(value: str | None) -> str | None:
    if not value:
        return None
    return hmac.digest(_REFERENCE_KEY, value.encode("utf-8"), "sha256").hex()[:16]


@dataclass(frozen=True)
class AuditEvent:
    timestamp: str
    request_id: str | None
    grant_id: str | None
    decision: str
    reason_code: str
    policy_id: str
    action: str | None
    subject_ref: str | None
    source_agent_ref: str | None
    target_agent_ref: str | None
    resource_ref: str | None
    scope_count: int

    def to_dict(self) -> dict[str, object]:
        return {
            "event": "a2a.authorization",
            "timestamp": self.timestamp,
            "request_id": self.request_id,
            "grant_id": self.grant_id,
            "decision": self.decision,
            "reason_code": self.reason_code,
            "policy_id": self.policy_id,
            "action": self.action,
            "subject_ref": self.subject_ref,
            "source_agent_ref": self.source_agent_ref,
            "target_agent_ref": self.target_agent_ref,
            "resource_ref": self.resource_ref,
            "scope_count": self.scope_count,
        }


class AuditSink(Protocol):
    def record(self, event: AuditEvent) -> None:
        """Persist a redacted audit event or raise if recording fails."""


class InMemoryAuditSink:
    """Small test sink; it does not persist events outside the process."""

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def record(self, event: AuditEvent) -> None:
        self.events.append(event)


def build_audit_event(
    decision: AuthorizationDecision,
    request: DelegationRequest | None,
    caller: AuthenticatedCaller | None,
    resource: str | None = None,
    now: datetime | None = None,
) -> AuditEvent:
    timestamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return AuditEvent(
        timestamp=timestamp.isoformat(),
        request_id=decision.request_id,
        grant_id=decision.grant_id,
        decision=decision.status.value,
        reason_code=decision.reason_code,
        policy_id=decision.policy_id,
        action=request.action if request else None,
        subject_ref=_reference(caller.user_id if caller else None),
        source_agent_ref=_reference(caller.agent_id if caller else None),
        target_agent_ref=_reference(request.target_agent_id if request else None),
        resource_ref=_reference(resource or (request.resource if request else None)),
        scope_count=len(request.scopes) if request else 0,
    )
