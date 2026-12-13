"""Explicit authorization outcomes; HITL is never an execution grant."""

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Optional


class DecisionStatus(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    HITL_REQUIRED = "HITL_REQUIRED"


@dataclass(frozen=True)
class AuthorizationDecision:
    status: DecisionStatus
    reason_code: str
    policy_id: str
    request_id: Optional[str] = None
    grant_id: Optional[str] = None
    calling_agent_identity: Optional[str] = None
    target_agent: Optional[str] = None
    action: Optional[str] = None
    resource: Optional[str] = None
    authenticated_user_id: Optional[str] = None
    delegated_scopes: tuple[str, ...] = ()
    audience: Optional[str] = None
    delegation_issued_at: Optional[datetime] = None
    delegation_expires_at: Optional[datetime] = None
    authenticated_workload_id: Optional[str] = None

    @property
    def can_execute(self) -> bool:
        return self.status is DecisionStatus.ALLOW

    @property
    def requires_hitl(self) -> bool:
        return self.status is DecisionStatus.HITL_REQUIRED

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status.value,
            "can_execute": self.can_execute,
            "requires_hitl": self.requires_hitl,
            "reason_code": self.reason_code,
            "policy_id": self.policy_id,
            "request_id": self.request_id,
            "grant_id": self.grant_id,
            "calling_agent_identity": self.calling_agent_identity,
            "target_agent": self.target_agent,
            "action": self.action,
            "resource": self.resource,
        }
