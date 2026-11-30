"""Redacted in-memory A2A telemetry contracts for isolated testing."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import secrets
from typing import Callable, Protocol


@dataclass(frozen=True)
class A2ATelemetryEvent:
    stage: str
    timestamp: datetime
    trace_id: str | None
    request_id: str | None
    grant_id: str | None
    parent_request_id: str | None
    parent_grant_id: str | None
    source_agent_ref: str | None
    target_agent_ref: str | None
    workload_ref: str | None
    user_ref: str | None
    resource_ref: str | None
    action: str | None
    tool_name: str | None
    validation_outcome: str
    a2a_policy_decision: str
    mapping_decision: str
    tool_boundary_decision: str | None
    risk_delta: int | None
    risk_classification: str | None
    quarantine: bool | None
    hitl_status: str
    final_execution_outcome: str
    approval_id: str | None
    reason_code: str
    delegated_scope_count: int
    effective_permission_count: int

    def to_dict(self) -> dict[str, object]:
        return {
            "event": "a2a.security",
            "stage": self.stage,
            "timestamp": self.timestamp.isoformat(),
            "trace_id": self.trace_id,
            "request_id": self.request_id,
            "grant_id": self.grant_id,
            "parent_request_id": self.parent_request_id,
            "parent_grant_id": self.parent_grant_id,
            "source_agent_ref": self.source_agent_ref,
            "target_agent_ref": self.target_agent_ref,
            "workload_ref": self.workload_ref,
            "user_ref": self.user_ref,
            "resource_ref": self.resource_ref,
            "action": self.action,
            "tool_name": self.tool_name,
            "validation_outcome": self.validation_outcome,
            "a2a_policy_decision": self.a2a_policy_decision,
            "mapping_decision": self.mapping_decision,
            "tool_boundary_decision": self.tool_boundary_decision,
            "risk_delta": self.risk_delta,
            "risk_classification": self.risk_classification,
            "quarantine": self.quarantine,
            "hitl_status": self.hitl_status,
            "final_execution_outcome": self.final_execution_outcome,
            "approval_id": self.approval_id,
            "reason_code": self.reason_code,
            "delegated_scope_count": self.delegated_scope_count,
            "effective_permission_count": self.effective_permission_count,
        }


class TelemetrySink(Protocol):
    def record(self, event: A2ATelemetryEvent) -> None:
        """Store a redacted event or raise when telemetry is unavailable."""


class InMemoryTelemetrySink:
    """Test sink retaining only structured, redacted events in this process."""

    def __init__(self) -> None:
        self.events: list[A2ATelemetryEvent] = []

    def record(self, event: A2ATelemetryEvent) -> None:
        self.events.append(event)


class A2ATelemetryAdapter:
    """Build keyed identity/resource references before handing events to a sink."""

    def __init__(
        self,
        sink: TelemetrySink,
        *,
        clock: Callable[[], datetime] | None = None,
        reference_key: bytes | None = None,
    ) -> None:
        if reference_key is not None and len(reference_key) < 16:
            raise ValueError("telemetry reference key must be at least 16 bytes")
        self._sink = sink
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._reference_key = reference_key or secrets.token_bytes(32)

    def record(
        self,
        *,
        stage: str,
        trace_id: str | None,
        request_id: str | None,
        grant_id: str | None,
        parent_request_id: str | None = None,
        parent_grant_id: str | None = None,
        source_agent_id: str | None = None,
        target_agent_id: str | None = None,
        workload_identity: str | None = None,
        user_id: str | None = None,
        resource: str | None = None,
        action: str | None = None,
        tool_name: str | None = None,
        validation_outcome: str = "not_run",
        a2a_policy_decision: str = "DENY",
        mapping_decision: str = "not_run",
        tool_boundary_decision: str | None = None,
        risk_delta: int | None = None,
        risk_classification: str | None = None,
        quarantine: bool | None = None,
        hitl_status: str = "not_required",
        final_execution_outcome: str = "not_attempted",
        approval_id: str | None = None,
        reason_code: str = "unspecified",
        delegated_scope_count: int = 0,
        effective_permission_count: int = 0,
    ) -> None:
        event = A2ATelemetryEvent(
            stage=stage,
            timestamp=self._clock(),
            trace_id=trace_id,
            request_id=request_id,
            grant_id=grant_id,
            parent_request_id=parent_request_id,
            parent_grant_id=parent_grant_id,
            source_agent_ref=self._reference(source_agent_id),
            target_agent_ref=self._reference(target_agent_id),
            workload_ref=self._reference(workload_identity),
            user_ref=self._reference(user_id),
            resource_ref=self._reference(resource),
            action=action,
            tool_name=tool_name,
            validation_outcome=validation_outcome,
            a2a_policy_decision=a2a_policy_decision,
            mapping_decision=mapping_decision,
            tool_boundary_decision=tool_boundary_decision,
            risk_delta=risk_delta,
            risk_classification=risk_classification,
            quarantine=quarantine,
            hitl_status=hitl_status,
            final_execution_outcome=final_execution_outcome,
            approval_id=approval_id,
            reason_code=reason_code,
            delegated_scope_count=delegated_scope_count,
            effective_permission_count=effective_permission_count,
        )
        self._sink.record(event)

    def _reference(self, value: str | None) -> str | None:
        if not value:
            return None
        return hmac.digest(
            self._reference_key, value.encode("utf-8"), hashlib.sha256
        ).hex()[:20]
