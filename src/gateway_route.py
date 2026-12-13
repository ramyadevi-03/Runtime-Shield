"""Side-effect-free request authorization used by the existing Gateway route."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, replace
import hashlib
import json
import logging
import threading
from typing import Any, Protocol

from src.a2a.decision import DecisionStatus
from src.gateway_enforcement import (
    GatewayEnforcementError,
    GatewayPolicyRiskPath,
    GatewayPolicyRiskResult,
    normalize_gateway_tool_call,
)


_logger = logging.getLogger(__name__)
_RISK_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass(frozen=True)
class GatewayToolCall:
    request_id: str | int
    user_id: str
    user_role: str
    agent_id: str
    tool_name: str
    tool_args: Mapping[str, Any]
    policy_input: Mapping[str, Any]
    trace_id: str | None = None
    credential_requires_hitl: bool = False
    sandbox_tool: bool = False


@dataclass(frozen=True)
class GatewayRouteAuthorization:
    status: DecisionStatus
    reason_code: str
    policy_decision: Mapping[str, Any]
    risk_result: GatewayPolicyRiskResult | None
    argument_fingerprint: str
    context_fingerprint: str
    tool_name: str
    tool_args: Mapping[str, Any]

    @property
    def requires_hitl(self) -> bool:
        return self.status is DecisionStatus.HITL_REQUIRED


@dataclass(frozen=True)
class GatewayRouteOutcome:
    status: DecisionStatus
    reason_code: str
    request_id: str
    execution_attempted: bool
    execution_succeeded: bool | None


class GatewayRouteEventSink(Protocol):
    def record(self, event: Mapping[str, Any]) -> None:
        """Record a redacted and correlated route event."""


class InMemoryGatewayRouteEventSink:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def record(self, event: Mapping[str, Any]) -> None:
        self.events.append(dict(event))


class GatewayToolRequestHandler:
    """Injectable policy/risk/HITL gate shared with the bridge route.

    Provider execution remains outside this module so the bridge retains its
    sandbox and credential-broker routing. The `handle` method is an isolated
    compatibility harness used to verify the same gate with a synthetic
    approval and execution boundary.
    """

    def __init__(
        self,
        policy_risk_path: GatewayPolicyRiskPath,
        *,
        tool_is_registered: Callable[[str], bool] | None = None,
        audit_sink: GatewayRouteEventSink | None = None,
        telemetry_sink: GatewayRouteEventSink | None = None,
    ) -> None:
        self._policy_risk_path = policy_risk_path
        self._tool_is_registered = tool_is_registered or (lambda _name: True)
        self._audit_sink = audit_sink
        self._telemetry_sink = telemetry_sink
        self._dispatch_lock = threading.Lock()
        self._dispatched_requests: set[str] = set()

    def authorize(
        self,
        call: GatewayToolCall,
        *,
        policy_decision: Mapping[str, Any] | None = None,
    ) -> GatewayRouteAuthorization:
        invalid = self._validate_call(call)
        if invalid is not None:
            return self._denied(call, invalid)
        try:
            fingerprint = self._fingerprint(call.tool_args)
            context_fingerprint = self._context_fingerprint(call)
        except GatewayEnforcementError:
            return self._denied(call, "gateway_request_invalid")

        try:
            normalized_name, normalized_args = normalize_gateway_tool_call(
                call.tool_name, call.tool_args
            )
            if (
                normalized_name != call.tool_name
                or normalized_args != dict(call.tool_args)
            ):
                return self._denied(call, "gateway_request_not_normalized")
            if self._tool_is_registered(call.tool_name) is not True:
                return self._denied(call, "gateway_tool_unavailable")
        except GatewayEnforcementError:
            return self._denied(call, "gateway_request_invalid")
        except Exception as exc:
            _logger.error(
                "Gateway tool registry failed (%s); operation denied",
                type(exc).__name__,
            )
            return self._denied(call, "gateway_tool_registry_unavailable")

        try:
            if policy_decision is None:
                risk_result = self._policy_risk_path.authorize(
                    user_id=call.user_id,
                    user_role=call.user_role,
                    agent_id=call.agent_id,
                    tool_name=call.tool_name,
                    tool_args=call.tool_args,
                    policy_input=call.policy_input,
                    credential_requires_hitl=call.credential_requires_hitl,
                    sandbox_tool=call.sandbox_tool,
                )
                effective_policy = risk_result.policy_decision
            else:
                effective_policy = dict(policy_decision)
                risk_result = self._policy_risk_path.apply_risk_and_hitl(
                    effective_policy,
                    agent_id=call.agent_id,
                    user_id=call.user_id,
                    tool_name=call.tool_name,
                    tool_args=call.tool_args,
                    credential_requires_hitl=call.credential_requires_hitl,
                    sandbox_tool=call.sandbox_tool,
                )
        except GatewayEnforcementError as exc:
            _logger.error(
                "Gateway policy/risk enforcement failed (%s); operation denied",
                exc.reason_code,
            )
            return self._denied(call, exc.reason_code)

        if not risk_result.decision.get("allow", False):
            reason_code = (
                "gateway_policy_evaluation_failed"
                if risk_result.decision.get("policy_backend") == "error"
                else "gateway_risk_blocked"
                if risk_result.fraud_blocked
                else "runtime_policy_denied"
            )
            status = DecisionStatus.DENY
        elif risk_result.requires_hitl:
            status = DecisionStatus.HITL_REQUIRED
            reason_code = "gateway_risk_requires_hitl"
        else:
            status = DecisionStatus.ALLOW
            reason_code = "runtime_policy_allowed"

        return GatewayRouteAuthorization(
            status=status,
            reason_code=reason_code,
            policy_decision=dict(effective_policy),
            risk_result=risk_result,
            argument_fingerprint=fingerprint,
            context_fingerprint=context_fingerprint,
            tool_name=call.tool_name,
            tool_args=dict(call.tool_args),
        )

    def reauthorize_after_approval(
        self,
        call: GatewayToolCall,
        previous: GatewayRouteAuthorization,
    ) -> GatewayRouteAuthorization:
        try:
            fingerprint = self._fingerprint(call.tool_args)
            context_fingerprint = self._context_fingerprint(call)
        except GatewayEnforcementError:
            return self._denied(call, "gateway_approval_context_changed")
        if (
            previous.status is not DecisionStatus.HITL_REQUIRED
            or previous.tool_name != call.tool_name
            or previous.argument_fingerprint != fingerprint
            or previous.context_fingerprint != context_fingerprint
        ):
            return self._denied(call, "gateway_approval_context_changed")

        try:
            policy_input = dict(call.policy_input)
            agent = policy_input.get("agent")
            if not isinstance(agent, Mapping):
                return self._denied(call, "gateway_request_invalid")
            updated_agent = dict(agent)
            updated_agent["risk_score"] = self._policy_risk_path.current_risk_score(
                call.agent_id
            )
            policy_input["agent"] = updated_agent
        except (GatewayEnforcementError, TypeError, ValueError):
            return self._denied(call, "gateway_risk_evaluation_failed")

        fresh_call = replace(call, policy_input=policy_input)
        current = self.authorize(fresh_call)
        if current.status is DecisionStatus.DENY:
            return current
        if not self._reauthorization_is_safe(previous, current):
            return self._denied(call, "gateway_reauthorization_changed")
        return replace(
            current,
            status=DecisionStatus.ALLOW,
            reason_code="gateway_approval_reauthorized",
        )

    async def handle(
        self,
        call: GatewayToolCall,
        *,
        execute: Callable[[GatewayToolCall], Awaitable[bool]],
        approve: Callable[
            [GatewayToolCall, GatewayRouteAuthorization], Awaitable[bool]
        ]
        | None = None,
    ) -> GatewayRouteOutcome:
        request_id = str(call.request_id)
        with self._dispatch_lock:
            if request_id in self._dispatched_requests:
                return GatewayRouteOutcome(
                    DecisionStatus.DENY,
                    "gateway_replay_detected",
                    request_id,
                    False,
                    None,
                )
        authorization = self.authorize(call)
        try:
            await self._record_events(call, authorization, "authorized")
        except GatewayEnforcementError:
            return GatewayRouteOutcome(
                DecisionStatus.DENY,
                "gateway_audit_unavailable",
                request_id,
                False,
                None,
            )
        if authorization.status is DecisionStatus.DENY:
            return GatewayRouteOutcome(
                authorization.status,
                authorization.reason_code,
                request_id,
                False,
                None,
            )
        if authorization.requires_hitl:
            try:
                approved = approve is not None and await approve(
                    call, authorization
                )
            except Exception as exc:
                _logger.error(
                    "Gateway approval callback failed (%s); operation denied",
                    type(exc).__name__,
                )
                approved = False
            if not approved:
                return GatewayRouteOutcome(
                    DecisionStatus.DENY,
                    "gateway_approval_rejected",
                    request_id,
                    False,
                    None,
                )
            authorization = self.reauthorize_after_approval(call, authorization)
            try:
                await self._record_events(call, authorization, "reauthorized")
            except GatewayEnforcementError:
                return GatewayRouteOutcome(
                    DecisionStatus.DENY,
                    "gateway_audit_unavailable",
                    request_id,
                    False,
                    None,
                )
            if authorization.status is not DecisionStatus.ALLOW:
                return GatewayRouteOutcome(
                    DecisionStatus.DENY,
                    authorization.reason_code,
                    request_id,
                    False,
                    None,
                )

        with self._dispatch_lock:
            if request_id in self._dispatched_requests:
                return GatewayRouteOutcome(
                    DecisionStatus.DENY,
                    "gateway_replay_detected",
                    request_id,
                    False,
                    None,
                )
            self._dispatched_requests.add(request_id)

        try:
            succeeded = await execute(call)
        except Exception as exc:
            _logger.error(
                "Gateway execution result is unknown (%s); request is not retryable",
                type(exc).__name__,
            )
            succeeded = None
            reason_code = "gateway_execution_outcome_unknown"
        else:
            reason_code = (
                "gateway_execution_succeeded"
                if succeeded is True
                else "gateway_execution_failed"
            )
            if type(succeeded) is not bool:
                succeeded = None
                reason_code = "gateway_execution_outcome_unknown"

        outcome = GatewayRouteOutcome(
            status=DecisionStatus.ALLOW if succeeded is True else DecisionStatus.DENY,
            reason_code=reason_code,
            request_id=request_id,
            execution_attempted=True,
            execution_succeeded=succeeded,
        )
        try:
            await self._record_events(call, authorization, "executed", outcome)
        except GatewayEnforcementError:
            return GatewayRouteOutcome(
                DecisionStatus.DENY,
                "gateway_audit_unavailable_after_execution",
                request_id,
                True,
                outcome.execution_succeeded,
            )
        return outcome

    async def _record_events(
        self,
        call: GatewayToolCall,
        authorization: GatewayRouteAuthorization,
        stage: str,
        outcome: GatewayRouteOutcome | None = None,
    ) -> None:
        if self._audit_sink is None and self._telemetry_sink is None:
            return
        result = authorization.risk_result
        event = {
            "event": "gateway.tool_enforcement",
            "stage": stage,
            "request_id": str(call.request_id),
            "trace_id": call.trace_id,
            "tool_name": call.tool_name,
            "decision": (
                outcome.status.value
                if outcome is not None
                else authorization.status.value
            ),
            "reason_code": (
                outcome.reason_code
                if outcome is not None
                else authorization.reason_code
            ),
            "risk_delta": (
                result.decision.get("risk_delta") if result is not None else None
            ),
            "execution_attempted": (
                outcome.execution_attempted if outcome is not None else False
            ),
            "execution_succeeded": (
                outcome.execution_succeeded if outcome is not None else None
            ),
        }
        try:
            if self._audit_sink is not None:
                self._audit_sink.record(event)
            if self._telemetry_sink is not None:
                self._telemetry_sink.record(event)
        except Exception as exc:
            _logger.error(
                "Gateway audit/telemetry recording failed (%s)",
                type(exc).__name__,
            )
            raise GatewayEnforcementError("gateway_audit_unavailable") from exc

    @staticmethod
    def _validate_call(call: GatewayToolCall) -> str | None:
        if (
            not isinstance(call, GatewayToolCall)
            or not isinstance(call.request_id, (str, int))
            or isinstance(call.request_id, bool)
            or not call.request_id
            or not isinstance(call.user_id, str)
            or not call.user_id
            or not isinstance(call.user_role, str)
            or not call.user_role
            or not isinstance(call.agent_id, str)
            or not call.agent_id
            or not isinstance(call.tool_name, str)
            or not call.tool_name
            or not isinstance(call.tool_args, Mapping)
            or not isinstance(call.policy_input, Mapping)
        ):
            return "gateway_request_invalid"
        user = call.policy_input.get("user")
        workload = call.policy_input.get("workload")
        agent = call.policy_input.get("agent")
        mcp = call.policy_input.get("mcp")
        request = call.policy_input.get("request")
        if (
            not isinstance(user, Mapping)
            or user.get("id") != call.user_id
            or user.get("role") != call.user_role
            or not isinstance(workload, Mapping)
            or workload.get("spiffe_id") != call.agent_id
            or not isinstance(agent, Mapping)
            or agent.get("id") != call.agent_id
            or not isinstance(mcp, Mapping)
            or mcp.get("tool") != call.tool_name
            or not isinstance(request, Mapping)
            or request.get("original_args") != dict(call.tool_args)
        ):
            return "gateway_request_context_mismatch"
        return None

    @staticmethod
    def _fingerprint(arguments: Mapping[str, Any]) -> str:
        try:
            serialized = json.dumps(
                arguments,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise GatewayEnforcementError("gateway_request_invalid") from exc
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    @staticmethod
    def _context_fingerprint(call: GatewayToolCall) -> str:
        policy_input = dict(call.policy_input)
        agent = policy_input.get("agent")
        if not isinstance(agent, Mapping):
            raise GatewayEnforcementError("gateway_request_invalid")
        normalized_agent = dict(agent)
        normalized_agent.pop("risk_score", None)
        policy_input["agent"] = normalized_agent
        try:
            serialized = json.dumps(
                policy_input,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise GatewayEnforcementError("gateway_request_invalid") from exc
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    @staticmethod
    def _reauthorization_is_safe(
        previous: GatewayRouteAuthorization,
        current: GatewayRouteAuthorization,
    ) -> bool:
        if previous.risk_result is None or current.risk_result is None:
            return False
        old_policy = previous.policy_decision
        new_policy = current.policy_decision
        old_result = previous.risk_result
        new_result = current.risk_result
        old_id = old_policy.get("rule_id")
        new_id = new_policy.get("rule_id")
        old_severity = old_result.final_severity.casefold()
        new_severity = new_result.final_severity.casefold()
        return (
            current.status in {DecisionStatus.ALLOW, DecisionStatus.HITL_REQUIRED}
            and old_policy.get("allow") is True
            and new_policy.get("allow") is True
            and isinstance(old_id, str)
            and bool(old_id)
            and old_id == new_id
            and current.argument_fingerprint == previous.argument_fingerprint
            and current.context_fingerprint == previous.context_fingerprint
            and new_result.decision.get("risk_delta", 0)
            <= old_result.decision.get("risk_delta", 0)
            and old_severity in _RISK_RANK
            and new_severity in _RISK_RANK
            and _RISK_RANK[new_severity] <= _RISK_RANK[old_severity]
            and (
                old_result.decision.get("quarantine", False)
                or not new_result.decision.get("quarantine", False)
            )
        )

    @staticmethod
    def _denied(
        call: GatewayToolCall, reason_code: str
    ) -> GatewayRouteAuthorization:
        fingerprint = ""
        if isinstance(getattr(call, "tool_args", None), Mapping):
            try:
                fingerprint = GatewayToolRequestHandler._fingerprint(call.tool_args)
            except GatewayEnforcementError:
                pass
        return GatewayRouteAuthorization(
            status=DecisionStatus.DENY,
            reason_code=reason_code,
            policy_decision={},
            risk_result=None,
            argument_fingerprint=fingerprint,
            context_fingerprint="",
            tool_name=getattr(call, "tool_name", ""),
            tool_args=(
                dict(call.tool_args)
                if isinstance(getattr(call, "tool_args", None), Mapping)
                else {}
            ),
        )
