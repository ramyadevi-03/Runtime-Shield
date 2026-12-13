"""Opt-in FastAPI entry point for the isolated A2A-to-Gateway development flow."""

from __future__ import annotations

import asyncio
import os
import re
import threading
from collections.abc import Iterable, Mapping
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from src.a2a.approval import (
    ApprovalAction,
    ApprovedOperation,
    ApprovalStateError,
    ApprovalStatus,
    ApprovalWorkflow,
    operation_fingerprint,
)
from src.a2a.decision import DecisionStatus
from src.a2a.enforcement import (
    A2AEnforcementAdapter,
    GatewayPolicyEvaluationError,
    GatewayRiskEvaluationError,
)
from src.a2a.gateway_adapter import (
    GatewayPolicyRiskDecision,
    gateway_reauthorization_is_safe,
)
from src.a2a.tool_mapping import ConstrainedToolRequest
from src.a2a.persistent_development import (
    PersistentDevelopmentState,
    PersistentStateError,
)
from src.gateway_enforcement import (
    GatewayEnforcementError,
    GatewayPolicyRiskPath,
    normalize_gateway_tool_call,
)


_REASON_PATTERN = re.compile(r"\A[a-z][a-z0-9_.-]{0,95}\Z")
_A2A_DEV_GATE = "A2A_DEV_INTEGRATION_ENABLED"
_SYNTHETIC_TOOLS = frozenset(
    {
        "a2a.test.case_summary",
        "a2a.test.host_isolation_simulation",
        "a2a.test.gateway_denied",
    }
)
_READ_ONLY_GATEWAY_TOOLS = frozenset({"sandbox.read_repository"})
_SAFE_REPOSITORY_ARGUMENTS = {"repository": "runtime-shield/demo"}


class GatewayPolicyEngineAdapter:
    """Adapt the isolated OPA evaluator to the Gateway's existing policy helper."""

    backend = "opa"

    def __init__(self, evaluator: Any) -> None:
        self._evaluator = evaluator

    def evaluate_policy(self, policy_input: Mapping[str, Any]) -> dict[str, Any]:
        result = self._evaluator.evaluate(policy_input)
        if not isinstance(result, Mapping):
            raise GatewayPolicyEvaluationError(
                "Runtime Shield policy result is invalid"
            )
        return dict(result)


class A2AGatewayPolicyRiskEvaluator:
    """Evaluate the mapped A2A tool through the shared Gateway policy/risk path."""

    def __init__(
        self,
        gateway_path: GatewayPolicyRiskPath,
        *,
        persistent_state: PersistentDevelopmentState | None = None,
        allowed_tool_names: Iterable[str] | None = None,
    ) -> None:
        allowed = (
            _SYNTHETIC_TOOLS
            if allowed_tool_names is None
            else frozenset(allowed_tool_names)
        )
        if (
            not allowed
            or any(
                not isinstance(name, str)
                or name not in _SYNTHETIC_TOOLS | _READ_ONLY_GATEWAY_TOOLS
                for name in allowed
            )
        ):
            raise ValueError("Gateway A2A tool allowlist is invalid")
        self._gateway_path = gateway_path
        self._persistent_state = persistent_state
        self._allowed_tool_names = allowed
        self._state_lock = threading.Lock()
        self._pending_decisions: dict[
            tuple[str, str], GatewayPolicyRiskDecision
        ] = {}
        self._approved_records: dict[tuple[str, str], Any] = {}
        self._used_approval_ids: set[str] = set()

    async def evaluate(
        self, request: ConstrainedToolRequest
    ) -> GatewayPolicyRiskDecision:
        key = (request.request_id, request.grant_id)
        with self._state_lock:
            approval_record = self._approved_records.pop(key, None)

        try:
            tool_name, normalized_args = normalize_gateway_tool_call(
                request.tool_name, request.arguments
            )
        except GatewayEnforcementError as exc:
            raise GatewayPolicyEvaluationError(
                "Gateway tool mapping is invalid"
            ) from exc
        if (
            tool_name not in self._allowed_tool_names
            or tool_name != request.tool_name
            or normalized_args != dict(request.arguments)
            or (
                tool_name == "sandbox.read_repository"
                and normalized_args != _SAFE_REPOSITORY_ARGUMENTS
            )
        ):
            raise GatewayPolicyEvaluationError(
                "tool is outside the configured Gateway development allowlist"
            )

        gateway_agent_identity = (
            request.target_agent_id
            if tool_name in _READ_ONLY_GATEWAY_TOOLS
            else request.workload_identity
        )
        try:
            risk_score = self._gateway_path.current_risk_score(
                gateway_agent_identity
            )
        except GatewayEnforcementError as exc:
            raise GatewayRiskEvaluationError(
                "Runtime Shield risk engine is unavailable"
            ) from exc

        policy_args = dict(normalized_args)
        policy_args["role"] = "user"
        policy_input = {
            "user": {
                "id": request.initiating_user_id,
                "sub": request.initiating_user_id,
                "role": "user",
                "scopes": sorted(request.delegated_scopes),
            },
            "workload": {
                "spiffe_id": gateway_agent_identity,
                "id": gateway_agent_identity,
            },
            "agent": {
                "id": gateway_agent_identity,
                "risk_score": risk_score,
            },
            "mcp": {
                "server": (
                    "a2a-development-synthetic"
                    if tool_name in _SYNTHETIC_TOOLS
                    else "runtime-shield-a2a"
                ),
                "tool": tool_name,
                "action": "call",
            },
            "resource": {"path": policy_args.get("path", "")},
            "request": {
                "contains_pii": False,
                "prompt_injection_detected": False,
                "original_args": policy_args,
            },
        }

        try:
            result = await asyncio.to_thread(
                self._gateway_path.authorize,
                user_id=request.initiating_user_id,
                user_role="user",
                agent_id=gateway_agent_identity,
                tool_name=tool_name,
                tool_args=policy_args,
                policy_input=policy_input,
            )
        except GatewayEnforcementError as exc:
            raise GatewayRiskEvaluationError(
                "Runtime Shield policy/risk path failed"
            ) from exc

        policy = result.decision
        backend_error = policy.get("policy_backend") == "error"
        if not policy["allow"]:
            status = DecisionStatus.DENY
            reason_code = (
                "gateway_policy_evaluation_failed"
                if backend_error
                else "gateway_risk_blocked"
                if result.fraud_blocked
                else "runtime_policy_denied"
            )
        elif result.requires_hitl:
            status = DecisionStatus.HITL_REQUIRED
            reason_code = "gateway_risk_requires_hitl"
        else:
            status = DecisionStatus.ALLOW
            reason_code = "runtime_policy_allowed"

        policy_id = str(policy.get("rule_id", "runtime_policy"))
        if _REASON_PATTERN.fullmatch(policy_id) is None:
            policy_id = "runtime_policy"
        risk_classification = result.final_severity.casefold()
        if risk_classification not in {"low", "medium", "high", "critical"}:
            risk_classification = "medium"
        effective_permissions = (
            request.required_scopes
            if status is not DecisionStatus.DENY
            else frozenset()
        )
        decision = GatewayPolicyRiskDecision(
            status=status,
            reason_code=reason_code,
            policy_id=policy_id,
            effective_permissions=effective_permissions,
            risk_delta=policy["risk_delta"],
            risk_classification=risk_classification,
            quarantine=policy["quarantine"],
        )

        if approval_record is not None:
            with self._state_lock:
                previous = self._pending_decisions.pop(key, None)
            try:
                if self._persistent_state is not None:
                    persisted = self._persistent_state.load_gateway_decision(*key)
                    if previous is None and persisted is not None:
                        previous = persisted.decision
                    self._persistent_state.clear_gateway_decision(*key)
            except PersistentStateError as exc:
                raise GatewayRiskEvaluationError(
                    "persistent Gateway approval state is unavailable"
                ) from exc
            if (
                previous is None
                or previous.status is not DecisionStatus.HITL_REQUIRED
                or not gateway_reauthorization_is_safe(previous, decision)
            ):
                return GatewayPolicyRiskDecision(
                    status=DecisionStatus.DENY,
                    reason_code="gateway_reauthorization_changed",
                    policy_id=decision.policy_id,
                    effective_permissions=decision.effective_permissions,
                    risk_delta=decision.risk_delta,
                    risk_classification=decision.risk_classification,
                    quarantine=decision.quarantine,
                )
            decision = GatewayPolicyRiskDecision(
                status=DecisionStatus.ALLOW,
                reason_code="gateway_approval_reauthorized",
                policy_id=decision.policy_id,
                effective_permissions=decision.effective_permissions,
                risk_delta=decision.risk_delta,
                risk_classification=decision.risk_classification,
                quarantine=decision.quarantine,
            )
        elif decision.status is DecisionStatus.HITL_REQUIRED:
            with self._state_lock:
                self._pending_decisions[key] = decision
            if self._persistent_state is not None:
                try:
                    self._persistent_state.save_gateway_decision(request, decision)
                except PersistentStateError as exc:
                    raise GatewayRiskEvaluationError(
                        "persistent Gateway approval state is unavailable"
                    ) from exc
        elif self._persistent_state is not None:
            try:
                self._persistent_state.clear_gateway_decision(*key)
            except PersistentStateError as exc:
                raise GatewayRiskEvaluationError(
                    "persistent Gateway approval state is unavailable"
                ) from exc

        return decision

    def authorize_approval(
        self, request: ConstrainedToolRequest, record: Any
    ) -> GatewayPolicyRiskDecision | None:
        key = (request.request_id, request.grant_id)
        with self._state_lock:
            previous_decision = self._pending_decisions.get(key)
        context = getattr(record, "context", None)
        if (
            getattr(record, "status", None) is not ApprovalStatus.APPROVED
            or getattr(context, "phase", None) != "tool_boundary"
            or getattr(context, "request_id", None) != request.request_id
            or getattr(context, "grant_id", None) != request.grant_id
            or not isinstance(getattr(record, "approval_id", None), str)
        ):
            raise GatewayRiskEvaluationError(
                "Gateway approval is not bound to this request"
            )
        if self._persistent_state is not None:
            permissions = getattr(
                getattr(record, "operation", None),
                "effective_permissions",
                frozenset(),
            )
            operation = ApprovedOperation(
                action=request.action,
                resource=request.resource,
                target_agent_id=request.target_agent_id,
                tool_name=request.tool_name,
                arguments=request.arguments,
                effective_permissions=permissions,
            )
            persisted_fingerprint = operation_fingerprint(operation)
            persisted = self._persistent_state.load_gateway_decision(*key)
            if (
                persisted is None
                or persisted.operation_fingerprint != persisted_fingerprint
                or getattr(record, "operation_fingerprint", None)
                != persisted_fingerprint
            ):
                raise GatewayRiskEvaluationError(
                    "Gateway approval operation changed"
                )
            with self._state_lock:
                self._pending_decisions[key] = persisted.decision
            previous_decision = persisted.decision
        with self._state_lock:
            if record.approval_id in self._used_approval_ids:
                raise GatewayRiskEvaluationError("Gateway approval was replayed")
            if key not in self._pending_decisions:
                raise GatewayRiskEvaluationError("Gateway approval is not pending")
            self._used_approval_ids.add(record.approval_id)
            self._approved_records[key] = record
        return previous_decision


def create_a2a_gateway_app(
    adapter: A2AEnforcementAdapter,
    approval_workflow: ApprovalWorkflow,
    *,
    enabled: bool | None = None,
) -> FastAPI:
    """Create an isolated app whose routes are disabled unless explicitly enabled."""
    app = FastAPI(
        title="Runtime Shield A2A Development Integration",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    is_enabled = enabled

    def integration_enabled() -> bool:
        if is_enabled is not None:
            return is_enabled
        return os.environ.get(_A2A_DEV_GATE, "").strip().casefold() == "true"

    def denied_when_disabled() -> JSONResponse | None:
        if not integration_enabled():
            return JSONResponse(
                status_code=404,
                content={"decision": "DENY", "reason_code": "integration_disabled"},
            )
        return None

    def bearer_credential(request: Request) -> str:
        parts = request.headers.get("authorization", "").split()
        if len(parts) != 2 or parts[0].casefold() != "bearer":
            return ""
        return parts[1]

    def outcome_response(outcome: Any) -> JSONResponse:
        if outcome.reason_code in {
            "authentication_failed",
            "authentication_provider_failed",
        }:
            status_code = 401
        else:
            status_code = {
                DecisionStatus.ALLOW: 200,
                DecisionStatus.HITL_REQUIRED: 202,
                DecisionStatus.DENY: 403,
            }[outcome.status]
        content = {
            "decision": outcome.status.value,
            "reason_code": outcome.reason_code,
            "request_id": outcome.request_id,
            "execution_permitted": outcome.execution_permitted,
            "pending_approval": outcome.pending_approval,
            "execution_attempted": outcome.execution_attempted,
            "execution_succeeded": outcome.execution_succeeded,
            "approval_id": outcome.approval_id,
        }
        return JSONResponse(status_code=status_code, content=content)

    async def parse_payload(request: Request) -> tuple[Any, JSONResponse | None]:
        try:
            return await request.json(), None
        except ValueError:
            return None, JSONResponse(
                status_code=400,
                content={"reason_code": "request_json_invalid"},
            )

    @app.post("/a2a/execute")
    async def execute(request: Request) -> JSONResponse:
        disabled = denied_when_disabled()
        if disabled is not None:
            return disabled
        payload, invalid = await parse_payload(request)
        if invalid is not None:
            return invalid
        return outcome_response(
            await adapter.enforce(bearer_credential(request), payload)
        )

    @app.post("/a2a/approvals/{approval_id}/decision")
    async def decide_approval(
        approval_id: str,
        request: Request,
    ) -> JSONResponse:
        disabled = denied_when_disabled()
        if disabled is not None:
            return disabled
        payload, invalid = await parse_payload(request)
        if invalid is not None:
            return invalid
        if not isinstance(payload, dict):
            return JSONResponse(
                status_code=400,
                content={"reason_code": "approval_request_invalid"},
            )
        try:
            action = ApprovalAction(payload.get("action"))
        except (TypeError, ValueError):
            return JSONResponse(
                status_code=400,
                content={"reason_code": "approval_action_invalid"},
            )
        if action is ApprovalAction.APPROVE:
            try:
                record = await approval_workflow.get(approval_id)
            except ApprovalStateError:
                return JSONResponse(
                    status_code=404,
                    content={"reason_code": "approval_not_found"},
                )
            if record.status is not ApprovalStatus.PENDING:
                return JSONResponse(
                    status_code=409,
                    content={"reason_code": "approval_not_pending"},
                )
            approved_operation_fingerprint = record.operation_fingerprint
        else:
            approved_operation_fingerprint = None
        try:
            record = await approval_workflow.decide(
                approval_id,
                bearer_credential(request),
                action,
                approved_operation_fingerprint=approved_operation_fingerprint,
            )
        except ApprovalStateError:
            return JSONResponse(
                status_code=403,
                content={"reason_code": "approval_decision_rejected"},
            )
        return JSONResponse(
            status_code=200,
            content={
                "approval_id": record.approval_id,
                "approval_status": record.status.value,
            },
        )

    @app.post("/a2a/approvals/{approval_id}/resume")
    async def resume_approval(
        approval_id: str,
        request: Request,
    ) -> JSONResponse:
        disabled = denied_when_disabled()
        if disabled is not None:
            return disabled
        payload, invalid = await parse_payload(request)
        if invalid is not None:
            return invalid
        return outcome_response(
            await adapter.resume(
                bearer_credential(request), payload, approval_id
            )
        )

    return app
