"""Import-safe policy, risk, and HITL path shared with the Gateway bridge."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from src.fraud_detection import FraudDetectionEngine
from src.librechat_intent import requires_hitl
from src.policy_helpers import evaluate_tool_policy_with_engines


_CANONICAL_TOOL_NAMES = {
    "readfile": "read_file",
    "listdirectory": "list_directory",
    "writefile": "write_file",
    "fetchurl": "fetch_url",
    "getcurrentuser": "GetCurrentUser",
    "getusertransactions": "GetUserTransactions",
    "getsystemconfig": "get_system_config",
    "fetchinternaldb": "fetch_internal_db",
    "keycloaklistusers": "keycloak_list_users",
    "keycloaklistusersessions": "keycloak_list_user_sessions",
    "keycloakrevokeusersessions": "keycloak_revoke_user_sessions",
    "keycloakgetuserevents": "keycloak_get_user_events",
    "keycloaksecurityreport": "keycloak_security_report",
    "keycloakgeneratepolicy": "keycloak_generate_policy",
    "keycloakquarantineuser": "keycloak_quarantine_user",
    "keycloakrundrills": "keycloak_run_drills",
    "scandependencies": "ScanDependencies",
    "scansecrets": "ScanSecrets",
    "getsystemmetrics": "GetSystemMetrics",
    "getactiveconnections": "GetActiveConnections",
}


def normalize_gateway_tool_call(
    tool_name: str, tool_args: Mapping[str, Any]
) -> tuple[str, dict[str, Any]]:
    if not isinstance(tool_name, str) or not isinstance(tool_args, Mapping):
        raise GatewayEnforcementError("tool_request_invalid")
    normalized_name = _CANONICAL_TOOL_NAMES.get(
        tool_name.lower().replace("_", ""), tool_name
    )
    normalized_args = dict(tool_args)
    if normalized_name in {"read_file", "write_file", "list_directory"}:
        path = normalized_args.get("path")
        if isinstance(path, str):
            normalized_path = path.replace("\\", "/")
            prefix = "runtime-shield-for-agentic-systems/"
            if normalized_path.lower().startswith(prefix):
                normalized_args["path"] = normalized_path[len(prefix):]
    return normalized_name, normalized_args


class GatewayEnforcementError(RuntimeError):
    """The Gateway policy/risk path could not make a safe decision."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


@dataclass(frozen=True)
class GatewayPolicyRiskResult:
    policy_decision: dict[str, Any]
    decision: dict[str, Any]
    final_action: str
    final_reason: str
    final_severity: str
    fraud_blocked: bool
    requires_hitl: bool


class _FraudDecision:
    def __init__(
        self,
        action: str,
        reason: str,
        name: str,
        risk_delta: int,
        quarantine: bool,
    ) -> None:
        self.action = action
        self.reason = reason
        self.name = name
        self.risk_delta = risk_delta
        self.quarantine = quarantine
        self.severity = "critical" if action == "deny" else "medium"
        self.stage = "policy-engine"


class GatewayPolicyRiskPath:
    """Call the same policy helper, fraud engine and HITL predicate as bridge."""

    def __init__(
        self,
        active_policy_engine: Any,
        fraud_engine: FraudDetectionEngine,
    ) -> None:
        self._active_policy_engine = active_policy_engine
        self._fraud_engine = fraud_engine

    def current_risk_score(self, agent_id: str) -> int:
        if self._fraud_engine is None:
            raise GatewayEnforcementError("risk_engine_unavailable")
        with self._fraud_engine.lock:
            score = self._fraud_engine.agent_risk_scores.get(agent_id, 0)
        if type(score) is not int or score < 0:
            raise GatewayEnforcementError("risk_score_invalid")
        return score

    def evaluate_policy(
        self,
        *,
        user_id: str,
        user_role: str,
        tool_name: str,
        policy_input: Mapping[str, Any],
    ) -> dict[str, Any]:
        if self._active_policy_engine is None:
            return self._policy_failure("policy_engine_unavailable")
        try:
            decision = evaluate_tool_policy_with_engines(
                self._active_policy_engine,
                self._fraud_engine,
                user_id,
                user_role,
                tool_name,
                request_context=policy_input.get("request", {}),
                policy_input=dict(policy_input),
            )
        except Exception:
            return self._policy_failure("policy_evaluation_failed")
        if not isinstance(decision, dict) or type(decision.get("allow")) is not bool:
            return self._policy_failure("policy_result_invalid")

        normalized = dict(decision)
        risk_delta = normalized.get("risk_delta", 0)
        if type(risk_delta) is not int or risk_delta < 0:
            return self._policy_failure("policy_result_invalid")
        if type(normalized.get("redact_output", False)) is not bool:
            return self._policy_failure("policy_result_invalid")
        if type(normalized.get("quarantine", False)) is not bool:
            return self._policy_failure("policy_result_invalid")
        normalized["risk_delta"] = risk_delta
        normalized["redact_output"] = normalized.get("redact_output", False)
        normalized["quarantine"] = normalized.get("quarantine", False)
        normalized["reason"] = str(normalized.get("reason", "Policy decision"))
        normalized["rule_id"] = str(normalized.get("rule_id", "unnamed"))
        normalized["policy_backend"] = str(
            normalized.get("policy_backend", "unknown")
        )
        if normalized["policy_backend"] in {"none", "error"}:
            normalized["allow"] = False
        return normalized

    def apply_risk_and_hitl(
        self,
        policy_decision: Mapping[str, Any],
        *,
        agent_id: str,
        user_id: str,
        tool_name: str,
        tool_args: Mapping[str, Any],
        credential_requires_hitl: bool = False,
        sandbox_tool: bool = False,
    ) -> GatewayPolicyRiskResult:
        decision = dict(policy_decision)
        risk_delta = decision.get("risk_delta", 0)
        if type(risk_delta) is not int or risk_delta < 0:
            raise GatewayEnforcementError("policy_result_invalid")
        if credential_requires_hitl:
            risk_delta = max(10, risk_delta)
        decision["risk_delta"] = risk_delta

        action = (
            "deny"
            if not decision["allow"]
            else "redact"
            if decision["redact_output"]
            else "allow"
        )
        gateway_decision = _FraudDecision(
            action,
            decision["reason"],
            decision["rule_id"],
            risk_delta,
            decision["quarantine"],
        )
        try:
            fraud_blocked, final_action, final_reason, final_severity = (
                self._fraud_engine.analyze(
                    agent=agent_id,
                    decision=gateway_decision,
                    tool_name=tool_name,
                    tool_args=dict(tool_args),
                    user_id=user_id,
                    risk_delta_override=risk_delta,
                )
            )
        except Exception as exc:
            raise GatewayEnforcementError("risk_evaluation_failed") from exc
        if type(fraud_blocked) is not bool:
            raise GatewayEnforcementError("risk_result_invalid")
        if fraud_blocked:
            decision["allow"] = False
            decision["reason"] = final_reason

        hitl_required = requires_hitl(
            tool_name,
            risk_delta=risk_delta,
            quarantine=decision["quarantine"],
            credential_requires_hitl=credential_requires_hitl,
            sandbox_tool=sandbox_tool,
        )
        return GatewayPolicyRiskResult(
            policy_decision=dict(policy_decision),
            decision=decision,
            final_action=str(final_action),
            final_reason=str(final_reason),
            final_severity=str(final_severity),
            fraud_blocked=fraud_blocked,
            requires_hitl=hitl_required,
        )

    def authorize(
        self,
        *,
        user_id: str,
        user_role: str,
        agent_id: str,
        tool_name: str,
        tool_args: Mapping[str, Any],
        policy_input: Mapping[str, Any],
        credential_requires_hitl: bool = False,
        sandbox_tool: bool = False,
    ) -> GatewayPolicyRiskResult:
        policy_decision = self.evaluate_policy(
            user_id=user_id,
            user_role=user_role,
            tool_name=tool_name,
            policy_input=policy_input,
        )
        return self.apply_risk_and_hitl(
            policy_decision,
            agent_id=agent_id,
            user_id=user_id,
            tool_name=tool_name,
            tool_args=tool_args,
            credential_requires_hitl=credential_requires_hitl,
            sandbox_tool=sandbox_tool,
        )

    @staticmethod
    def _policy_failure(reason_code: str) -> dict[str, Any]:
        return {
            "allow": False,
            "reason": reason_code,
            "risk_delta": 0,
            "redact_output": False,
            "quarantine": False,
            "rule_id": reason_code,
            "policy_backend": "error",
        }
