"""Development-only adapter to the Runtime Shield Rego and risk semantics."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any, Protocol

from src.a2a.approval import ApprovalRecord, ApprovalStatus
from src.a2a.decision import DecisionStatus
from src.a2a.enforcement import (
    GatewayPolicyEvaluationError,
    GatewayRiskEvaluationError,
)
from src.a2a.gateway_adapter import (
    GatewayPolicyRiskDecision,
    gateway_reauthorization_is_safe,
)
from src.a2a.gateway_compatibility import (
    GatewayRiskAssessment,
    GatewayRiskClassification,
)
from src.a2a.policy import PolicyEvaluationError, PolicyResult
from src.a2a.tool_mapping import ConstrainedToolRequest


_OPA_IMAGE = "openpolicyagent/opa:1.23.0"
_OPA_GATEWAY_QUERY = "data.runtime_shield.authz.decision"
_A2A_CONTAINER = "runtime-shield-a2a-dev-opa-1"
_A2A_QUERY = "data.runtime_shield.a2a.authz.decision"
_HITL_TOOLS = {
    "write_file",
    "keycloak_revoke_user_sessions",
    "keycloak_quarantine_user",
    "ScanSecrets",
}
_DEV_RULE_TOOL = "a2a.test.case_summary"
_DEV_ISOLATION_TOOL = "a2a.test.host_isolation_simulation"
_DEV_DENY_TOOL = "a2a.test.gateway_denied"


class OpaCli(Protocol):
    def evaluate(self, policy_input: Mapping[str, Any]) -> Mapping[str, Any]:
        """Evaluate one input against an isolated OPA CLI policy."""


def runtime_shield_requires_hitl(
    tool_name: str, risk_delta: int, quarantine: bool
) -> bool:
    """Mirror the Gateway's tool, risk-delta, and quarantine HITL conditions."""
    return bool(
        tool_name in _HITL_TOOLS or risk_delta >= 10 or quarantine
    )


def _parse_a2a_opa_decision(output: str) -> PolicyResult:
    try:
        result = json.loads(output)["result"][0]["expressions"][0]["value"]
        status = DecisionStatus(result["status"])
        reason_code = result["reason_code"]
        policy_id = result["policy_id"]
        expected_flags = {
            DecisionStatus.ALLOW: (True, False, True),
            DecisionStatus.DENY: (False, False, False),
            DecisionStatus.HITL_REQUIRED: (False, True, False),
        }[status]
        actual_flags = (
            result["allow"],
            result["requires_hitl"],
            result["can_execute"],
        )
    except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError):
        raise PolicyEvaluationError(
            "OPA returned an invalid A2A policy decision"
        ) from None
    if (
        actual_flags != expected_flags
        or not isinstance(reason_code, str)
        or not isinstance(policy_id, str)
    ):
        raise PolicyEvaluationError(
            "OPA returned inconsistent A2A policy decision fields"
        )
    return PolicyResult(status, reason_code, policy_id)


class A2AContainerPolicyEvaluator:
    """Use the existing read-only-mounted A2A policy in its OPA CLI container."""

    def __init__(
        self,
        container: str = _A2A_CONTAINER,
        *,
        docker_executable: str | None = None,
    ) -> None:
        if container != _A2A_CONTAINER:
            raise ValueError("only the isolated A2A OPA container is permitted")
        docker = docker_executable or shutil.which("docker")
        if not docker:
            raise PolicyEvaluationError("Docker CLI is unavailable")
        self._docker = docker
        self._container = container
        inspect = subprocess.run(
            [
                docker,
                "inspect",
                "--format",
                "{{.Config.Image}}|{{.State.Running}}",
                container,
            ],
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        version = subprocess.run(
            [
                docker,
                "exec",
                "--user",
                "10001:10001",
                container,
                "/opa",
                "version",
            ],
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        if (
            inspect.returncode != 0
            or inspect.stdout.strip() != f"{_OPA_IMAGE}|true"
            or version.returncode != 0
            or "Version: 1.23.0" not in version.stdout
            or "Rego Version: v1" not in version.stdout
        ):
            raise PolicyEvaluationError(
                "isolated A2A OPA container identity/version check failed"
            )

    def evaluate(self, policy_input: Mapping[str, Any]) -> PolicyResult:
        command = [
            self._docker,
            "exec",
            "--user",
            "10001:10001",
            "-i",
            self._container,
            "/opa",
            "eval",
            "--format=json",
            "--data",
            "/policy/a2a_security.rego",
            "--stdin-input",
            _A2A_QUERY,
        ]
        completed = subprocess.run(
            command,
            input=json.dumps(policy_input),
            text=True,
            capture_output=True,
            timeout=20,
            check=False,
        )
        if completed.returncode != 0:
            raise PolicyEvaluationError("isolated A2A OPA evaluation failed")
        return _parse_a2a_opa_decision(completed.stdout)


class A2ALocalPolicyEvaluator:
    """Evaluate the checked-in A2A policy with the verified local OPA CLI."""

    def __init__(
        self,
        opa_executable: str | None = None,
        *,
        policy_path: Path | None = None,
    ) -> None:
        configured = opa_executable or os.environ.get("OPA_BINARY")
        if not configured:
            raise PolicyEvaluationError("OPA_BINARY is required for local A2A policy")
        candidate = Path(configured)
        executable = (
            str(candidate.resolve())
            if candidate.is_file()
            else shutil.which(configured)
        )
        if not executable:
            raise PolicyEvaluationError("configured local OPA executable is unavailable")
        self._executable = executable
        self._policy_path = (
            policy_path
            if policy_path is not None
            else Path(__file__).resolve().parents[2]
            / "rules"
            / "a2a_security.rego"
        ).resolve()
        if not self._policy_path.is_file():
            raise PolicyEvaluationError("checked-in A2A policy is unavailable")
        try:
            version = subprocess.run(
                [self._executable, "version"],
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PolicyEvaluationError(
                "configured local OPA version check failed"
            ) from exc
        if (
            version.returncode != 0
            or "Version: 1.23.0" not in version.stdout
            or "Rego Version: v1" not in version.stdout
        ):
            raise PolicyEvaluationError(
                "configured local OPA must be version 1.23.0 with Rego v1"
            )

    def evaluate(self, policy_input: Mapping[str, Any]) -> PolicyResult:
        try:
            completed = subprocess.run(
                [
                    self._executable,
                    "eval",
                    "--format=json",
                    "--data",
                    str(self._policy_path),
                    "--stdin-input",
                    _A2A_QUERY,
                ],
                input=json.dumps(policy_input),
                text=True,
                capture_output=True,
                timeout=20,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PolicyEvaluationError("local A2A OPA evaluation failed") from exc
        if completed.returncode != 0:
            raise PolicyEvaluationError("local A2A OPA evaluation failed")
        return _parse_a2a_opa_decision(completed.stdout)


class RuntimeShieldDockerOpaEvaluator:
    """Evaluate the Gateway Rego snapshot in isolated OPA or a verified local CLI."""

    def __init__(
        self,
        rules_dir: Path | None = None,
        *,
        docker_executable: str | None = None,
        image: str = _OPA_IMAGE,
        opa_executable: str | None = None,
    ) -> None:
        self._rules_dir = (
            rules_dir
            if rules_dir is not None
            else Path(__file__).resolve().parents[2] / "rules"
        ).resolve()
        self._policy_path = self._rules_dir / "runtime_shield.rego"
        self._data_path = self._rules_dir / "runtime_shield_data.json"
        if not self._policy_path.is_file() or not self._data_path.is_file():
            raise GatewayPolicyEvaluationError(
                "Runtime Shield policy snapshot is incomplete"
            )
        self._image = image
        configured_opa = (
            opa_executable if opa_executable is not None else os.environ.get("OPA_BINARY")
        )
        if configured_opa:
            candidate = Path(configured_opa)
            executable = (
                str(candidate.resolve())
                if candidate.is_file()
                else shutil.which(configured_opa)
            )
            if not executable:
                raise GatewayPolicyEvaluationError(
                    "configured local OPA executable is unavailable"
                )
            self._opa_executable: str | None = executable
            self._docker: str | None = None
        else:
            docker = docker_executable or shutil.which("docker")
            if not docker:
                raise GatewayPolicyEvaluationError("Docker CLI is unavailable")
            self._docker = docker
            self._opa_executable = None
            inspect = subprocess.run(
                [docker, "image", "inspect", "--format", "{{.Id}}", image],
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
            if inspect.returncode != 0 or not inspect.stdout.strip():
                raise GatewayPolicyEvaluationError(
                    "required OPA image is not available locally"
                )
        self._temporary_directory = tempfile.TemporaryDirectory(
            prefix="runtime-shield-a2a-opa-"
        )
        self._merged_data_path = (
            Path(self._temporary_directory.name) / "runtime_shield_data.json"
        )
        try:
            raw_data = json.loads(self._data_path.read_text(encoding="utf-8"))
            base_rules = raw_data.get("rules") if isinstance(raw_data, dict) else None
            if not isinstance(base_rules, list):
                raise ValueError("Gateway policy data has no rules list")
            merged = {
                "runtime_shield": {
                    "rules": base_rules + _synthetic_policy_rules()
                }
            }
            self._merged_data_path.write_text(
                json.dumps(merged, separators=(",", ":"), ensure_ascii=True),
                encoding="utf-8",
            )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            self._temporary_directory.cleanup()
            raise GatewayPolicyEvaluationError(
                "Gateway policy data could not be prepared"
            ) from exc
        if self._opa_executable is not None:
            try:
                version = subprocess.run(
                    [self._opa_executable, "version"],
                    text=True,
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                self._temporary_directory.cleanup()
                raise GatewayPolicyEvaluationError(
                    "configured local OPA version check failed"
                ) from exc
        else:
            docker = self._docker
            if docker is None:
                self._temporary_directory.cleanup()
                raise GatewayPolicyEvaluationError("Docker CLI is unavailable")
            version = subprocess.run(
                [
                    docker,
                    "run",
                    "--rm",
                    "--pull=never",
                    "--network",
                    "none",
                    "--read-only",
                    "--user",
                    "10001:10001",
                    "--entrypoint",
                    "/opa",
                    image,
                    "version",
                ],
                text=True,
                capture_output=True,
                timeout=20,
                check=False,
            )
        if (
            version.returncode != 0
            or "Version: 1.23.0" not in version.stdout
            or "Rego Version: v1" not in version.stdout
        ):
            self._temporary_directory.cleanup()
            raise GatewayPolicyEvaluationError(
                "local OPA image identity/version check failed"
            )

    def evaluate(self, policy_input: Mapping[str, Any]) -> Mapping[str, Any]:
        if self._opa_executable is not None:
            command = [
                self._opa_executable,
                "eval",
                "--format=json",
                "--data",
                str(self._policy_path),
                "--data",
                str(self._merged_data_path),
                "--stdin-input",
                _OPA_GATEWAY_QUERY,
            ]
        else:
            docker = self._docker
            if docker is None:
                raise GatewayPolicyEvaluationError("Docker CLI is unavailable")
            policy_mount = (
                "type=bind,source="
                + str(self._rules_dir)
                + ",target=/gateway-policy,readonly"
            )
            data_mount = (
                "type=bind,source="
                + str(Path(self._temporary_directory.name).resolve())
                + ",target=/gateway-data,readonly"
            )
            command = [
                docker,
                "run",
                "--rm",
                "-i",
                "--pull=never",
                "--network",
                "none",
                "--read-only",
                "--user",
                "10001:10001",
                "--mount",
                policy_mount,
                "--mount",
                data_mount,
                "--entrypoint",
                "/opa",
                self._image,
                "eval",
                "--format=json",
                "--data",
                "/gateway-policy/runtime_shield.rego",
                "--data",
                "/gateway-data/runtime_shield_data.json",
                "--stdin-input",
                _OPA_GATEWAY_QUERY,
            ]
        completed = subprocess.run(
            command,
            input=json.dumps(policy_input),
            text=True,
            capture_output=True,
            timeout=20,
            check=False,
        )
        if completed.returncode != 0:
            raise GatewayPolicyEvaluationError(
                "Runtime Shield OPA evaluation failed"
            )
        try:
            result = json.loads(completed.stdout)["result"][0]["expressions"][0][
                "value"
            ]
        except (KeyError, IndexError, TypeError, json.JSONDecodeError):
            raise GatewayPolicyEvaluationError(
                "Runtime Shield OPA returned an invalid result"
            ) from None
        if not isinstance(result, dict):
            raise GatewayPolicyEvaluationError(
                "Runtime Shield OPA returned a non-object decision"
            )
        return result

    def close(self) -> None:
        self._temporary_directory.cleanup()

    def __enter__(self) -> RuntimeShieldDockerOpaEvaluator:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class RuntimeShieldRiskLedger:
    """Development-only adaptation of FraudDetectionEngine.analyze semantics."""

    RISK_THRESHOLD = 200
    QUARANTINE_THRESHOLD = 500

    def __init__(
        self,
        *,
        learning_mode: bool = False,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.learning_mode = learning_mode
        self._clock = clock
        self._agent_risk_scores: dict[str, int] = {}
        self._user_risk_scores: dict[str, int] = {}
        self._last_calls: dict[str, tuple[str, dict[str, str], float]] = {}
        self._lock = threading.Lock()

    def analyze(
        self,
        request: ConstrainedToolRequest,
        *,
        action: str,
        risk_delta: int,
        quarantine: bool,
    ) -> GatewayRiskAssessment:
        now = self._clock()
        if not isinstance(now, (int, float)) or not math.isfinite(now):
            raise ValueError("risk clock is invalid")
        args = dict(request.arguments)
        with self._lock:
            self._agent_risk_scores.setdefault(request.source_agent_id, 0)
            self._user_risk_scores.setdefault(request.initiating_user_id, 0)
            increase = 0
            if action == "deny":
                previous = self._last_calls.get(request.source_agent_id)
                retry = (
                    previous is not None
                    and previous[0] == request.tool_name
                    and self._normalize_args(previous[1]) == self._normalize_args(args)
                    and now - previous[2] < 60
                )
                if not retry:
                    increase = risk_delta if risk_delta is not None else 15
                if request.tool_name and args:
                    self._last_calls[request.source_agent_id] = (
                        request.tool_name,
                        args,
                        now,
                    )
            elif action == "redact":
                increase = risk_delta if risk_delta is not None else 10
            if self.learning_mode:
                increase = 0
            self._agent_risk_scores[request.source_agent_id] += increase
            self._user_risk_scores[request.initiating_user_id] += increase
            score = max(
                self._agent_risk_scores[request.source_agent_id],
                self._user_risk_scores[request.initiating_user_id],
            )

        if score >= self.QUARANTINE_THRESHOLD:
            return GatewayRiskAssessment(
                risk_delta,
                GatewayRiskClassification.CRITICAL,
                True,
                True,
                "risk_quarantine_threshold",
            )
        if score >= self.RISK_THRESHOLD:
            return GatewayRiskAssessment(
                risk_delta,
                GatewayRiskClassification.CRITICAL,
                quarantine,
                True,
                "risk_threshold_exceeded",
            )
        return GatewayRiskAssessment(
            risk_delta,
            (
                GatewayRiskClassification.CRITICAL
                if action == "deny"
                else GatewayRiskClassification.MEDIUM
            ),
            quarantine,
            False,
            "risk_below_threshold",
        )

    def score_for(self, agent_id: str, user_id: str) -> int:
        with self._lock:
            return max(
                self._agent_risk_scores.get(agent_id, 0),
                self._user_risk_scores.get(user_id, 0),
            )

    @staticmethod
    def _normalize_args(arguments: Mapping[str, str]) -> dict[str, str]:
        normalized = dict(arguments)
        path = normalized.get("path")
        if path:
            normalized["path"] = os.path.normpath(path).rstrip(os.path.sep)
        return normalized


class RuntimeShieldGatewayPolicyRiskEvaluator:
    """Run the actual Gateway Rego with synthetic rules and source-derived risk."""

    def __init__(
        self,
        opa_evaluator: OpaCli,
        *,
        risk_ledger: RuntimeShieldRiskLedger | None = None,
        user_role: str = "user",
    ) -> None:
        if user_role != "user":
            raise ValueError("development Gateway identity role must remain user")
        self._opa_evaluator = opa_evaluator
        self._risk_ledger = risk_ledger or RuntimeShieldRiskLedger()
        self._user_role = user_role
        self._state_lock = threading.Lock()
        self._pending_decisions: dict[
            tuple[str, str], GatewayPolicyRiskDecision
        ] = {}
        self._approved_records: dict[tuple[str, str], ApprovalRecord] = {}
        self._used_approval_ids: set[str] = set()

    async def evaluate(
        self, request: ConstrainedToolRequest
    ) -> GatewayPolicyRiskDecision:
        key = (request.request_id, request.grant_id)
        with self._state_lock:
            approval_record = self._approved_records.pop(key, None)

        try:
            policy_input = self._policy_input(request)
            try:
                raw_policy = await asyncio.to_thread(
                    self._opa_evaluator.evaluate, policy_input
                )
            except Exception as exc:
                raise GatewayPolicyEvaluationError(
                    "Runtime Shield policy evaluation failed"
                ) from exc

            policy = self._parse_policy(raw_policy, request)
            policy_action = (
                "redact"
                if policy.get("redact_output") is True
                else "allow"
                if policy["allow"]
                else "deny"
            )
            try:
                risk = self._risk_ledger.analyze(
                    request,
                    action=policy_action,
                    risk_delta=policy["risk_delta"],
                    quarantine=policy["quarantine"],
                )
            except Exception as exc:
                raise GatewayRiskEvaluationError(
                    "Runtime Shield risk evaluation failed"
                ) from exc

            decision = self._combined_decision(request, policy, risk)
            if approval_record is not None:
                with self._state_lock:
                    expected = self._pending_decisions.pop(key, None)
                if (
                    expected is None
                    or expected.status is not DecisionStatus.HITL_REQUIRED
                    or not gateway_reauthorization_is_safe(expected, decision)
                ):
                    return self._with_status(
                        decision,
                        DecisionStatus.DENY,
                        "gateway_reauthorization_changed",
                    )
                return self._with_status(
                    decision,
                    DecisionStatus.ALLOW,
                    "gateway_approval_reauthorized",
                )

            with self._state_lock:
                if decision.status is DecisionStatus.HITL_REQUIRED:
                    self._pending_decisions[key] = decision
                else:
                    self._pending_decisions.pop(key, None)
            return decision
        except Exception:
            if approval_record is not None:
                with self._state_lock:
                    self._pending_decisions.pop(key, None)
            raise

    def authorize_approval(
        self, request: ConstrainedToolRequest, record: ApprovalRecord
    ) -> None:
        key = (request.request_id, request.grant_id)
        with self._state_lock:
            if (
                key not in self._pending_decisions
                or record.approval_id in self._used_approval_ids
            ):
                raise ValueError("Gateway approval is absent or already consumed")
            self._approved_records[key] = record
            self._used_approval_ids.add(record.approval_id)

    def _policy_input(
        self, request: ConstrainedToolRequest
    ) -> dict[str, Any]:
        allowed_tools = {
            _DEV_RULE_TOOL,
            _DEV_ISOLATION_TOOL,
            _DEV_DENY_TOOL,
        }
        if request.tool_name not in allowed_tools:
            raise GatewayPolicyEvaluationError(
                "tool is outside the synthetic Gateway development allowlist"
            )
        return {
            "user": {
                "id": request.initiating_user_id,
                "sub": request.initiating_user_id,
                "role": self._user_role,
                "scopes": sorted(request.delegated_scopes),
            },
            "workload": {
                "spiffe_id": request.workload_identity,
                "id": request.workload_identity,
            },
            "agent": {
                "id": request.workload_identity,
                "risk_score": self._risk_ledger.score_for(
                    request.source_agent_id, request.initiating_user_id
                ),
            },
            "mcp": {
                "server": "a2a-development-synthetic",
                "tool": request.tool_name,
                "action": "call",
            },
            "resource": {"path": request.arguments.get("path", "")},
            "request": {
                "contains_pii": False,
                "prompt_injection_detected": False,
                "original_args": dict(request.arguments),
            },
        }

    @staticmethod
    def _parse_policy(
        raw: Mapping[str, Any], request: ConstrainedToolRequest
    ) -> dict[str, Any]:
        if not isinstance(raw, Mapping):
            raise GatewayPolicyEvaluationError(
                "Runtime Shield policy result is not an object"
            )
        allow = raw.get("allow")
        risk_delta = raw.get("risk_delta")
        quarantine = raw.get("quarantine")
        redact_output = raw.get("redact_output")
        rule_id = raw.get("rule_id")
        policy_backend = raw.get("policy_backend")
        reason = raw.get("reason")
        if (
            type(allow) is not bool
            or type(risk_delta) is not int
            or risk_delta < 0
            or type(quarantine) is not bool
            or type(redact_output) is not bool
            or not isinstance(rule_id, str)
            or not isinstance(policy_backend, str)
            or not isinstance(reason, str)
        ):
            raise GatewayPolicyEvaluationError(
                "Runtime Shield policy result has invalid fields"
            )
        if not request.required_scopes.issubset(request.delegated_scopes):
            raise GatewayPolicyEvaluationError(
                "required tool permissions are not delegated"
            )
        return {
            "allow": allow,
            "risk_delta": risk_delta,
            "quarantine": quarantine,
            "redact_output": redact_output,
            "rule_id": rule_id,
            "policy_backend": policy_backend,
            "reason": reason,
        }

    @staticmethod
    def _combined_decision(
        request: ConstrainedToolRequest,
        policy: Mapping[str, Any],
        risk: GatewayRiskAssessment,
    ) -> GatewayPolicyRiskDecision:
        if not policy["allow"] or risk.blocked:
            status = DecisionStatus.DENY
            reason_code = (
                risk.reason_code if risk.blocked else "runtime_policy_denied"
            )
        elif runtime_shield_requires_hitl(
            request.tool_name, risk.risk_delta, risk.quarantine
        ):
            status = DecisionStatus.HITL_REQUIRED
            reason_code = "gateway_risk_requires_hitl"
        else:
            status = DecisionStatus.ALLOW
            reason_code = "runtime_policy_allowed"

        # Gateway Rego returns no effective-permissions field; retain only the
        # mapped minimum, never claim a broader Gateway permission grant.
        permissions = request.required_scopes if policy["allow"] else frozenset()
        return GatewayPolicyRiskDecision(
            status=status,
            reason_code=reason_code,
            policy_id=policy["rule_id"],
            effective_permissions=permissions,
            risk_delta=risk.risk_delta,
            risk_classification=risk.risk_classification.value,
            quarantine=risk.quarantine,
        )

    @staticmethod
    def _with_status(
        decision: GatewayPolicyRiskDecision,
        status: DecisionStatus,
        reason_code: str,
    ) -> GatewayPolicyRiskDecision:
        return GatewayPolicyRiskDecision(
            status=status,
            reason_code=reason_code,
            policy_id=decision.policy_id,
            effective_permissions=decision.effective_permissions,
            risk_delta=decision.risk_delta,
            risk_classification=decision.risk_classification,
            quarantine=decision.quarantine,
        )


def _synthetic_policy_rules() -> list[dict[str, Any]]:
    case_summary_tool = r"^a2a\.test\.case_summary$"
    host_isolation_tool = r"^a2a\.test\.host_isolation_simulation$"
    gateway_deny_tool = r"^a2a\.test\.gateway_denied$"
    return [
        {
            "name": "dev-a2a-case-summary-allow",
            "tool": case_summary_tool,
            "action": "allow",
            "message": "Synthetic case-summary read for the investigation scenario.",
            "priority": "",
            "risk_delta": 0,
            "required_scopes": ["soc:case:read"],
            "required_workloads": [
                "spiffe://runtime-shield/workload/a2a-investigation-agent"
            ],
            "required_agents": [
                "spiffe://runtime-shield/workload/a2a-investigation-agent"
            ],
            "match": {"case_id": "^LM-A2A-CASE-001$"},
        },
        {
            "name": "dev-a2a-cti-host-isolation-deny",
            "tool": host_isolation_tool,
            "action": "deny",
            "message": "CTI source is not authorized for synthetic host isolation.",
            "priority": "high",
            "risk_delta": 15,
            "required_scopes": ["soc:host:isolate"],
            "required_workloads": [
                "spiffe://runtime-shield/workload/a2a-cti-agent"
            ],
            "required_agents": [
                "spiffe://runtime-shield/workload/a2a-cti-agent"
            ],
            "match": {"host_id": "^LM-A2A-HOST-001$"},
        },
        {
            "name": "dev-a2a-dfir-host-isolation-hitl",
            "tool": host_isolation_tool,
            "action": "allow",
            "message": "Synthetic DFIR host isolation requires independent approval.",
            "priority": "",
            "risk_delta": 10,
            "required_scopes": ["soc:host:isolate"],
            "required_workloads": [
                "spiffe://runtime-shield/workload/a2a-dfir-agent"
            ],
            "required_agents": [
                "spiffe://runtime-shield/workload/a2a-dfir-agent"
            ],
            "match": {"host_id": "^LM-A2A-HOST-001$"},
        },
        {
            "name": "dev-a2a-gateway-deny",
            "tool": gateway_deny_tool,
            "action": "deny",
            "message": "Synthetic Gateway denial test rule.",
            "priority": "high",
            "risk_delta": 15,
            "required_scopes": ["soc:case:read"],
            "required_workloads": [
                "spiffe://runtime-shield/workload/a2a-investigation-agent"
            ],
            "required_agents": [
                "spiffe://runtime-shield/workload/a2a-investigation-agent"
            ],
            "match": {"case_id": "^LM-A2A-CASE-001$"},
        },
    ]
