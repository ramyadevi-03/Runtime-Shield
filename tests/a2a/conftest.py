from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any, Mapping

import pytest

from src.a2a.decision import DecisionStatus
from src.a2a.policy import PolicyResult


TEST_DIR = Path(__file__).resolve().parent
REPO_ROOT = TEST_DIR.parents[1]
POLICY_PATH = REPO_ROOT / "rules" / "a2a_security.rego"
SCENARIO_PATH = TEST_DIR / "fixtures" / "soc_scenarios.json"
SCENARIOS = json.loads(SCENARIO_PATH.read_text(encoding="utf-8"))
TEST_NOW = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)


class OpaCliEvaluator:
    """Runs the checked-in Rego in a local OPA CLI process, never over HTTP."""

    def __init__(self, executable: str, container: str | None = None) -> None:
        self.executable = executable
        self.container = container

    def evaluate(self, policy_input: Mapping[str, Any]) -> PolicyResult:
        command = [
            self.executable,
            "eval",
            "--format=json",
            "--data",
            str(POLICY_PATH),
            "--stdin-input",
            "data.runtime_shield.a2a.authz.decision",
        ]
        if self.container is not None:
            command = [
                self.executable,
                "exec",
                "--user",
                "10001:10001",
                "-i",
                self.container,
                "/opa",
                "eval",
                "--format=json",
                "--data",
                "/policy/a2a_security.rego",
                "--stdin-input",
                "data.runtime_shield.a2a.authz.decision",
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
            raise RuntimeError("local OPA evaluation failed")
        try:
            result = json.loads(completed.stdout)["result"][0]["expressions"][0]["value"]
            status = DecisionStatus(result["status"])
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
            if actual_flags != expected_flags:
                raise ValueError("inconsistent decision flags")
            return PolicyResult(
                status=status,
                reason_code=result["reason_code"],
                policy_id=result["policy_id"],
            )
        except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError):
            raise RuntimeError("local OPA returned an invalid result") from None


@pytest.fixture(scope="session")
def opa_evaluator() -> OpaCliEvaluator:
    configured = os.environ.get("OPA_BINARY")
    executable = configured or shutil.which("opa")
    if executable:
        return OpaCliEvaluator(executable)

    container = os.environ.get("OPA_CONTAINER")
    if container:
        if container != "runtime-shield-a2a-dev-opa-1":
            pytest.fail("OPA_CONTAINER must be the isolated A2A demo OPA container")
        docker = shutil.which("docker")
        if not docker:
            pytest.fail("Docker CLI is required for the configured local OPA container")
        image = subprocess.run(
            [docker, "inspect", "--format", "{{.Config.Image}}", container],
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        running = subprocess.run(
            [docker, "inspect", "--format", "{{.State.Running}}", container],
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
            image.returncode != 0
            or image.stdout.strip() != "openpolicyagent/opa:1.23.0"
            or running.returncode != 0
            or running.stdout.strip() != "true"
            or version.returncode != 0
            or "Version: 1.23.0" not in version.stdout
            or "Rego Version: v1" not in version.stdout
        ):
            pytest.fail("configured local OPA container did not pass identity/version checks")
        return OpaCliEvaluator(docker, container)

    pytest.skip("local OPA CLI is required to verify the Rego policy")


@pytest.fixture
def scenarios() -> dict[str, Any]:
    return json.loads(SCENARIO_PATH.read_text(encoding="utf-8"))


@pytest.fixture
def test_now() -> datetime:
    return TEST_NOW


def make_request(
    scenario: Mapping[str, Any],
    now: datetime,
    *,
    request_id: str = "4fe7bf27-4803-4f3d-b893-2970f3769291",
    grant_id: str = "c70a0664-5680-47c7-a1ba-a0c9d4dbbf4b",
    **overrides: Any,
) -> dict[str, Any]:
    request = {
        "request_id": request_id,
        "grant_id": grant_id,
        "initiating_user_id": scenario["user_id"],
        "source_agent_id": scenario["source_agent_id"],
        "target_agent_id": scenario["target_agent_id"],
        "action": scenario["action"],
        "resource": scenario["resource"],
        "scopes": scenario["scopes"],
        "audience": scenario["audience"],
        "issued_at": now - timedelta(seconds=1),
        "expires_at": now + timedelta(minutes=2),
    }
    request.update(overrides)
    return request
