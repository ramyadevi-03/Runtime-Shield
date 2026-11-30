"""Launch two isolated local agent processes and exercise their HTTP flow."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from typing import Any

import httpx
from cryptography.hazmat.primitives import serialization

from src.a2a.interagent import load_soc_scenarios
from src.a2a.interagent_identity import generate_agent_credentials


_PRIVATE_KEYS_ENV = "A2A_INTERAGENT_PRIVATE_KEYS"
_TRUSTED_KEYS_ENV = "A2A_INTERAGENT_TRUSTED_KEYS"


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _identity_configuration() -> tuple[str, str]:
    scenarios = load_soc_scenarios()
    private_entries: dict[str, dict[str, str]] = {}
    trusted_entries: dict[str, dict[str, str]] = {}
    for name in ("scenario_a_allow", "scenario_b_deny", "scenario_c_hitl"):
        agent_id = scenarios[name]["source_agent_id"]
        if agent_id in private_entries:
            continue
        signer, (key_id, public_key) = generate_agent_credentials(agent_id)
        private_entries[agent_id] = {
            "key_id": signer.key_id,
            "workload_id": signer.workload_id,
            "private_key_pem": signer.private_key_pem(),
        }
        trusted_entries[key_id] = {
            "agent_id": agent_id,
            "public_key_pem": public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            ).decode("ascii"),
        }
    return json.dumps(private_entries), json.dumps(trusted_entries)


def _service_environment() -> dict[str, str]:
    environment = os.environ.copy()
    environment["A2A_DEV_INTEGRATION_ENABLED"] = "true"
    environment.pop(_PRIVATE_KEYS_ENV, None)
    environment.pop(_TRUSTED_KEYS_ENV, None)
    return environment


def _start_service(
    role: str,
    port: int,
    environment: dict[str, str],
    repository_root: Path,
) -> subprocess.Popen[Any]:
    return subprocess.Popen(
        [
            sys.executable,
            "-m",
            "src.a2a.interagent_service",
            role,
            "--port",
            str(port),
        ],
        cwd=str(repository_root),
        env=environment,
    )


def _wait_for_health(
    process: subprocess.Popen[Any],
    base_url: str,
    expected_service: str,
) -> None:
    deadline = time.monotonic() + 30
    last_error: str | None = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                f"{expected_service} exited during startup with {process.returncode}"
            )
        try:
            response = httpx.get(base_url + "/health", timeout=0.5)
            if (
                response.status_code == 200
                and response.json().get("service") == expected_service
            ):
                return
            last_error = f"unexpected health response {response.status_code}"
        except (httpx.HTTPError, ValueError) as exc:
            last_error = type(exc).__name__
        time.sleep(0.15)
    raise TimeoutError(
        f"{expected_service} did not become ready ({last_error or 'no response'})"
    )


def _stop_services(
    services: list[tuple[subprocess.Popen[Any], str]]
) -> None:
    for process, base_url in reversed(services):
        if process.poll() is None:
            try:
                httpx.post(base_url + "/dev/shutdown", timeout=1)
            except httpx.HTTPError:
                pass
    for process, _ in reversed(services):
        if process.poll() is None:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=5)


def main() -> None:
    repository_root = Path(__file__).resolve().parents[2]
    private_keys, trusted_keys = _identity_configuration()
    agent_b_port = _free_loopback_port()
    agent_a_port = _free_loopback_port()
    agent_b_url = f"http://127.0.0.1:{agent_b_port}"
    agent_a_url = f"http://127.0.0.1:{agent_a_port}"
    services: list[tuple[subprocess.Popen[Any], str]] = []
    try:
        agent_b_environment = _service_environment()
        agent_b_environment[_TRUSTED_KEYS_ENV] = trusted_keys
        agent_b_environment["OPA_CONTAINER"] = "runtime-shield-a2a-dev-opa-1"
        agent_b_process = _start_service(
            "agent-b", agent_b_port, agent_b_environment, repository_root
        )
        services.append((agent_b_process, agent_b_url))
        _wait_for_health(agent_b_process, agent_b_url, "agent-b")

        agent_a_environment = _service_environment()
        agent_a_environment[_PRIVATE_KEYS_ENV] = private_keys
        agent_a_environment["AGENT_B_URL"] = agent_b_url
        agent_a_process = _start_service(
            "agent-a", agent_a_port, agent_a_environment, repository_root
        )
        services.append((agent_a_process, agent_a_url))
        _wait_for_health(agent_a_process, agent_a_url, "agent-a")

        expected = {
            "scenario_a_allow": ("ALLOW", 200),
            "scenario_b_deny": ("DENY", 403),
            "scenario_c_hitl": ("ALLOW", 200),
        }
        for scenario_name, (decision, http_status) in expected.items():
            response = httpx.post(
                f"{agent_a_url}/demo/{scenario_name}",
                timeout=30,
            )
            result = response.json()
            print(
                json.dumps(
                    {
                        "scenario": scenario_name,
                        "agent_a_http_status": response.status_code,
                        **result,
                    },
                    sort_keys=True,
                )
            )
            if (
                response.status_code != http_status
                or result.get("agent_b_result", {}).get("decision") != decision
                or result.get("credentials_redacted") is not True
            ):
                raise RuntimeError(
                    f"{scenario_name} did not return the expected Agent B decision"
                )
            if scenario_name == "scenario_c_hitl":
                approvals = [
                    exchange
                    for exchange in result.get("exchanges", [])
                    if exchange.get("stage") == "approval"
                ]
                replay = result.get("approval_replay") or {}
                if (
                    len(approvals) != 2
                    or replay.get("decision") != "DENY"
                    or replay.get("execution_attempted") is not False
                ):
                    raise RuntimeError(
                        "sensitive scenario did not enforce independent approvals/replay"
                    )
    finally:
        _stop_services(services)


if __name__ == "__main__":
    main()
