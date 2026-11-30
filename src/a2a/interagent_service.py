"""Entrypoint for either isolated local A2A development agent."""

from __future__ import annotations

import argparse
import asyncio
from datetime import timedelta
import json
import os
from typing import Any

import uvicorn

from src.a2a.authorization import DEFAULT_AUDIENCE
from src.a2a.development_flow import DEVELOPMENT_APPROVER_CREDENTIAL
from src.a2a.interagent import create_agent_a_app, create_agent_b_runtime
from src.a2a.interagent_identity import (
    Ed25519AgentAuthenticator,
    load_agent_signer,
    load_trusted_agent_key,
)
from src.a2a.persistent_development import PersistentDevelopmentState
from src.a2a.runtime_shield_gateway import (
    A2AContainerPolicyEvaluator,
    A2ALocalPolicyEvaluator,
    RuntimeShieldDockerOpaEvaluator,
)


_PRIVATE_KEYS_ENV = "A2A_INTERAGENT_PRIVATE_KEYS"
_TRUSTED_KEYS_ENV = "A2A_INTERAGENT_TRUSTED_KEYS"


def _read_json_environment(name: str) -> dict[str, Any]:
    raw = os.environ.get(name)
    if not raw:
        raise RuntimeError(f"{name} must be provided to the local agent service")
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{name} is not valid JSON") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"{name} must contain a JSON object")
    return value


def _run_agent_b(port: int) -> None:
    trusted_config = _read_json_environment(_TRUSTED_KEYS_ENV)
    trusted_keys = {}
    for key_id, item in trusted_config.items():
        if not isinstance(key_id, str) or not isinstance(item, dict):
            raise RuntimeError("Agent B trust configuration is invalid")
        trusted_keys[key_id] = load_trusted_agent_key(
            key_id=key_id,
            agent_id=item.get("agent_id", ""),
            public_key_pem=item.get("public_key_pem", ""),
        )
    authenticator = Ed25519AgentAuthenticator(
        trusted_keys,
        expected_audience=DEFAULT_AUDIENCE,
        max_lifetime=timedelta(minutes=5),
    )
    persistent_state = PersistentDevelopmentState()
    a2a_evaluator = (
        A2ALocalPolicyEvaluator()
        if os.environ.get("OPA_BINARY")
        else A2AContainerPolicyEvaluator(
            os.environ.get("OPA_CONTAINER", "runtime-shield-a2a-dev-opa-1")
        )
    )
    gateway_opa = RuntimeShieldDockerOpaEvaluator()
    try:
        runtime = create_agent_b_runtime(
            a2a_evaluator=a2a_evaluator,
            gateway_opa=gateway_opa,
            caller_authenticator=authenticator,
            persistent_state=persistent_state,
        )
        _serve(runtime.app, port)
    finally:
        gateway_opa.close()


def _run_agent_a(port: int) -> None:
    private_config = _read_json_environment(_PRIVATE_KEYS_ENV)
    signers = {}
    for agent_id, item in private_config.items():
        if not isinstance(agent_id, str) or not isinstance(item, dict):
            raise RuntimeError("Agent A signing configuration is invalid")
        signers[agent_id] = load_agent_signer(
            key_id=item.get("key_id", ""),
            agent_id=agent_id,
            workload_id=item.get("workload_id", ""),
            private_key_pem=item.get("private_key_pem", ""),
        )
    agent_b_url = os.environ.get("AGENT_B_URL", "")
    timeout_seconds = float(os.environ.get("A2A_INTERAGENT_TIMEOUT_SECONDS", "5"))
    app = create_agent_a_app(
        agent_b_url=agent_b_url,
        signers=signers,
        timeout_seconds=timeout_seconds,
        approver_credential=os.environ.get(
            "A2A_INTERAGENT_APPROVER_CREDENTIAL",
            DEVELOPMENT_APPROVER_CREDENTIAL,
        ),
    )
    _serve(app, port)


def _serve(app, port: int) -> None:
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
        )
    )
    app.state.uvicorn_server = server

    @app.post("/dev/shutdown")
    async def shutdown_development_service() -> dict[str, bool]:
        loop = asyncio.get_running_loop()
        loop.call_soon(setattr, server, "should_exit", True)
        return {"stopping": True}

    server.run()


def main() -> None:
    if (
        os.environ.get("A2A_DEV_INTEGRATION_ENABLED", "")
        .strip()
        .casefold()
        != "true"
    ):
        raise SystemExit(
            "Set A2A_DEV_INTEGRATION_ENABLED=true to start development agents"
        )
    parser = argparse.ArgumentParser(
        description="Run one loopback-only Runtime Shield A2A development agent."
    )
    parser.add_argument("role", choices=("agent-a", "agent-b"))
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        raise SystemExit("Port must be between 1 and 65535")
    if args.role == "agent-a":
        _run_agent_a(args.port)
    else:
        _run_agent_b(args.port)


if __name__ == "__main__":
    main()
