"""Live end-to-end A2A execution runner: Keycloak + SPIFFE + Gateway HTTP + OpenSandbox."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import ssl
from typing import Any
from uuid import uuid4

from dotenv import load_dotenv
import httpx
import jwt

from src.a2a.gateway_http import GatewayHttpToolExecutor
from src.a2a.keycloak_credentials import KeycloakGatewayCredentialProvider
from src.a2a.tool_mapping import A2AToolMapping, ConstrainedToolRequest
from src.opensandbox_backend import OpenSandboxUnavailable, health_check as opensandbox_health_check


@dataclass(frozen=True)
class LiveA2AConfig:
    """Configuration for live Keycloak + SPIFFE + OpenSandbox A2A validation."""

    gateway_base_url: str
    keycloak_url: str
    keycloak_realm: str
    expected_issuer: str
    expected_audience: str
    spiffe_cert_path: Path
    spiffe_bundle_path: Path
    initiating_user_id: str
    source_agent_id: str
    target_agent_id: str
    bearer_token: str
    ca_bundle: str | None = None
    client_id: str | None = None
    client_secret: str | None = None
    enable_token_exchange: bool = False
    resource_uri: str | None = None
    repository: str = "runtime-shield/demo"
    timeout_seconds: float = 90.0
    dashboard_base_url: str = "http://127.0.0.1:9090"
    auto_approve_hitl: bool = False
    approval_username: str = "admin"
    approval_password: str = ""

    @classmethod
    def from_env(cls) -> "LiveA2AConfig":
        load_dotenv()
        keycloak_url = os.getenv("KEYCLOAK_URL", "https://localhost:8443").rstrip("/")
        realm = os.getenv("KEYCLOAK_REALM", "master")
        issuer = os.getenv("KEYCLOAK_ISSUER_URL", f"{keycloak_url}/realms/{realm}").rstrip("/")
        if "/realms/" not in issuer:
            issuer = f"{issuer}/realms/{realm}"
        ca_bundle = os.getenv("KEYCLOAK_CA_BUNDLE") or (
            "keycloak-tls/root-ca.pem" if Path("keycloak-tls/root-ca.pem").is_file() else None
        )
        verify: ssl.SSLContext | bool = True
        if ca_bundle:
            verify = ssl.create_default_context(cafile=ca_bundle)
            verify.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
        token = os.getenv("A2A_USER_TOKEN", os.getenv("KEYCLOAK_TOKEN", "")).strip()
        if not token:
            username = os.getenv("A2A_KEYCLOAK_USERNAME", "admin").strip()
            password = os.getenv("A2A_KEYCLOAK_PASSWORD", os.getenv("KEYCLOAK_ADMIN_PASSWORD", "")).strip()
            login_client = os.getenv("A2A_KEYCLOAK_CLIENT_ID", "admin-cli").strip()
            if not password:
                raise ValueError("Set A2A_USER_TOKEN or A2A_KEYCLOAK_PASSWORD/KEYCLOAK_ADMIN_PASSWORD")
            token_url = f"{keycloak_url}/realms/{realm}/protocol/openid-connect/token"
            resp = httpx.post(
                token_url,
                data={
                    "grant_type": "password",
                    "client_id": login_client,
                    "username": username,
                    "password": password,
                    "scope": "openid",
                },
                verify=verify,
                timeout=10.0,
            )
            payload = resp.json()
            if resp.status_code != 200 or "access_token" not in payload:
                raise ValueError(
                    f"Keycloak password login failed ({resp.status_code}, client_id={login_client}): "
                    f"{payload.get('error_description') or payload.get('error') or payload}"
                )
            token = payload["access_token"]
        sub = os.getenv("A2A_INITIATING_USER_ID", "").strip()
        if not sub:
            claims = jwt.decode(token, options={"verify_signature": False})
            sub = str(claims.get("sub") or claims.get("preferred_username") or "").strip()
            if not sub:
                userinfo_url = f"{keycloak_url}/realms/{realm}/protocol/openid-connect/userinfo"
                ui_resp = httpx.get(
                    userinfo_url,
                    headers={"Authorization": f"Bearer {token}"},
                    verify=verify,
                    timeout=10.0,
                )
                if ui_resp.status_code == 200:
                    ui_data = ui_resp.json()
                    sub = str(ui_data.get("sub") or ui_data.get("preferred_username") or "").strip()
            if not sub:
                raise ValueError(
                    f"Could not extract sub from Keycloak token or userinfo (claims={sorted(claims.keys())})"
                )
        enable_exchange = os.getenv("A2A_ENABLE_TOKEN_EXCHANGE")
        if enable_exchange is None:
            enable_exchange = "true" if os.getenv("RUNTIME_SHIELD_JIT_CLIENT_SECRET") else "false"
        return cls(
            gateway_base_url=os.getenv("A2A_GATEWAY_URL", "http://127.0.0.1:5001"),
            keycloak_url=keycloak_url,
            keycloak_realm=realm,
            expected_issuer=issuer,
            expected_audience=os.getenv("KEYCLOAK_AUDIENCE", "runtime-shield-jit"),
            spiffe_cert_path=Path(
                os.getenv(
                    "SPIFFE_SVID_PATH",
                    "spire/certs/llm-agent.crt"
                    if Path("spire/certs/llm-agent.crt").is_file()
                    else "spire/certs/agent.crt",
                )
            ),
            spiffe_bundle_path=Path(os.getenv("SPIFFE_BUNDLE_PATH", "spire/certs/ca.crt")),
            initiating_user_id=sub,
            source_agent_id=os.getenv("A2A_SOURCE_AGENT_ID", "spiffe://runtime-shield/planner"),
            target_agent_id=os.getenv("A2A_TARGET_AGENT_ID", "spiffe://runtime-shield/llm-agent"),
            bearer_token=token,
            ca_bundle=ca_bundle,
            client_id=os.getenv("RUNTIME_SHIELD_JIT_CLIENT_ID", "runtime-shield-jit") or None,
            client_secret=os.getenv("RUNTIME_SHIELD_JIT_CLIENT_SECRET") or None,
            enable_token_exchange=enable_exchange.lower() == "true",
            resource_uri=os.getenv("A2A_RESOURCE_URI") or None,
            repository=os.getenv("OPENSANDBOX_DEMO_REPOSITORY", "runtime-shield/demo"),
            dashboard_base_url=os.getenv("A2A_DASHBOARD_URL", "http://127.0.0.1:9090"),
            auto_approve_hitl=os.getenv("A2A_AUTO_APPROVE_HITL", "false").lower() == "true",
            approval_username=os.getenv("A2A_KEYCLOAK_USERNAME", "admin").strip(),
            approval_password=os.getenv("A2A_KEYCLOAK_PASSWORD", os.getenv("KEYCLOAK_ADMIN_PASSWORD", "")).strip(),
        )


def build_live_executor(config: LiveA2AConfig) -> tuple[GatewayHttpToolExecutor, A2AToolMapping]:
    """Construct a live Keycloak + SPIFFE GatewayHttpToolExecutor for sandbox.read_repository."""
    mapping = A2AToolMapping(
        action="read_repository",
        resource="repo:runtime-shield/demo",
        tool_name="sandbox.read_repository",
        target_agent_id=config.target_agent_id,
        required_scopes=frozenset({"repository:read"}),
        arguments={"repository": config.repository},
        synthetic=False,
    )
    provider = KeycloakGatewayCredentialProvider(
        keycloak_url=config.keycloak_url,
        realm=config.keycloak_realm,
        expected_issuer=config.expected_issuer,
        expected_audience=config.expected_audience,
        spiffe_cert_path=config.spiffe_cert_path,
        spiffe_bundle_path=config.spiffe_bundle_path,
        bearer_token=config.bearer_token,
        ca_bundle=config.ca_bundle,
        client_id=config.client_id,
        client_secret=config.client_secret,
        enable_token_exchange=config.enable_token_exchange,
        resource_uri=config.resource_uri,
        timeout_seconds=config.timeout_seconds,
    )
    executor = GatewayHttpToolExecutor(
        base_url=config.gateway_base_url,
        credential_provider=provider,
        mappings=[mapping],
        expected_issuer=config.expected_issuer,
        expected_audience=config.expected_audience,
        timeout_seconds=config.timeout_seconds,
    )
    return executor, mapping


async def _auto_approve_hitl(
    dashboard_base_url: str,
    request_id: str,
    bearer_token: str,
    username: str,
    password: str,
    timeout_seconds: float,
) -> None:
    base = dashboard_base_url.rstrip("/")
    token = bearer_token
    async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
        if username and password:
            try:
                sess = await client.post(
                    f"{base}/api/approvals/session",
                    json={"username": username, "password": password},
                )
                if sess.status_code == 200 and sess.json().get("access_token"):
                    token = sess.json()["access_token"]
            except httpx.HTTPError:
                pass
        url = f"{base}/api/approvals/{request_id}/action"
        headers = {"Authorization": f"Bearer {token}"}
        deadline = asyncio.get_running_loop().time() + min(timeout_seconds, 20.0)
        while asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(0.5)
            try:
                resp = await client.post(url, json={"action": "approve"}, headers=headers)
                if resp.status_code == 200:
                    return
            except httpx.HTTPError:
                continue


async def run_live_a2a_e2e(config: LiveA2AConfig) -> dict[str, Any]:
    """Verify OpenSandbox health and execute one live A2A sandbox.read_repository request."""
    sandbox_health = opensandbox_health_check()
    executor, mapping = build_live_executor(config)
    now = datetime.now(timezone.utc)
    workload_id = (
        "spiffe://runtime-shield/workload/"
        + config.target_agent_id.rsplit("/", 1)[-1]
    )
    request = ConstrainedToolRequest(
        request_id=f"a2a-live-{uuid4().hex[:12]}",
        grant_id=f"grant-{uuid4().hex[:12]}",
        initiating_user_id=config.initiating_user_id,
        source_agent_id=config.source_agent_id,
        target_agent_id=config.target_agent_id,
        audience=config.expected_audience,
        action=mapping.action,
        resource=mapping.resource,
        tool_name=mapping.tool_name,
        arguments=dict(mapping.arguments),
        required_scopes=mapping.required_scopes,
        delegated_scopes=mapping.required_scopes,
        workload_identity=workload_id,
        expires_at=now + timedelta(minutes=2),
        trace_id=uuid4().hex,
    )
    approver_task = None
    if config.auto_approve_hitl:
        approver_task = asyncio.create_task(
            _auto_approve_hitl(
                config.dashboard_base_url,
                request.request_id,
                config.bearer_token,
                config.approval_username,
                config.approval_password,
                config.timeout_seconds,
            )
        )
    try:
        succeeded = await executor.execute(request)
    finally:
        if approver_task is not None and not approver_task.done():
            approver_task.cancel()
    if not succeeded:
        raise OpenSandboxUnavailable("OpenSandbox A2A tool execution returned an error result")
    return {
        "status": "ok",
        "request_id": request.request_id,
        "tool_name": request.tool_name,
        "target_agent_id": request.target_agent_id,
        "opensandbox": sandbox_health,
    }


def main() -> None:
    import logging
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    config = LiveA2AConfig.from_env()
    result = asyncio.run(run_live_a2a_e2e(config))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
