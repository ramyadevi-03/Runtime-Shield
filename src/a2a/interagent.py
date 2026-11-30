"""Loopback-only Agent A/Agent B HTTP services for A2A development."""

from __future__ import annotations

from collections.abc import Mapping
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
import re
from typing import Any, Callable
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse

from src.a2a.development_flow import (
    DEVELOPMENT_APPROVER_CREDENTIAL,
    DevelopmentFlow,
    build_development_flow,
    build_synthetic_delegation,
)
from src.a2a.gateway_request_handler import (
    A2AGatewayPolicyRiskEvaluator,
    GatewayPolicyEngineAdapter,
    create_a2a_gateway_app,
)
from src.a2a.identity import AuthenticationError
from src.a2a.interagent_identity import (
    Ed25519AgentAuthenticator,
    RequestSignatureError,
)
from src.a2a.persistent_development import PersistentDevelopmentState
from src.a2a.tool_mapping import A2AToolMapping
from src.fraud_detection import FraudDetectionEngine
from src.gateway_enforcement import GatewayPolicyRiskPath


_REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
_SCENARIO_PATH = (
    _REPOSITORY_ROOT / "tests" / "a2a" / "fixtures" / "soc_scenarios.json"
)
_TRACE_ID_PATTERN = re.compile(r"\A[0-9a-f]{32}\Z")
_SCENARIO_NAMES = (
    "scenario_a_allow",
    "scenario_b_deny",
    "scenario_c_hitl",
)
_CASE_SUMMARY_TOOL = "a2a.test.case_summary"
_HOST_ISOLATION_TOOL = "a2a.test.host_isolation_simulation"
def load_soc_scenarios() -> dict[str, Any]:
    try:
        scenarios = json.loads(_SCENARIO_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("synthetic A2A scenario fixtures are unavailable") from exc
    if not isinstance(scenarios, dict) or any(
        name not in scenarios for name in _SCENARIO_NAMES
    ):
        raise RuntimeError("synthetic A2A scenario fixtures are incomplete")
    return scenarios


def _development_mappings(
    scenarios: Mapping[str, Mapping[str, Any]],
) -> tuple[A2AToolMapping, ...]:
    investigation = scenarios["scenario_a_allow"]
    dfir = scenarios["scenario_c_hitl"]
    return (
        A2AToolMapping(
            action=investigation["action"],
            target_agent_id=investigation["target_agent_id"],
            resource=investigation["resource"],
            tool_name=_CASE_SUMMARY_TOOL,
            required_scopes=frozenset(investigation["scopes"]),
            arguments={"case_id": "LM-A2A-CASE-001"},
            synthetic=True,
        ),
        A2AToolMapping(
            action=dfir["action"],
            target_agent_id=dfir["target_agent_id"],
            resource=dfir["resource"],
            tool_name=_HOST_ISOLATION_TOOL,
            required_scopes=frozenset(dfir["scopes"]),
            arguments={"host_id": "LM-A2A-HOST-001"},
            synthetic=True,
        ),
    )


class AgentBRuntime:
    """Receiver app and its in-memory, synthetic enforcement state."""

    def __init__(
        self,
        app: FastAPI,
        flow: DevelopmentFlow,
        trace_context: ContextVar[str | None],
    ) -> None:
        self.app = app
        self.flow = flow
        self.trace_context = trace_context


def create_agent_b_runtime(
    *,
    a2a_evaluator: Any,
    gateway_opa: Any,
    caller_authenticator: Ed25519AgentAuthenticator,
    persistent_state: PersistentDevelopmentState | None = None,
    enabled: bool | None = None,
    clock: Callable[[], datetime] | None = None,
) -> AgentBRuntime:
    """Build Agent B around the existing A2A authorization and Gateway path."""
    scenarios = load_soc_scenarios()
    now = datetime.now(timezone.utc)
    trace_context: ContextVar[str | None] = ContextVar(
        "runtime_shield_a2a_trace_id", default=None
    )
    gateway_path = GatewayPolicyRiskPath(
        GatewayPolicyEngineAdapter(gateway_opa),
        FraudDetectionEngine(start_decay_thread=False),
    )
    gateway_evaluator = A2AGatewayPolicyRiskEvaluator(
        gateway_path,
        persistent_state=persistent_state,
    )
    flow = build_development_flow(
        scenarios["scenario_a_allow"],
        now,
        a2a_evaluator,
        gateway_evaluator=gateway_evaluator,
        caller_authenticator=caller_authenticator,
        tool_mappings=_development_mappings(scenarios),
        trace_id_provider=trace_context.get,
        clock=clock or (lambda: datetime.now(timezone.utc)),
        persistent_state=persistent_state,
    )
    app = create_a2a_gateway_app(
        flow.adapter,
        flow.approval_workflow,
        enabled=enabled,
    )
    is_enabled = enabled
    if is_enabled is None:
        import os

        is_enabled = (
            os.environ.get("A2A_DEV_INTEGRATION_ENABLED", "")
            .strip()
            .casefold()
            == "true"
        )

    @app.middleware("http")
    async def correlate_trace(request, call_next):
        if not request.url.path.startswith("/a2a/") or not is_enabled:
            return await call_next(request)
        trace_id = request.headers.get("x-trace-id", "")
        if _TRACE_ID_PATTERN.fullmatch(trace_id) is None:
            return JSONResponse(
                status_code=400,
                content={"reason_code": "trace_context_invalid"},
            )
        request_path = request.url.path
        is_delegation_message = request_path == "/a2a/execute" or (
            request_path.startswith("/a2a/approvals/")
            and request_path.endswith("/resume")
        )
        if is_delegation_message:
            parts = request.headers.get("authorization", "").split()
            if len(parts) != 2 or parts[0].casefold() != "bearer":
                return JSONResponse(
                    status_code=401,
                    content={"reason_code": "authentication_failed"},
                )
            try:
                body = await request.body()
                if len(body) > 8192:
                    return JSONResponse(
                        status_code=413,
                        content={"reason_code": "request_too_large"},
                    )
                payload = json.loads(body)
                if not isinstance(payload, dict):
                    return JSONResponse(
                        status_code=400,
                        content={"reason_code": "request_json_invalid"},
                    )
                caller_authenticator.verify_request_signature(
                    parts[1],
                    payload,
                    trace_id,
                    request.headers.get("x-a2a-request-signature", ""),
                    datetime.now(timezone.utc),
                )
            except RequestSignatureError:
                return JSONResponse(
                    status_code=403,
                    content={"reason_code": "request_signature_invalid"},
                )
            except AuthenticationError:
                return JSONResponse(
                    status_code=401,
                    content={"reason_code": "authentication_failed"},
                )
            except (UnicodeDecodeError, json.JSONDecodeError):
                return JSONResponse(
                    status_code=400,
                    content={"reason_code": "request_json_invalid"},
                )
        context_token = trace_context.set(trace_id)
        try:
            response = await call_next(request)
            response.headers["X-Trace-ID"] = trace_id
            return response
        finally:
            trace_context.reset(context_token)

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"service": "agent-b", "mode": "synthetic-development"}

    app.state.agent_b_runtime = AgentBRuntime(app, flow, trace_context)
    return app.state.agent_b_runtime


def _wire_delegation(
    scenario: Mapping[str, Any],
    *,
    now: datetime,
    request_id: str,
    grant_id: str,
) -> dict[str, Any]:
    payload = build_synthetic_delegation(
        scenario,
        now,
        request_id=request_id,
        grant_id=grant_id,
        lifetime=timedelta(minutes=2),
    )
    payload["issued_at"] = payload["issued_at"].isoformat()
    payload["expires_at"] = payload["expires_at"].isoformat()
    return payload


def create_agent_a_app(
    *,
    agent_b_url: str,
    signers: Mapping[str, Any],
    timeout_seconds: float = 5.0,
    approver_credential: str = DEVELOPMENT_APPROVER_CREDENTIAL,
) -> FastAPI:
    """Create Agent A, which signs requests and relays Agent B's decisions."""
    if (
        not agent_b_url.startswith("http://127.0.0.1:")
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
    ):
        raise ValueError("Agent A is restricted to a loopback Agent B")
    scenarios = load_soc_scenarios()
    app = FastAPI(
        title="Runtime Shield A2A Agent A (development)",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"service": "agent-a", "mode": "synthetic-development"}

    @app.post("/demo/{scenario_name}")
    async def request_agent_b(scenario_name: str) -> JSONResponse:
        if scenario_name not in _SCENARIO_NAMES:
            raise HTTPException(status_code=404, detail="unknown synthetic scenario")
        scenario = scenarios[scenario_name]
        signer = signers.get(scenario["source_agent_id"])
        if signer is None:
            raise HTTPException(
                status_code=503, detail="development identity is unavailable"
            )

        now = datetime.now(timezone.utc)
        request_id = str(uuid4())
        grant_id = str(uuid4())
        trace_id = uuid4().hex
        delegation = _wire_delegation(
            scenario,
            now=now,
            request_id=request_id,
            grant_id=grant_id,
        )
        credential = signer.issue(
            user_id=scenario["user_id"],
            scopes=scenario["caller_scopes"],
            audience=scenario["audience"],
            now=now,
            lifetime=timedelta(minutes=3),
        )
        headers = {
            "Authorization": f"Bearer {credential}",
            "X-Trace-ID": trace_id,
            "X-A2A-Request-Signature": signer.sign_request(
                delegation, trace_id
            ),
        }
        exchanges: list[dict[str, Any]] = []

        async def send(
            client: httpx.AsyncClient,
            stage: str,
            path: str,
            *,
            payload: Mapping[str, Any],
            request_headers: Mapping[str, str] = headers,
        ) -> tuple[httpx.Response, dict[str, Any]]:
            response = await client.post(
                agent_b_url + path,
                headers=dict(request_headers),
                json=dict(payload),
            )
            if response.headers.get("x-trace-id") != trace_id:
                raise RuntimeError("Agent B trace correlation did not match")
            try:
                body = response.json()
            except ValueError as exc:
                raise RuntimeError("Agent B returned a non-JSON response") from exc
            if not isinstance(body, dict):
                raise RuntimeError("Agent B returned an invalid response")
            exchanges.append(
                {
                    "stage": stage,
                    "http_status": response.status_code,
                    "decision": body.get("decision"),
                    "reason_code": body.get("reason_code"),
                    "request_id": body.get("request_id"),
                    "approval_id": body.get("approval_id"),
                }
            )
            return response, body

        last_approval_id: str | None = None
        final_response: httpx.Response | None = None
        final_body: dict[str, Any] | None = None
        try:
            async with httpx.AsyncClient(timeout=timeout_seconds) as client:
                final_response, final_body = await send(
                    client,
                    "request",
                    "/a2a/execute",
                    payload=delegation,
                )
                for _ in range(2):
                    if (
                        final_response.status_code != 202
                        or final_body.get("decision") != "HITL_REQUIRED"
                    ):
                        break
                    approval_id = final_body.get("approval_id")
                    if not isinstance(approval_id, str) or not approval_id:
                        raise RuntimeError("Agent B omitted its pending approval id")
                    last_approval_id = approval_id
                    _, approval_body = await send(
                        client,
                        "approval",
                        f"/a2a/approvals/{approval_id}/decision",
                        payload={"action": "APPROVE"},
                        request_headers={
                            "Authorization": f"Bearer {approver_credential}",
                            "X-Trace-ID": trace_id,
                        },
                    )
                    if approval_body.get("approval_status") != "APPROVED":
                        raise RuntimeError("synthetic approver decision was rejected")
                    final_response, final_body = await send(
                        client,
                        "resume",
                        f"/a2a/approvals/{approval_id}/resume",
                        payload=delegation,
                    )
                if (
                    final_response.status_code == 202
                    or final_body.get("decision") == "HITL_REQUIRED"
                ):
                    raise RuntimeError("Agent B returned an unresolved approval")

                replay_result = None
                if last_approval_id is not None:
                    replay_response, replay_body = await send(
                        client,
                        "approval_replay",
                        f"/a2a/approvals/{last_approval_id}/resume",
                        payload=delegation,
                    )
                    replay_result = {
                        "http_status": replay_response.status_code,
                        "decision": replay_body.get("decision"),
                        "reason_code": replay_body.get("reason_code"),
                        "execution_attempted": replay_body.get(
                            "execution_attempted"
                        ),
                    }
        except httpx.TimeoutException:
            return JSONResponse(
                status_code=504,
                content={
                    "decision": "UNKNOWN",
                    "reason_code": "agent_b_timeout",
                    "request_id": request_id,
                    "trace_id": trace_id,
                    "execution_outcome": "unknown",
                    "retry_performed": False,
                    "credentials_redacted": True,
                },
            )
        except httpx.RequestError as exc:
            return JSONResponse(
                status_code=502,
                content={
                    "decision": "UNKNOWN",
                    "reason_code": "agent_b_unavailable",
                    "error_type": type(exc).__name__,
                    "request_id": request_id,
                    "trace_id": trace_id,
                    "credentials_redacted": True,
                },
            )
        except RuntimeError as exc:
            return JSONResponse(
                status_code=502,
                content={
                    "decision": "UNKNOWN",
                    "reason_code": "agent_b_response_invalid",
                    "error_type": type(exc).__name__,
                    "request_id": request_id,
                    "trace_id": trace_id,
                    "credentials_redacted": True,
                },
            )

        if final_response is None or final_body is None:
            return JSONResponse(
                status_code=502,
                content={
                    "decision": "UNKNOWN",
                    "reason_code": "agent_b_response_missing",
                    "request_id": request_id,
                    "trace_id": trace_id,
                    "credentials_redacted": True,
                },
            )
        result = {
            "agent_a": "synthetic-requesting-agent",
            "agent_b": "synthetic-receiving-agent",
            "trace_id": trace_id,
            "request": {
                "request_id": request_id,
                "grant_id": grant_id,
                "source_agent_id": scenario["source_agent_id"],
                "target_agent_id": scenario["target_agent_id"],
                "action": scenario["action"],
                "resource": scenario["resource"],
                "scopes": scenario["scopes"],
            },
            "exchanges": exchanges,
            "agent_b_result": final_body,
            "approval_replay": replay_result,
            "credentials_redacted": True,
        }
        return JSONResponse(status_code=final_response.status_code, content=result)

    return app
