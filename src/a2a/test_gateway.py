"""Opt-in in-process HTTP adapter for A2A authorization tests only."""

from __future__ import annotations

from typing import Any

from fastapi import Body, FastAPI, Request
from fastapi.responses import JSONResponse

from src.a2a.authorization import A2AAuthorizer
from src.a2a.decision import DecisionStatus


def create_test_app(authorizer: A2AAuthorizer) -> FastAPI:
    """Create an isolated test app; it is never registered in the main Gateway."""
    app = FastAPI(
        title="Runtime Shield A2A Test Gateway",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.post("/api/a2a/evaluate")
    async def evaluate(request: Request, payload: Any = Body(...)) -> JSONResponse:
        auth_parts = request.headers.get("authorization", "").split()
        credential = (
            auth_parts[1]
            if len(auth_parts) == 2 and auth_parts[0].casefold() == "bearer"
            else ""
        )
        decision = authorizer.authorize(credential, payload)

        if decision.reason_code in {
            "authentication_failed",
            "authentication_provider_failed",
        }:
            status_code = 401
        elif decision.reason_code in {
            "policy_evaluation_failed",
            "audit_recording_failed",
        }:
            status_code = 503
        elif decision.status is DecisionStatus.HITL_REQUIRED:
            status_code = 202
        elif decision.status is DecisionStatus.DENY:
            status_code = 403
        else:
            status_code = 200

        content = {
            "request_id": decision.request_id,
            "calling_agent_identity": decision.calling_agent_identity,
            "target_agent": decision.target_agent,
            "action": decision.action,
            "resource": decision.resource,
            "decision": decision.status.value,
            "policy_reason": decision.reason_code,
            "can_execute": decision.can_execute,
            "requires_hitl": decision.requires_hitl,
        }
        return JSONResponse(status_code=status_code, content=content)

    return app
