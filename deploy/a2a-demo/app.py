"""Test-only visual A2A demo. All identities, approvals, and tools are synthetic."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import secrets
from typing import Literal
from uuid import uuid4

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict

from src.a2a.approval import (
    ApprovalAction,
    ApprovalStateError,
    FixtureApproverAuthenticator,
    InMemoryApprovalWorkflow,
    SimulatedApprover,
)
from src.a2a.audit import InMemoryAuditSink
from src.a2a.authorization import A2AAuthorizer
from src.a2a.decision import DecisionStatus
from src.a2a.enforcement import (
    A2AEnforcementAdapter,
    EnforcementOutcome,
    InMemoryEnforcementAuditSink,
    ToolBoundaryDecision,
    ToolBoundaryResult,
)
from src.a2a.identity import AuthenticatedCaller, FixtureAuthenticator
from src.a2a.policy import OpaHTTPPolicyEvaluator
from src.a2a.telemetry import A2ATelemetryAdapter, InMemoryTelemetrySink
from src.a2a.tool_mapping import A2AToolMapper, A2AToolMapping, ConstrainedToolRequest


OPA_DECISION_URL = "http://opa:8181/v1/data/runtime_shield/a2a/authz/decision"
DEMO_CREDENTIAL_PREFIX = "synthetic-only-"
APPROVER_CREDENTIAL = "synthetic-only-approver"
APPROVER_ID = "synthetic-security-reviewer"
SCENARIO_IDS = ("scenario_a_allow", "scenario_b_deny", "scenario_c_hitl")
CASE_TOOL = "a2a.demo.case_summary"
ISOLATION_TOOL = "a2a.demo.host_isolation_simulation"


class ApprovalActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["approve", "deny"]


class MockToolRegistry:
    """A fixed registry containing only synthetic demo tool names."""

    def __init__(self) -> None:
        self._tools = frozenset({CASE_TOOL, ISOLATION_TOOL})

    def is_registered(self, tool_name: str) -> bool:
        return tool_name in self._tools


class SyntheticToolBoundary:
    """Independent mock authorization boundary; never executes a real operation."""

    async def enforce(self, request: ConstrainedToolRequest) -> ToolBoundaryResult:
        await asyncio.sleep(0)
        allowed_case_summary = (
            request.tool_name == CASE_TOOL
            and request.initiating_user_id == "synthetic-investigator-user"
            and request.source_agent_id
            == "spiffe://runtime-shield/a2a-investigation-agent"
            and request.workload_identity
            == "spiffe://runtime-shield/workload/a2a-investigation-agent"
            and request.target_agent_id
            == "spiffe://runtime-shield/a2a-case-summarizer"
            and request.action == "soc.case.summary.read"
            and request.resource == "soc://cases/LM-A2A-CASE-001/summary"
            and request.audience == "runtime-shield-a2a"
            and request.delegated_scopes == frozenset({"soc:case:read"})
            and dict(request.arguments) == {"case_id": "LM-A2A-CASE-001"}
        )
        allowed_isolation_simulation = (
            request.tool_name == ISOLATION_TOOL
            and request.initiating_user_id == "synthetic-dfir-user"
            and request.source_agent_id == "spiffe://runtime-shield/a2a-dfir-agent"
            and request.workload_identity
            == "spiffe://runtime-shield/workload/a2a-dfir-agent"
            and request.target_agent_id
            == "spiffe://runtime-shield/a2a-containment-agent"
            and request.action == "soc.host.isolate"
            and request.resource == "soc://hosts/LM-A2A-HOST-001"
            and request.audience == "runtime-shield-a2a"
            and request.delegated_scopes == frozenset({"soc:host:isolate"})
            and dict(request.arguments) == {"host_id": "LM-A2A-HOST-001"}
        )
        allowed = allowed_case_summary or allowed_isolation_simulation
        decision = ToolBoundaryDecision(
            request_id=request.request_id,
            grant_id=request.grant_id,
            trace_id=request.trace_id,
            status=DecisionStatus.ALLOW if allowed else DecisionStatus.DENY,
            reason_code="synthetic_boundary_allow" if allowed else "synthetic_boundary_deny",
            policy_id="a2a-demo-mock-boundary-v1",
            authorized_user_id=request.initiating_user_id,
            authorized_agent_id=request.source_agent_id,
            authorized_workload_id=request.workload_identity,
            authorized_target_agent_id=request.target_agent_id,
            authorized_audience=request.audience,
            authorized_action=request.action,
            authorized_resource=request.resource,
            effective_permissions=request.delegated_scopes if allowed else frozenset(),
            risk_delta=0,
            risk_classification=(
                "high" if allowed_isolation_simulation else "low"
            ),
            quarantine=False,
            hitl_required=False,
        )
        return ToolBoundaryResult(
            decision=decision,
            execution_attempted=allowed,
            execution_succeeded=True if allowed else None,
        )


class PendingDemoRequest:
    def __init__(self, credential: str, payload: dict[str, object]) -> None:
        self.credential = credential
        self.payload = payload


def _scenario_path() -> Path:
    configured = os.environ.get("A2A_SCENARIO_FILE")
    if configured:
        return Path(configured)
    return (
        Path(__file__).resolve().parents[2]
        / "tests"
        / "a2a"
        / "fixtures"
        / "soc_scenarios.json"
    )


def _workload_id(agent_id: str) -> str:
    return f"spiffe://runtime-shield/workload/{agent_id.rsplit('/', maxsplit=1)[-1]}"


with _scenario_path().open(encoding="utf-8") as scenario_file:
    _scenario_data = json.load(scenario_file)

_scenarios = {key: _scenario_data[key] for key in SCENARIO_IDS}
_credential_by_scenario: dict[str, str] = {}
_caller_contexts: dict[str, AuthenticatedCaller] = {}
_now = datetime.now(timezone.utc)
for _scenario_id, _scenario in _scenarios.items():
    _credential = f"{DEMO_CREDENTIAL_PREFIX}{_scenario_id}"
    _credential_by_scenario[_scenario_id] = _credential
    _caller_contexts[_credential] = AuthenticatedCaller(
        user_id=_scenario["user_id"],
        agent_id=_scenario["source_agent_id"],
        workload_id=_workload_id(_scenario["source_agent_id"]),
        scopes=frozenset(_scenario["caller_scopes"]),
        audiences=frozenset({_scenario["audience"]}),
        expires_at=_now + timedelta(days=365),
    )

_telemetry_sink = InMemoryTelemetrySink()
_telemetry = A2ATelemetryAdapter(_telemetry_sink)
_authorization_audit = InMemoryAuditSink()
_approval_workflow = InMemoryApprovalWorkflow(
    FixtureApproverAuthenticator(
        {
            APPROVER_CREDENTIAL: SimulatedApprover(
                user_id=APPROVER_ID,
                permissions=frozenset({"a2a:approve"}),
                expires_at=_now + timedelta(days=365),
            )
        }
    ),
    telemetry=_telemetry,
)
_authorizer = A2AAuthorizer(
    FixtureAuthenticator(_caller_contexts),
    OpaHTTPPolicyEvaluator(OPA_DECISION_URL),
    _authorization_audit,
)
_mapper = A2AToolMapper(
    MockToolRegistry(),
    (
        A2AToolMapping(
            action="soc.case.summary.read",
            target_agent_id="spiffe://runtime-shield/a2a-case-summarizer",
            resource="soc://cases/LM-A2A-CASE-001/summary",
            tool_name=CASE_TOOL,
            required_scopes=frozenset({"soc:case:read"}),
            arguments={"case_id": "LM-A2A-CASE-001"},
            synthetic=True,
        ),
        A2AToolMapping(
            action="soc.host.isolate",
            target_agent_id="spiffe://runtime-shield/a2a-containment-agent",
            resource="soc://hosts/LM-A2A-HOST-001",
            tool_name=ISOLATION_TOOL,
            required_scopes=frozenset({"soc:host:isolate"}),
            arguments={"host_id": "LM-A2A-HOST-001"},
            synthetic=True,
        ),
    ),
    allow_synthetic=True,
)
_enforcement_audit = InMemoryEnforcementAuditSink()
_adapter = A2AEnforcementAdapter(
    _authorizer,
    SyntheticToolBoundary(),
    _mapper,
    _enforcement_audit,
    trace_id_provider=lambda: secrets.token_hex(16),
    approval_workflow=_approval_workflow,
    telemetry=_telemetry,
)
_pending_requests: dict[str, PendingDemoRequest] = {}
_pending_lock = asyncio.Lock()

app = FastAPI(
    title="Runtime Shield A2A — Isolated Demo",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


def _outcome_json(outcome: EnforcementOutcome) -> dict[str, object]:
    return {
        "status": outcome.status.value,
        "reason_code": outcome.reason_code,
        "request_id": outcome.request_id,
        "execution_permitted": outcome.execution_permitted,
        "pending_approval": outcome.pending_approval,
        "execution_attempted": outcome.execution_attempted,
        "execution_succeeded": outcome.execution_succeeded,
        "approval_id": outcome.approval_id,
    }


def _event_json() -> list[dict[str, object]]:
    events = [event.to_dict() for event in _authorization_audit.events]
    events.extend(event.to_dict() for event in _enforcement_audit.events)
    events.extend(event.to_dict() for event in _telemetry_sink.events)
    return events


@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    return FileResponse(Path(__file__).with_name("index.html"))


@app.get("/healthz", include_in_schema=False)
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/demo/scenarios")
async def list_scenarios() -> dict[str, list[dict[str, str]]]:
    return {
        "scenarios": [
            {
                "id": scenario_id,
                "name": _scenarios[scenario_id]["name"],
                "source_agent_id": _scenarios[scenario_id]["source_agent_id"],
                "target_agent_id": _scenarios[scenario_id]["target_agent_id"],
                "action": _scenarios[scenario_id]["action"],
                "resource": _scenarios[scenario_id]["resource"],
            }
            for scenario_id in SCENARIO_IDS
        ]
    }


@app.post("/api/demo/scenarios/{scenario_id}/run")
async def run_scenario(scenario_id: str) -> dict[str, object]:
    if scenario_id not in _scenarios:
        raise HTTPException(status_code=404, detail="unknown demo scenario")
    now = datetime.now(timezone.utc)
    scenario = _scenarios[scenario_id]
    payload: dict[str, object] = {
        "request_id": str(uuid4()),
        "grant_id": str(uuid4()),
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
    credential = _credential_by_scenario[scenario_id]
    outcome = await _adapter.enforce(credential, payload)
    if outcome.status is DecisionStatus.HITL_REQUIRED and outcome.approval_id:
        async with _pending_lock:
            _pending_requests[outcome.approval_id] = PendingDemoRequest(
                credential, payload
            )
    return _outcome_json(outcome)


@app.post("/api/demo/approvals/{approval_id}/decision")
async def decide_approval(
    approval_id: str, body: ApprovalActionRequest
) -> dict[str, object]:
    try:
        record = await _approval_workflow.decide(
            approval_id,
            APPROVER_CREDENTIAL,
            ApprovalAction(body.action.upper()),
            approved_operation=(
                (await _approval_workflow.get(approval_id)).operation
                if body.action == "approve"
                else None
            ),
        )
    except ApprovalStateError as exc:
        raise HTTPException(status_code=409, detail=exc.reason_code) from None
    return {
        "approval_id": record.approval_id,
        "status": record.status.value,
        "reason_code": record.reason_code,
        "approver": "simulated independent reviewer",
    }


@app.post("/api/demo/approvals/{approval_id}/resume")
async def resume_approval(approval_id: str) -> dict[str, object]:
    async with _pending_lock:
        pending = _pending_requests.get(approval_id)
    if pending is None:
        raise HTTPException(status_code=404, detail="pending demo request not found")
    try:
        record = await _approval_workflow.get(approval_id)
    except ApprovalStateError as exc:
        raise HTTPException(status_code=404, detail=exc.reason_code) from None
    if record.status.value != "APPROVED":
        raise HTTPException(status_code=409, detail="approval is not approved")

    outcome = await _adapter.resume(
        pending.credential, pending.payload, approval_id
    )
    async with _pending_lock:
        _pending_requests.pop(approval_id, None)
        if outcome.status is DecisionStatus.HITL_REQUIRED and outcome.approval_id:
            _pending_requests[outcome.approval_id] = pending
    return _outcome_json(outcome)


@app.get("/api/demo/events")
async def list_events() -> dict[str, list[dict[str, object]]]:
    return {"events": _event_json()}
