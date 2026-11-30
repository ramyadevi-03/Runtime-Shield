from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import sqlite3
from uuid import uuid4

import httpx
import pytest

from src.a2a.approval import (
    ApprovalAction,
    ApprovalStateError,
    ApprovalStatus,
    ApprovedOperation,
    FixtureApproverAuthenticator,
    PendingApprovalContext,
    SimulatedApprover,
    operation_fingerprint,
)
from src.a2a.decision import DecisionStatus
from src.a2a.delegation import DelegationRequest, ReplayClaim
from src.a2a.development_flow import (
    DEVELOPMENT_APPROVER_CREDENTIAL,
    build_development_flow,
    build_synthetic_delegation,
)
from src.a2a.gateway_adapter import GatewayPolicyRiskDecision
from src.a2a.interagent import create_agent_b_runtime, load_soc_scenarios
from src.a2a.interagent_identity import (
    Ed25519AgentAuthenticator,
    generate_agent_credentials,
)
from src.a2a.persistent_development import (
    PersistentApprovalWorkflow,
    PersistentDevelopmentState,
    PersistentStateError,
)
from src.a2a.policy import PolicyResult
from src.a2a.runtime_shield_gateway import (
    A2ALocalPolicyEvaluator,
    RuntimeShieldDockerOpaEvaluator,
)
from src.a2a.tool_mapping import ConstrainedToolRequest


_AUDIENCE = "runtime-shield-a2a"
_TRACE_ID = "c1a54d426f7745859bf2dfebdb2c5aac"
_ARGUMENT_SENTINEL = "NEVER_PERSIST_THIS_SYNTHETIC_ARGUMENT"
_APPROVER_SENTINEL = "NEVER_PERSIST_THIS_APPROVER_CREDENTIAL"


def _approval_context_and_operation(
    *,
    now: datetime | None = None,
    phase: str = "a2a",
    expires_in: timedelta = timedelta(minutes=5),
) -> tuple[PendingApprovalContext, ApprovedOperation, DelegationRequest]:
    scenario = load_soc_scenarios()["scenario_a_allow"]
    now = now or datetime.now(timezone.utc)
    issued_at = now - timedelta(seconds=1)
    expires_at = now + expires_in
    request_id = str(uuid4())
    grant_id = str(uuid4())
    payload = build_synthetic_delegation(
        scenario,
        now,
        request_id=request_id,
        grant_id=grant_id,
        lifetime=expires_in,
    )
    payload["issued_at"] = issued_at
    payload["expires_at"] = expires_at
    request = DelegationRequest.model_validate(payload)
    permissions = frozenset(scenario["scopes"])
    context = PendingApprovalContext(
        request_id=request_id,
        grant_id=grant_id,
        initiating_user_id=scenario["user_id"],
        source_agent_id=scenario["source_agent_id"],
        workload_identity=(
            "spiffe://runtime-shield/workload/"
            + scenario["source_agent_id"].rsplit("/", 1)[-1]
        ),
        target_agent_id=scenario["target_agent_id"],
        audience=scenario["audience"],
        action=scenario["action"],
        resource=scenario["resource"],
        delegated_scopes=permissions,
        effective_permissions=permissions,
        issued_at=issued_at,
        expires_at=expires_at,
        trace_id=_TRACE_ID,
        phase=phase,
        policy_id="synthetic-policy",
        reason_code="human_approval_required",
    )
    operation = ApprovedOperation(
        action=scenario["action"],
        resource=scenario["resource"],
        target_agent_id=scenario["target_agent_id"],
        tool_name="a2a.test.case_summary",
        arguments={"case_id": _ARGUMENT_SENTINEL},
        effective_permissions=permissions,
    )
    return context, operation, request


def _approver_authenticator(expires_at: datetime) -> FixtureApproverAuthenticator:
    return FixtureApproverAuthenticator(
        {
            _APPROVER_SENTINEL: SimulatedApprover(
                "synthetic-independent-approver",
                frozenset({"a2a:approve"}),
                expires_at,
            )
        }
    )


def _tool_request() -> ConstrainedToolRequest:
    scenario = load_soc_scenarios()["scenario_a_allow"]
    permissions = frozenset(scenario["scopes"])
    return ConstrainedToolRequest(
        request_id=str(uuid4()),
        grant_id=str(uuid4()),
        initiating_user_id=scenario["user_id"],
        source_agent_id=scenario["source_agent_id"],
        workload_identity="spiffe://runtime-shield/workload/a2a-investigation-agent",
        target_agent_id=scenario["target_agent_id"],
        delegated_scopes=permissions,
        required_scopes=permissions,
        audience=scenario["audience"],
        action=scenario["action"],
        resource=scenario["resource"],
        tool_name="a2a.test.case_summary",
        arguments={"case_id": _ARGUMENT_SENTINEL},
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        trace_id=_TRACE_ID,
    )


def test_approval_and_rejection_survive_restart_and_arguments_are_not_stored(
    tmp_path,
):
    database = tmp_path / "persistent-approvals.sqlite3"
    now = datetime.now(timezone.utc)
    context, operation, request = _approval_context_and_operation(now=now)
    authenticator = _approver_authenticator(now + timedelta(hours=1))
    state = PersistentDevelopmentState(database)
    workflow = PersistentApprovalWorkflow(state, authenticator, clock=lambda: now)

    pending = asyncio.run(workflow.create_pending(context, operation))
    restarted = PersistentApprovalWorkflow(
        PersistentDevelopmentState(database),
        authenticator,
        clock=lambda: now,
    )
    restored_pending = asyncio.run(restarted.get(pending.approval_id))
    assert restored_pending.status is ApprovalStatus.PENDING
    assert dict(restored_pending.operation.arguments) == {}
    assert restored_pending.operation_fingerprint == operation_fingerprint(operation)

    denied = asyncio.run(
        restarted.decide(
            pending.approval_id,
            _APPROVER_SENTINEL,
            ApprovalAction.DENY,
            approved_operation_fingerprint=pending.operation_fingerprint,
        )
    )
    after_rejection_restart = PersistentApprovalWorkflow(
        PersistentDevelopmentState(database),
        authenticator,
        clock=lambda: now,
    )
    assert asyncio.run(after_rejection_restart.get(pending.approval_id)).status is (
        ApprovalStatus.DENIED
    )
    assert denied.reason_code == "human_denied"
    with pytest.raises(ApprovalStateError, match="approval_not_pending"):
        asyncio.run(
            after_rejection_restart.decide(
                pending.approval_id,
                _APPROVER_SENTINEL,
                ApprovalAction.APPROVE,
                approved_operation_fingerprint=pending.operation_fingerprint,
            )
        )
    with pytest.raises(ApprovalStateError, match="approval_not_approved"):
        asyncio.run(
            after_rejection_restart.consume(
                pending.approval_id,
                request,
                context,
                operation,
            )
        )

    with sqlite3.connect(database) as connection:
        rows = connection.execute(
            "SELECT context_json, operation_json FROM approvals"
        ).fetchall()
    assert rows
    serialized = json.dumps(rows)
    assert _ARGUMENT_SENTINEL not in serialized
    assert _APPROVER_SENTINEL not in serialized


def test_expired_approval_survives_restart_as_expired(tmp_path):
    database = tmp_path / "expired-approval.sqlite3"
    now = datetime.now(timezone.utc)
    context, operation, request = _approval_context_and_operation(
        now=now, expires_in=timedelta(seconds=1)
    )
    authenticator = _approver_authenticator(now + timedelta(hours=1))
    workflow = PersistentApprovalWorkflow(
        PersistentDevelopmentState(database),
        authenticator,
        clock=lambda: now,
    )
    pending = asyncio.run(workflow.create_pending(context, operation))
    later = now + timedelta(seconds=2)
    restarted = PersistentApprovalWorkflow(
        PersistentDevelopmentState(database),
        authenticator,
        clock=lambda: later,
    )

    assert asyncio.run(restarted.get(pending.approval_id)).status is (
        ApprovalStatus.EXPIRED
    )
    with pytest.raises(ApprovalStateError, match="approval_not_pending"):
        asyncio.run(
            restarted.decide(
                pending.approval_id,
                _APPROVER_SENTINEL,
                ApprovalAction.APPROVE,
                approved_operation_fingerprint=pending.operation_fingerprint,
            )
        )
    with pytest.raises(ApprovalStateError, match="approval_not_approved"):
        asyncio.run(
            restarted.consume(
                pending.approval_id,
                request,
                context,
                operation,
            )
        )


def test_approval_consumption_is_atomic_across_store_instances(tmp_path):
    database = tmp_path / "concurrent-approval.sqlite3"
    now = datetime.now(timezone.utc)
    context, operation, request = _approval_context_and_operation(now=now)
    authenticator = _approver_authenticator(now + timedelta(hours=1))
    initial = PersistentApprovalWorkflow(
        PersistentDevelopmentState(database),
        authenticator,
        clock=lambda: now,
    )
    pending = asyncio.run(initial.create_pending(context, operation))
    asyncio.run(
        initial.decide(
            pending.approval_id,
            _APPROVER_SENTINEL,
            ApprovalAction.APPROVE,
            approved_operation_fingerprint=pending.operation_fingerprint,
        )
    )
    workflows = [
        PersistentApprovalWorkflow(
            PersistentDevelopmentState(database),
            authenticator,
            clock=lambda: now,
        )
        for _ in range(2)
    ]

    def consume(workflow):
        try:
            return asyncio.run(
                workflow.consume(
                    pending.approval_id,
                    request,
                    context,
                    operation,
                )
            )
        except ApprovalStateError as exc:
            return exc

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(consume, workflows))

    assert sum(isinstance(result, ApprovalStateError) for result in results) == 1
    successful = [result for result in results if not isinstance(result, Exception)]
    assert len(successful) == 1
    assert successful[0].status is ApprovalStatus.CONSUMED


def test_replay_and_unknown_execution_state_persist_across_workers(tmp_path):
    database = tmp_path / "persistent-replay.sqlite3"
    stores = [PersistentDevelopmentState(database) for _ in range(2)]
    request_id, grant_id = uuid4(), uuid4()
    retain_until = int((datetime.now(timezone.utc) + timedelta(minutes=5)).timestamp() * 1e9)
    now_ns = int(datetime.now(timezone.utc).timestamp() * 1e9)

    def claim(state):
        return state.claim(request_id, grant_id, retain_until, now_ns)

    with ThreadPoolExecutor(max_workers=2) as workers:
        claims = list(workers.map(claim, stores))
    assert claims.count(ReplayClaim.CLAIMED) == 1
    assert claims.count(ReplayClaim.REPLAY) == 1
    assert PersistentDevelopmentState(database).claim(
        request_id, grant_id, retain_until, now_ns
    ) is ReplayClaim.REPLAY

    tool_request = _tool_request()
    request_stores = [PersistentDevelopmentState(database) for _ in range(2)]
    with ThreadPoolExecutor(max_workers=2) as workers:
        execution_claims = list(
            workers.map(
                lambda state: state.claim_execution(tool_request), request_stores
            )
        )
    assert execution_claims.count(True) == 1
    assert execution_claims.count(False) == 1
    winner = request_stores[0]
    winner.finish_execution(
        tool_request.request_id, tool_request.grant_id, "UNKNOWN"
    )
    restarted = PersistentDevelopmentState(database)
    assert restarted.execution_state(
        tool_request.request_id, tool_request.grant_id
    ) == "UNKNOWN"
    assert restarted.claim_execution(tool_request) is False


def test_persisted_gateway_risk_escalation_is_not_safe(tmp_path):
    from src.a2a.gateway_adapter import gateway_reauthorization_is_safe

    state = PersistentDevelopmentState(tmp_path / "gateway-risk.sqlite3")
    tool_request = _tool_request()
    previous = GatewayPolicyRiskDecision(
        DecisionStatus.HITL_REQUIRED,
        "gateway_risk_requires_hitl",
        "runtime_policy",
        tool_request.required_scopes,
        risk_delta=10,
        risk_classification="high",
    )
    state.save_gateway_decision(tool_request, previous)
    restored = PersistentDevelopmentState(state.database_path).load_gateway_decision(
        tool_request.request_id, tool_request.grant_id
    )
    assert restored is not None
    assert restored.decision == previous

    escalated = GatewayPolicyRiskDecision(
        DecisionStatus.HITL_REQUIRED,
        "gateway_risk_requires_hitl",
        "runtime_policy",
        tool_request.required_scopes,
        risk_delta=11,
        risk_classification="critical",
    )
    assert not gateway_reauthorization_is_safe(restored.decision, escalated)


def test_persistent_store_failure_causes_authorization_deny_without_execution(
    tmp_path,
):
    class AlwaysAllowPolicy:
        def evaluate(self, _):
            return PolicyResult(
                DecisionStatus.ALLOW, "synthetic_allow", "synthetic_policy"
            )

    class AlwaysAllowGateway:
        async def evaluate(self, request):
            return GatewayPolicyRiskDecision(
                DecisionStatus.ALLOW,
                "synthetic_allow",
                "synthetic_gateway",
                request.required_scopes,
            )

    database = tmp_path / "broken-store.sqlite3"
    state = PersistentDevelopmentState(database)
    scenario = load_soc_scenarios()["scenario_a_allow"]
    now = datetime.now(timezone.utc)
    flow = build_development_flow(
        scenario,
        now,
        AlwaysAllowPolicy(),
        gateway_evaluator=AlwaysAllowGateway(),
        persistent_state=state,
        clock=lambda: now,
    )
    database.rename(tmp_path / "moved-store.sqlite3")
    database.mkdir()
    payload = build_synthetic_delegation(
        scenario, now, request_id=str(uuid4()), grant_id=str(uuid4())
    )

    outcome = asyncio.run(
        flow.adapter.enforce("synthetic-a2a-development-token", payload)
    )

    assert outcome.status is DecisionStatus.DENY
    assert outcome.execution_attempted is False
    assert flow.executor.executions == []
    with pytest.raises(PersistentStateError):
        state.claim(uuid4(), uuid4(), 1, 0)


def test_agent_b_persists_both_hitl_approvals_and_execution_across_restarts(
    tmp_path,
):
    scenario = load_soc_scenarios()["scenario_c_hitl"]
    signer, (key_id, public_key) = generate_agent_credentials(
        scenario["source_agent_id"]
    )
    authenticator = Ed25519AgentAuthenticator(
        {key_id: (scenario["source_agent_id"], public_key)},
        expected_audience=_AUDIENCE,
    )
    database = tmp_path / "interagent-phase4h.sqlite3"
    a2a_opa = A2ALocalPolicyEvaluator()
    gateway_opa = RuntimeShieldDockerOpaEvaluator()
    try:
        now = datetime.now(timezone.utc)
        payload = build_synthetic_delegation(
            scenario,
            now,
            request_id=str(uuid4()),
            grant_id=str(uuid4()),
            lifetime=timedelta(minutes=2),
        )
        payload["issued_at"] = payload["issued_at"].isoformat()
        payload["expires_at"] = payload["expires_at"].isoformat()
        trace_id = uuid4().hex
        token = signer.issue(
            user_id=scenario["user_id"],
            scopes=scenario["caller_scopes"],
            audience=scenario["audience"],
            now=now,
            lifetime=timedelta(minutes=3),
        )
        headers = {
            "Authorization": f"Bearer {token}",
            "X-Trace-ID": trace_id,
            "X-A2A-Request-Signature": signer.sign_request(payload, trace_id),
        }

        def new_runtime():
            return create_agent_b_runtime(
                a2a_evaluator=a2a_opa,
                gateway_opa=gateway_opa,
                caller_authenticator=authenticator,
                persistent_state=PersistentDevelopmentState(database),
                enabled=True,
            )

        async def post(runtime, path, request_headers, body):
            transport = httpx.ASGITransport(app=runtime.app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://agent-b.test"
            ) as client:
                return await client.post(
                    path, headers=request_headers, json=body
                )

        first_runtime = new_runtime()
        first = asyncio.run(post(first_runtime, "/a2a/execute", headers, payload))
        assert first.status_code == 202
        a2a_approval_id = first.json()["approval_id"]
        approval_headers = {
            "Authorization": f"Bearer {DEVELOPMENT_APPROVER_CREDENTIAL}",
            "X-Trace-ID": trace_id,
        }
        a2a_decision = asyncio.run(
            post(
                first_runtime,
                f"/a2a/approvals/{a2a_approval_id}/decision",
                approval_headers,
                {"action": "APPROVE"},
            )
        )
        assert a2a_decision.json()["approval_status"] == "APPROVED"

        second_runtime = new_runtime()
        gateway_pending = asyncio.run(
            post(
                second_runtime,
                f"/a2a/approvals/{a2a_approval_id}/resume",
                headers,
                payload,
            )
        )
        assert gateway_pending.status_code == 202
        gateway_approval_id = gateway_pending.json()["approval_id"]
        assert gateway_approval_id != a2a_approval_id
        gateway_decision = asyncio.run(
            post(
                second_runtime,
                f"/a2a/approvals/{gateway_approval_id}/decision",
                approval_headers,
                {"action": "APPROVE"},
            )
        )
        assert gateway_decision.json()["approval_status"] == "APPROVED"

        third_runtime = new_runtime()
        completed = asyncio.run(
            post(
                third_runtime,
                f"/a2a/approvals/{gateway_approval_id}/resume",
                headers,
                payload,
            )
        )
        assert completed.status_code == 200, completed.text
        assert completed.json()["decision"] == "ALLOW"
        assert completed.json()["execution_succeeded"] is True
        assert len(third_runtime.flow.executor.executions) == 1

        replay_runtime = new_runtime()
        replay = asyncio.run(
            post(
                replay_runtime,
                f"/a2a/approvals/{gateway_approval_id}/resume",
                headers,
                payload,
            )
        )
        assert replay.status_code == 403
        assert replay.json()["decision"] == "DENY"
        assert replay.json()["execution_attempted"] is False
        assert replay_runtime.flow.executor.executions == []

        assert third_runtime.flow.executor.executions[0][0] == payload["request_id"]
        for sink in (
            third_runtime.flow.enforcement_audit,
            third_runtime.flow.telemetry_sink,
        ):
            correlated = [
                event
                for event in sink.events
                if event.request_id == payload["request_id"]
            ]
            assert correlated
            assert {event.trace_id for event in correlated} == {trace_id}
            assert all(
                "LM-A2A-HOST-001" not in repr(event.to_dict())
                and "Authorization" not in repr(event.to_dict())
                for event in correlated
            )

        with sqlite3.connect(database) as connection:
            statuses = connection.execute(
                "SELECT approval_type, status FROM approvals ORDER BY approval_type"
            ).fetchall()
            execution = connection.execute(
                "SELECT state FROM executions WHERE request_id=?",
                (payload["request_id"],),
            ).fetchone()
            operation_metadata = [
                json.loads(row[0])
                for row in connection.execute(
                    "SELECT operation_json FROM approvals"
                ).fetchall()
            ]
        assert sorted(statuses) == [
            ("a2a", "CONSUMED"),
            ("tool_boundary", "CONSUMED"),
        ]
        assert execution == ("SUCCEEDED",)
        assert all("arguments" not in item for item in operation_metadata)
        serialized_state = json.dumps(operation_metadata)
        assert token not in serialized_state
        assert DEVELOPMENT_APPROVER_CREDENTIAL not in serialized_state
    finally:
        gateway_opa.close()
