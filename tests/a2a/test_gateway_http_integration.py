from __future__ import annotations

import asyncio
from datetime import timedelta
import os
from uuid import uuid4

import httpx
import pytest

from src.a2a.decision import DecisionStatus
from src.a2a.development_flow import (
    DEVELOPMENT_APPROVER_CREDENTIAL,
    DEVELOPMENT_CREDENTIAL,
    build_development_flow,
    build_synthetic_delegation,
)
from src.a2a.gateway_request_handler import (
    A2AGatewayPolicyRiskEvaluator,
    GatewayPolicyEngineAdapter,
    create_a2a_gateway_app,
)
from src.a2a.runtime_shield_gateway import RuntimeShieldDockerOpaEvaluator
from src.fraud_detection import FraudDetectionEngine
from src.gateway_enforcement import GatewayPolicyRiskPath


@pytest.fixture(scope="session")
def gateway_opa():
    evaluator = RuntimeShieldDockerOpaEvaluator()
    try:
        yield evaluator
    finally:
        evaluator.close()


def _wire_payload(scenario, now, **overrides):
    payload = build_synthetic_delegation(
        scenario,
        now,
        request_id=str(uuid4()),
        grant_id=str(uuid4()),
    )
    payload["issued_at"] = payload["issued_at"].isoformat()
    payload["expires_at"] = payload["expires_at"].isoformat()
    payload.update(overrides)
    return payload


def _integrated_flow(
    scenario,
    now,
    a2a_evaluator,
    gateway_opa,
    *,
    gateway_tool_name=None,
    clock=None,
):
    risk_engine = FraudDetectionEngine(start_decay_thread=False)
    gateway_path = GatewayPolicyRiskPath(
        GatewayPolicyEngineAdapter(gateway_opa), risk_engine
    )
    gateway_evaluator = A2AGatewayPolicyRiskEvaluator(gateway_path)
    flow = build_development_flow(
        scenario,
        now,
        a2a_evaluator,
        gateway_evaluator=gateway_evaluator,
        gateway_tool_name=gateway_tool_name,
        clock=clock,
    )
    app = create_a2a_gateway_app(
        flow.adapter, flow.approval_workflow, enabled=True
    )
    return flow, risk_engine, app


async def _request(app, method, path, *, token=None, json=None):
    headers = (
        {"Authorization": f"Bearer {token}"} if token is not None else {}
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://a2a-gateway.test",
    ) as client:
        return await client.request(method, path, headers=headers, json=json)


def test_new_gateway_entry_point_is_disabled_by_default(monkeypatch):
    class UnreachableAdapter:
        async def enforce(self, *_):
            raise AssertionError("disabled route reached the adapter")

    monkeypatch.delenv("A2A_DEV_INTEGRATION_ENABLED", raising=False)
    app = create_a2a_gateway_app(UnreachableAdapter(), None)
    async def send_malformed_body():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://a2a-gateway.test",
        ) as client:
            return await client.post(
                "/a2a/execute",
                content="{",
                headers={"Content-Type": "application/json"},
            )

    response = asyncio.run(send_malformed_body())
    assert response.status_code == 404
    assert response.json()["reason_code"] == "integration_disabled"


def test_investigation_request_enters_shared_gateway_and_executes(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    flow, _, app = _integrated_flow(
        scenarios["scenario_a_allow"], test_now, opa_evaluator, gateway_opa
    )
    payload = _wire_payload(scenarios["scenario_a_allow"], test_now)

    unauthenticated = asyncio.run(
        _request(app, "POST", "/a2a/execute", json=payload)
    )
    assert unauthenticated.status_code == 401
    assert flow.executor.executions == []

    response = asyncio.run(
        _request(
            app,
            "POST",
            "/a2a/execute",
            token=DEVELOPMENT_CREDENTIAL,
            json=payload,
        )
    )

    assert response.status_code == 200
    assert response.json()["decision"] == DecisionStatus.ALLOW.value
    assert response.json()["execution_succeeded"] is True
    assert len(flow.executor.executions) == 1
    assert flow.enforcement_audit.events


def test_cti_denial_stops_before_gateway_and_execution(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    flow, _, app = _integrated_flow(
        scenarios["scenario_b_deny"], test_now, opa_evaluator, gateway_opa
    )
    response = asyncio.run(
        _request(
            app,
            "POST",
            "/a2a/execute",
            token=DEVELOPMENT_CREDENTIAL,
            json=_wire_payload(scenarios["scenario_b_deny"], test_now),
        )
    )
    assert response.status_code == 403
    assert response.json()["decision"] == DecisionStatus.DENY.value
    assert flow.executor.executions == []


def test_gateway_policy_deny_overrides_a2a_allow(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    flow, _, app = _integrated_flow(
        scenarios["scenario_a_allow"],
        test_now,
        opa_evaluator,
        gateway_opa,
        gateway_tool_name="a2a.test.gateway_denied",
    )
    response = asyncio.run(
        _request(
            app,
            "POST",
            "/a2a/execute",
            token=DEVELOPMENT_CREDENTIAL,
            json=_wire_payload(scenarios["scenario_a_allow"], test_now),
        )
    )
    assert response.status_code == 403
    assert response.json()["reason_code"] == "runtime_policy_denied"
    assert flow.executor.executions == []


def test_a2a_and_gateway_approvals_are_independent_and_replay_safe(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    scenario = scenarios["scenario_c_hitl"]
    flow, _, app = _integrated_flow(
        scenario, test_now, opa_evaluator, gateway_opa
    )
    payload = _wire_payload(scenario, test_now)

    async def exercise():
        initial = await _request(
            app, "POST", "/a2a/execute",
            token=DEVELOPMENT_CREDENTIAL, json=payload
        )
        a2a_approval = initial.json()["approval_id"]
        a2a_ticket = await flow.approval_workflow.get(a2a_approval)
        assert a2a_ticket.context.phase == "a2a"
        assert initial.status_code == 202
        assert flow.executor.executions == []

        approved_a2a = await _request(
            app,
            "POST",
            f"/a2a/approvals/{a2a_approval}/decision",
            token=DEVELOPMENT_APPROVER_CREDENTIAL,
            json={"action": "APPROVE"},
        )
        assert approved_a2a.status_code == 200

        gateway_pending = await _request(
            app,
            "POST",
            f"/a2a/approvals/{a2a_approval}/resume",
            token=DEVELOPMENT_CREDENTIAL,
            json=payload,
        )
        gateway_approval = gateway_pending.json()["approval_id"]
        gateway_ticket = await flow.approval_workflow.get(gateway_approval)
        assert gateway_pending.status_code == 202
        assert gateway_ticket.context.phase == "tool_boundary"
        assert gateway_approval != a2a_approval
        assert flow.executor.executions == []

        approved_gateway = await _request(
            app,
            "POST",
            f"/a2a/approvals/{gateway_approval}/decision",
            token=DEVELOPMENT_APPROVER_CREDENTIAL,
            json={"action": "APPROVE"},
        )
        assert approved_gateway.status_code == 200
        final = await _request(
            app,
            "POST",
            f"/a2a/approvals/{gateway_approval}/resume",
            token=DEVELOPMENT_CREDENTIAL,
            json=payload,
        )
        replay = await _request(
            app,
            "POST",
            f"/a2a/approvals/{gateway_approval}/resume",
            token=DEVELOPMENT_CREDENTIAL,
            json=payload,
        )
        return final, replay, gateway_approval

    final, replay, gateway_approval = asyncio.run(exercise())
    assert final.status_code == 200
    assert final.json()["execution_succeeded"] is True
    assert replay.status_code == 403
    assert len(flow.executor.executions) == 1
    assert (
        asyncio.run(flow.approval_workflow.get(gateway_approval)).status.value
        == "CONSUMED"
    )


def test_gateway_approval_rejection_and_tampered_delegations_do_not_execute(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    scenario = scenarios["scenario_c_hitl"]
    flow, _, app = _integrated_flow(
        scenario, test_now, opa_evaluator, gateway_opa
    )
    payload = _wire_payload(scenario, test_now)

    async def exercise():
        initial = await _request(
            app, "POST", "/a2a/execute",
            token=DEVELOPMENT_CREDENTIAL, json=payload
        )
        a2a_approval = initial.json()["approval_id"]
        await _request(
            app,
            "POST",
            f"/a2a/approvals/{a2a_approval}/decision",
            token=DEVELOPMENT_APPROVER_CREDENTIAL,
            json={"action": "APPROVE"},
        )
        pending = await _request(
            app,
            "POST",
            f"/a2a/approvals/{a2a_approval}/resume",
            token=DEVELOPMENT_CREDENTIAL,
            json=payload,
        )
        gateway_approval = pending.json()["approval_id"]
        rejected = await _request(
            app,
            "POST",
            f"/a2a/approvals/{gateway_approval}/decision",
            token=DEVELOPMENT_APPROVER_CREDENTIAL,
            json={"action": "DENY"},
        )
        resumed = await _request(
            app,
            "POST",
            f"/a2a/approvals/{gateway_approval}/resume",
            token=DEVELOPMENT_CREDENTIAL,
            json=payload,
        )
        tampered = dict(payload)
        tampered["scopes"] = ["soc:host:isolate", "soc:case:admin"]
        tampered_response = await _request(
            app,
            "POST",
            "/a2a/execute",
            token=DEVELOPMENT_CREDENTIAL,
            json=tampered,
        )
        argument_tampered = dict(payload)
        argument_tampered["arguments"] = {"host_id": "LM-A2A-HOST-999"}
        argument_response = await _request(
            app,
            "POST",
            "/a2a/execute",
            token=DEVELOPMENT_CREDENTIAL,
            json=argument_tampered,
        )
        target_tampered = dict(payload)
        target_tampered["target_agent_id"] = (
            "spiffe://runtime-shield/a2a-unauthorized-target"
        )
        target_response = await _request(
            app,
            "POST",
            "/a2a/execute",
            token=DEVELOPMENT_CREDENTIAL,
            json=target_tampered,
        )
        return (
            rejected,
            resumed,
            tampered_response,
            argument_response,
            target_response,
        )

    (
        rejected,
        resumed,
        tampered,
        argument_tampered,
        target_tampered,
    ) = asyncio.run(exercise())
    assert rejected.json()["approval_status"] == "DENIED"
    assert resumed.status_code == 403
    assert tampered.status_code == 403
    assert argument_tampered.status_code == 403
    assert argument_tampered.json()["reason_code"] == "invalid_delegation_schema"
    assert target_tampered.status_code == 403
    assert flow.executor.executions == []


def test_approval_expiry_and_expired_delegation_are_denied(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    scenario = scenarios["scenario_c_hitl"]
    current_time = [test_now]
    clock = lambda: current_time[0]
    flow, _, app = _integrated_flow(
        scenario,
        test_now,
        opa_evaluator,
        gateway_opa,
        clock=clock,
    )
    payload = _wire_payload(scenario, test_now)

    async def exercise():
        pending = await _request(
            app, "POST", "/a2a/execute",
            token=DEVELOPMENT_CREDENTIAL, json=payload
        )
        approval_id = pending.json()["approval_id"]
        current_time[0] = test_now + timedelta(minutes=3)
        record = await flow.approval_workflow.get(approval_id)
        expired_resume = await _request(
            app,
            "POST",
            f"/a2a/approvals/{approval_id}/resume",
            token=DEVELOPMENT_CREDENTIAL,
            json=payload,
        )
        expired_delegation = dict(payload)
        expired_delegation["issued_at"] = (
            test_now - timedelta(minutes=5)
        ).isoformat()
        expired_delegation["expires_at"] = (
            test_now - timedelta(minutes=1)
        ).isoformat()
        expired_request = await _request(
            app,
            "POST",
            "/a2a/execute",
            token=DEVELOPMENT_CREDENTIAL,
            json=expired_delegation,
        )
        return record, expired_resume, expired_request

    record, expired_resume, expired_request = asyncio.run(exercise())
    assert record.status.value == "EXPIRED"
    assert expired_resume.status_code == 403
    assert expired_request.status_code == 403
    assert flow.executor.executions == []


def test_unknown_gateway_tool_mapping_fails_closed(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    scenario = scenarios["scenario_a_allow"]
    flow, _, app = _integrated_flow(
        scenario,
        test_now,
        opa_evaluator,
        gateway_opa,
        gateway_tool_name="a2a.test.unmapped_tool",
    )
    response = asyncio.run(
        _request(
            app,
            "POST",
            "/a2a/execute",
            token=DEVELOPMENT_CREDENTIAL,
            json=_wire_payload(scenario, test_now),
        )
    )
    assert response.status_code == 403
    assert response.json()["reason_code"] == "gateway_policy_evaluation_failed"
    assert flow.executor.executions == []


def test_gateway_risk_escalation_after_approval_blocks_execution(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    scenario = scenarios["scenario_c_hitl"]
    flow, risk_engine, app = _integrated_flow(
        scenario, test_now, opa_evaluator, gateway_opa
    )
    payload = _wire_payload(scenario, test_now)

    async def exercise():
        initial = await _request(
            app, "POST", "/a2a/execute",
            token=DEVELOPMENT_CREDENTIAL, json=payload
        )
        a2a_approval = initial.json()["approval_id"]
        await _request(
            app,
            "POST",
            f"/a2a/approvals/{a2a_approval}/decision",
            token=DEVELOPMENT_APPROVER_CREDENTIAL,
            json={"action": "APPROVE"},
        )
        pending = await _request(
            app,
            "POST",
            f"/a2a/approvals/{a2a_approval}/resume",
            token=DEVELOPMENT_CREDENTIAL,
            json=payload,
        )
        gateway_approval = pending.json()["approval_id"]
        await _request(
            app,
            "POST",
            f"/a2a/approvals/{gateway_approval}/decision",
            token=DEVELOPMENT_APPROVER_CREDENTIAL,
            json={"action": "APPROVE"},
        )
        workload = (
            "spiffe://runtime-shield/workload/"
            + scenario["source_agent_id"].rsplit("/", 1)[-1]
        )
        with risk_engine.lock:
            risk_engine.agent_risk_scores[workload] = 200
        return await _request(
            app,
            "POST",
            f"/a2a/approvals/{gateway_approval}/resume",
            token=DEVELOPMENT_CREDENTIAL,
            json=payload,
        )

    response = asyncio.run(exercise())
    assert response.status_code == 403
    assert response.json()["decision"] == DecisionStatus.DENY.value
    assert flow.executor.executions == []


def test_gateway_and_risk_evaluation_failures_fail_closed(
    scenarios, test_now, opa_evaluator, gateway_opa, monkeypatch
):
    scenario = scenarios["scenario_a_allow"]
    flow, risk_engine, app = _integrated_flow(
        scenario, test_now, opa_evaluator, gateway_opa
    )

    def fail_policy(_):
        raise RuntimeError("offline OPA failure")

    monkeypatch.setattr(gateway_opa, "evaluate", fail_policy)
    policy_failure = asyncio.run(
        _request(
            app,
            "POST",
            "/a2a/execute",
            token=DEVELOPMENT_CREDENTIAL,
            json=_wire_payload(scenario, test_now),
        )
    )
    assert policy_failure.status_code == 403
    assert flow.executor.executions == []

    flow, risk_engine, app = _integrated_flow(
        scenario, test_now, opa_evaluator, gateway_opa
    )

    def fail_risk(**_):
        raise RuntimeError("risk engine unavailable")

    monkeypatch.setattr(risk_engine, "analyze", fail_risk)
    risk_failure = asyncio.run(
        _request(
            app,
            "POST",
            "/a2a/execute",
            token=DEVELOPMENT_CREDENTIAL,
            json=_wire_payload(scenario, test_now),
        )
    )
    assert risk_failure.status_code == 403
    assert flow.executor.executions == []


def test_concurrent_duplicate_requests_execute_at_most_once(
    scenarios, test_now, opa_evaluator, gateway_opa
):
    scenario = scenarios["scenario_a_allow"]
    flow, _, app = _integrated_flow(
        scenario, test_now, opa_evaluator, gateway_opa
    )
    payload = _wire_payload(scenario, test_now)

    async def exercise():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://a2a-gateway.test",
        ) as client:
            headers = {"Authorization": f"Bearer {DEVELOPMENT_CREDENTIAL}"}
            return await asyncio.gather(
                client.post("/a2a/execute", headers=headers, json=payload),
                client.post("/a2a/execute", headers=headers, json=payload),
            )

    responses = asyncio.run(exercise())
    assert sum(response.status_code == 200 for response in responses) == 1
    assert sum(response.status_code == 403 for response in responses) == 1
    assert len(flow.executor.executions) == 1
    assert {event.request_id for event in flow.enforcement_audit.events} == {
        event.request_id for event in flow.telemetry_sink.events
    }
    assert {event.trace_id for event in flow.enforcement_audit.events} == {
        event.trace_id for event in flow.telemetry_sink.events
    }
