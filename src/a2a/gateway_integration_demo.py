"""Run the feature-gated Gateway integration in an in-process synthetic harness."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
from uuid import uuid4

import httpx

from src.a2a.development_flow import (
    DEVELOPMENT_APPROVER_CREDENTIAL,
    DEVELOPMENT_CREDENTIAL,
    build_development_flow,
)
from src.a2a.gateway_request_handler import (
    A2AGatewayPolicyRiskEvaluator,
    GatewayPolicyEngineAdapter,
    create_a2a_gateway_app,
)
from src.a2a.runtime_shield_gateway import (
    A2AContainerPolicyEvaluator,
    RuntimeShieldDockerOpaEvaluator,
)
from src.fraud_detection import FraudDetectionEngine
from src.gateway_enforcement import GatewayPolicyRiskPath
from src.gateway_route import GatewayToolCall, GatewayToolRequestHandler


_REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
_SCENARIO_FILE = (
    _REPOSITORY_ROOT / "tests" / "a2a" / "fixtures" / "soc_scenarios.json"
)


def _wire_payload(scenario: dict[str, object], now: datetime) -> dict[str, object]:
    return {
        "request_id": str(uuid4()),
        "grant_id": str(uuid4()),
        "initiating_user_id": scenario["user_id"],
        "source_agent_id": scenario["source_agent_id"],
        "target_agent_id": scenario["target_agent_id"],
        "action": scenario["action"],
        "resource": scenario["resource"],
        "scopes": scenario["scopes"],
        "audience": scenario["audience"],
        "issued_at": (now - timedelta(seconds=1)).isoformat(),
        "expires_at": (now + timedelta(minutes=2)).isoformat(),
    }


def _make_flow(scenario, now, a2a_opa, gateway_opa):
    engine = FraudDetectionEngine(start_decay_thread=False)
    path = GatewayPolicyRiskPath(
        GatewayPolicyEngineAdapter(gateway_opa), engine
    )
    evaluator = A2AGatewayPolicyRiskEvaluator(path)
    flow = build_development_flow(
        scenario,
        now,
        a2a_opa,
        gateway_evaluator=evaluator,
    )
    return flow, create_a2a_gateway_app(
        flow.adapter, flow.approval_workflow
    )


async def _run_demo() -> None:
    scenarios = json.loads(_SCENARIO_FILE.read_text(encoding="utf-8"))
    now = datetime.now(timezone.utc)
    previous_gate = os.environ.get("A2A_DEV_INTEGRATION_ENABLED")
    os.environ["A2A_DEV_INTEGRATION_ENABLED"] = "true"
    try:
        with RuntimeShieldDockerOpaEvaluator() as gateway_opa:
            a2a_opa = A2AContainerPolicyEvaluator()
            headers = {
                "Authorization": f"Bearer {DEVELOPMENT_CREDENTIAL}"
            }

            gateway_policy = GatewayPolicyEngineAdapter(gateway_opa)
            gateway_path = GatewayPolicyRiskPath(
                gateway_policy, FraudDetectionEngine(start_decay_thread=False)
            )
            gateway_handler = GatewayToolRequestHandler(
                gateway_path,
                tool_is_registered=lambda name: name == "read_file",
            )
            gateway_args = {
                "path": "secure-experiment-zone/synthetic.txt"
            }
            gateway_identity = (
                "spiffe://runtime-shield/workload/synthetic-gateway-demo"
            )
            gateway_call = GatewayToolCall(
                request_id=str(uuid4()),
                user_id="synthetic-gateway-demo-user",
                user_role="user",
                agent_id=gateway_identity,
                tool_name="read_file",
                tool_args=gateway_args,
                policy_input={
                    "user": {
                        "id": "synthetic-gateway-demo-user",
                        "sub": "synthetic-gateway-demo-user",
                        "role": "user",
                        "scopes": ["filesystem:read"],
                    },
                    "workload": {
                        "spiffe_id": gateway_identity,
                        "id": gateway_identity,
                    },
                    "agent": {"id": gateway_identity, "risk_score": 0},
                    "mcp": {
                        "server": "synthetic-filesystem",
                        "tool": "read_file",
                        "action": "call",
                    },
                    "resource": {"path": gateway_args["path"]},
                    "request": {
                        "contains_pii": False,
                        "prompt_injection_detected": False,
                        "original_args": gateway_args,
                    },
                },
                trace_id=str(uuid4()).replace("-", ""),
            )
            gateway_authorization = gateway_handler.authorize(gateway_call)
            gateway_executions = []

            async def execute_gateway_mock(call):
                if call.tool_name != "read_file":
                    raise ValueError("tool is outside the synthetic demo allowlist")
                gateway_executions.append(call.request_id)
                return True

            if gateway_authorization.status.value == "ALLOW":
                await execute_gateway_mock(gateway_call)
            print(
                "Normal Gateway request:",
                json.dumps(
                    {
                        "decision": gateway_authorization.status.value,
                        "reason_code": gateway_authorization.reason_code,
                        "tool_execution": (
                            "synthetic-mock"
                            if gateway_executions
                            else "not-attempted"
                        ),
                    },
                    sort_keys=True,
                ),
            )
            if not gateway_executions:
                raise RuntimeError("normal synthetic Gateway request was not allowed")

            investigation_flow, investigation_app = _make_flow(
                scenarios["scenario_a_allow"], now, a2a_opa, gateway_opa
            )
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=investigation_app),
                base_url="http://a2a-gateway.test",
            ) as client:
                investigation = await client.post(
                    "/a2a/execute",
                    headers=headers,
                    json=_wire_payload(scenarios["scenario_a_allow"], now),
                )
            print(
                "Authorized A2A request:",
                json.dumps(
                    {
                        "http_status": investigation.status_code,
                        **investigation.json(),
                    },
                    sort_keys=True,
                ),
            )
            if investigation.status_code != 200:
                raise RuntimeError("synthetic investigation flow was not allowed")
            if not investigation_flow.executor.executions:
                raise RuntimeError("synthetic Gateway boundary did not execute")

            denied_flow, denied_app = _make_flow(
                scenarios["scenario_b_deny"], now, a2a_opa, gateway_opa
            )
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=denied_app),
                base_url="http://a2a-gateway.test",
            ) as client:
                denied = await client.post(
                    "/a2a/execute",
                    headers=headers,
                    json=_wire_payload(scenarios["scenario_b_deny"], now),
                )
            print(
                "Unauthorized A2A request:",
                json.dumps(
                    {"http_status": denied.status_code, **denied.json()},
                    sort_keys=True,
                ),
            )
            if denied.status_code != 403 or denied_flow.executor.executions:
                raise RuntimeError("synthetic CTI denial did not hold")

            dfir_flow, dfir_app = _make_flow(
                scenarios["scenario_c_hitl"], now, a2a_opa, gateway_opa
            )
            dfir_payload = _wire_payload(scenarios["scenario_c_hitl"], now)
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=dfir_app),
                base_url="http://a2a-gateway.test",
            ) as client:
                initial = await client.post(
                    "/a2a/execute", headers=headers, json=dfir_payload
                )
                a2a_approval = initial.json()["approval_id"]
                if initial.status_code != 202 or not a2a_approval:
                    raise RuntimeError("A2A approval was not independently required")
                a2a_decision = await client.post(
                    f"/a2a/approvals/{a2a_approval}/decision",
                    headers={
                        "Authorization": (
                            f"Bearer {DEVELOPMENT_APPROVER_CREDENTIAL}"
                        )
                    },
                    json={"action": "APPROVE"},
                )
                if a2a_decision.status_code != 200:
                    raise RuntimeError("synthetic A2A approval was not accepted")
                gateway_pending = await client.post(
                    f"/a2a/approvals/{a2a_approval}/resume",
                    headers=headers,
                    json=dfir_payload,
                )
                if gateway_pending.status_code != 202:
                    raise RuntimeError("independent Gateway approval was not required")
                gateway_approval = gateway_pending.json()["approval_id"]
                if not gateway_approval or gateway_approval == a2a_approval:
                    raise RuntimeError("A2A and Gateway approvals were not independent")
                gateway_decision = await client.post(
                    f"/a2a/approvals/{gateway_approval}/decision",
                    headers={
                        "Authorization": (
                            f"Bearer {DEVELOPMENT_APPROVER_CREDENTIAL}"
                        )
                    },
                    json={"action": "APPROVE"},
                )
                if gateway_decision.status_code != 200:
                    raise RuntimeError("synthetic Gateway approval was not accepted")
                completed = await client.post(
                    f"/a2a/approvals/{gateway_approval}/resume",
                    headers=headers,
                    json=dfir_payload,
                )
            print(
                "DFIR after independent approvals:",
                json.dumps(
                    {
                        "http_status": completed.status_code,
                        "a2a_approval_status": a2a_decision.json().get(
                            "approval_status"
                        ),
                        "gateway_approval_status": gateway_decision.json().get(
                            "approval_status"
                        ),
                        "independent_approvals": (
                            a2a_approval != gateway_approval
                        ),
                        **completed.json(),
                    },
                    sort_keys=True,
                ),
            )
            if completed.status_code != 200 or len(dfir_flow.executor.executions) != 1:
                raise RuntimeError("synthetic DFIR approval flow did not complete")

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=dfir_app),
                base_url="http://a2a-gateway.test",
            ) as client:
                replay = await client.post(
                    f"/a2a/approvals/{gateway_approval}/resume",
                    headers=headers,
                    json=dfir_payload,
                )
            print(
                "Approval replay:",
                json.dumps(
                    {
                        "http_status": replay.status_code,
                        **replay.json(),
                    },
                    sort_keys=True,
                ),
            )
            if replay.status_code != 403 or len(dfir_flow.executor.executions) != 1:
                raise RuntimeError("approval replay was not denied")
    finally:
        if previous_gate is None:
            os.environ.pop("A2A_DEV_INTEGRATION_ENABLED", None)
        else:
            os.environ["A2A_DEV_INTEGRATION_ENABLED"] = previous_gate


def main() -> None:
    asyncio.run(_run_demo())


if __name__ == "__main__":
    main()
