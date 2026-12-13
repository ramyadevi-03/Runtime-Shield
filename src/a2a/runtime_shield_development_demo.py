"""Run three synthetic A2A-to-Gateway development scenarios without a server."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from collections.abc import Mapping
from typing import Any
from uuid import uuid4

from src.a2a.approval import ApprovalStatus
from src.a2a.decision import DecisionStatus
from src.a2a.development_flow import (
    DEVELOPMENT_CREDENTIAL,
    DEVELOPMENT_TRACE_ID,
    DevelopmentFlow,
    approve_pending,
    build_development_flow,
    build_synthetic_delegation,
)
from src.a2a.runtime_shield_gateway import (
    A2AContainerPolicyEvaluator,
    RuntimeShieldDockerOpaEvaluator,
)


_DEFAULT_OPA_CONTAINER = "runtime-shield-a2a-dev-opa-1"
_SCENARIO_PATH = (
    Path(__file__).resolve().parents[2]
    / "tests"
    / "a2a"
    / "fixtures"
    / "soc_scenarios.json"
)


async def _run_scenario(
    flow: DevelopmentFlow,
    scenario: Mapping[str, Any],
    now: datetime,
    *,
    request_id: str,
) -> dict[str, object]:
    delegation = build_synthetic_delegation(
        scenario,
        now,
        request_id=request_id,
        grant_id=str(uuid4()),
    )
    outcome = await flow.adapter.enforce(DEVELOPMENT_CREDENTIAL, delegation)
    return {
        "status": outcome.status.value,
        "reason_code": outcome.reason_code,
        "execution_attempted": outcome.execution_attempted,
        "execution_succeeded": outcome.execution_succeeded,
        "pending_approval": outcome.pending_approval,
        "approval_id": outcome.approval_id,
    }


async def _approve_and_resume(
    flow: DevelopmentFlow,
    scenario: Mapping[str, Any],
    now: datetime,
    *,
    request_id: str,
    approve_gateway: bool = True,
) -> tuple[dict[str, Any], str]:
    current_delegation = build_synthetic_delegation(
        scenario,
        now,
        request_id=request_id,
        grant_id=str(uuid4()),
    )
    first = await flow.adapter.enforce(
        DEVELOPMENT_CREDENTIAL, current_delegation
    )
    if first.status is not DecisionStatus.HITL_REQUIRED or not first.approval_id:
        raise RuntimeError("expected an A2A human-approval decision")
    await approve_pending(flow, first.approval_id, approve=True)

    gateway_pending = await flow.adapter.resume(
        DEVELOPMENT_CREDENTIAL,
        current_delegation,
        first.approval_id,
    )
    if (
        gateway_pending.status is not DecisionStatus.HITL_REQUIRED
        or not gateway_pending.approval_id
    ):
        raise RuntimeError("expected an independent Gateway approval")
    gateway_approval_id = gateway_pending.approval_id
    await approve_pending(
        flow,
        gateway_approval_id,
        approve=approve_gateway,
    )
    final = await flow.adapter.resume(
        DEVELOPMENT_CREDENTIAL,
        current_delegation,
        gateway_approval_id,
    )
    replay = await flow.adapter.resume(
        DEVELOPMENT_CREDENTIAL,
        current_delegation,
        gateway_approval_id,
    )
    result = {
        "a2a_approval": first.status.value,
        "gateway_approval": gateway_pending.status.value,
        "final": {
            "status": final.status.value,
            "reason_code": final.reason_code,
            "execution_attempted": final.execution_attempted,
            "execution_succeeded": final.execution_succeeded,
        },
        "replay": {
            "status": replay.status.value,
            "reason_code": replay.reason_code,
            "execution_attempted": replay.execution_attempted,
        },
        "executions": len(flow.executor.executions),
    }
    return result, gateway_approval_id


async def _run_demo(
    a2a_evaluator: A2AContainerPolicyEvaluator,
    gateway_opa: RuntimeShieldDockerOpaEvaluator,
) -> dict[str, object]:
    scenarios = json.loads(_SCENARIO_PATH.read_text(encoding="utf-8"))
    now = datetime.now(timezone.utc)
    scenario_a = scenarios["scenario_a_allow"]
    scenario_b = scenarios["scenario_b_deny"]
    scenario_c = scenarios["scenario_c_hitl"]

    flow_a = build_development_flow(
        scenario_a, now, a2a_evaluator, gateway_opa=gateway_opa
    )
    result_a = await _run_scenario(
        flow_a, scenario_a, now, request_id=str(uuid4())
    )
    if result_a["status"] != DecisionStatus.ALLOW.value:
        raise RuntimeError("Scenario A failed its combined-allow expectation")

    flow_b = build_development_flow(
        scenario_b, now, a2a_evaluator, gateway_opa=gateway_opa
    )
    result_b = await _run_scenario(
        flow_b, scenario_b, now, request_id=str(uuid4())
    )
    if result_b["status"] != DecisionStatus.DENY.value:
        raise RuntimeError("Scenario B failed its A2A-deny expectation")

    flow_c = build_development_flow(
        scenario_c, now, a2a_evaluator, gateway_opa=gateway_opa
    )
    result_c, gateway_approval_id = await _approve_and_resume(
        flow_c, scenario_c, now, request_id=str(uuid4())
    )
    if (
        result_c["final"]["status"] != DecisionStatus.ALLOW.value
        or result_c["replay"]["status"] == DecisionStatus.ALLOW.value
    ):
        raise RuntimeError("Scenario C approval or replay check failed")

    flow_c_denied = build_development_flow(
        scenario_c, now, a2a_evaluator, gateway_opa=gateway_opa
    )
    result_c_denied, _ = await _approve_and_resume(
        flow_c_denied,
        scenario_c,
        now,
        request_id=str(uuid4()),
        approve_gateway=False,
    )
    if (
        result_c_denied["final"]["status"] != DecisionStatus.DENY.value
        or result_c_denied["executions"] != 0
    ):
        raise RuntimeError("Scenario C approval rejection check failed")

    gateway_approval = await flow_c.approval_workflow.get(gateway_approval_id)
    return {
        "mode": "synthetic-development-only",
        "trace_id": DEVELOPMENT_TRACE_ID,
        "scenario_a": {
            "status": result_a["status"],
            "reason_code": result_a["reason_code"],
            "execution_succeeded": result_a["execution_succeeded"],
            "executions": len(flow_a.executor.executions),
        },
        "scenario_b": {
            "status": result_b["status"],
            "reason_code": result_b["reason_code"],
            "executions": len(flow_b.executor.executions),
        },
        "scenario_c_approved": result_c,
        "scenario_c_gateway_rejected": result_c_denied,
        "correlated_audit_events": len(flow_c.enforcement_audit.events),
        "correlated_telemetry_events": len(flow_c.telemetry_sink.events),
        "gateway_approval_consumed": (
            gateway_approval.status is ApprovalStatus.CONSUMED
        ),
    }


def main() -> None:
    container = os.environ.get("OPA_CONTAINER", _DEFAULT_OPA_CONTAINER)
    a2a_evaluator = A2AContainerPolicyEvaluator(container)
    with RuntimeShieldDockerOpaEvaluator() as gateway_opa:
        result = asyncio.run(_run_demo(a2a_evaluator, gateway_opa))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
