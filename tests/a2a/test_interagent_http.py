from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import socket
import threading
import time
from typing import Any
from uuid import uuid4

import httpx
import pytest
import uvicorn

from src.a2a.decision import DecisionStatus
from src.a2a.development_flow import build_synthetic_delegation
from src.a2a.interagent import (
    create_agent_a_app,
    create_agent_b_runtime,
    load_soc_scenarios,
)
from src.a2a.interagent_identity import (
    Ed25519AgentAuthenticator,
    generate_agent_credentials,
)
from src.a2a.policy import PolicyResult


_AUDIENCE = "runtime-shield-a2a"
_TRACE_ID = "c1a54d426f7745859bf2dfebdb2c5aac"


class SyntheticA2APolicy:
    def __init__(self, delay_seconds: float = 0.0) -> None:
        self.delay_seconds = delay_seconds
        self.calls = 0

    def evaluate(self, policy_input):
        self.calls += 1
        if self.delay_seconds:
            time.sleep(self.delay_seconds)
        delegation = policy_input["delegation"]
        if delegation["source_agent_id"].endswith("a2a-cti-agent"):
            return PolicyResult(
                DecisionStatus.DENY, "no_matching_delegation", "synthetic-a2a"
            )
        if delegation["action"] == "soc.host.isolate":
            if policy_input.get("trusted_approval", {}).get("verified") is True:
                return PolicyResult(
                    DecisionStatus.ALLOW, "approval_verified", "synthetic-a2a"
                )
            return PolicyResult(
                DecisionStatus.HITL_REQUIRED,
                "human_approval_required",
                "synthetic-a2a",
            )
        return PolicyResult(
            DecisionStatus.ALLOW, "delegation_allowed", "synthetic-a2a"
        )


class SyntheticGatewayPolicy:
    backend = "synthetic-gateway-http-test"

    def evaluate(self, policy_input):
        tool_name = policy_input["mcp"]["tool"]
        allowed_tool = tool_name in {
            "a2a.test.case_summary",
            "a2a.test.host_isolation_simulation",
        }
        return {
            "allow": allowed_tool,
            "reason": "Synthetic Gateway policy result.",
            "risk_delta": (
                10 if tool_name == "a2a.test.host_isolation_simulation" else 0
            ),
            "redact_output": False,
            "quarantine": False,
            "rule_id": "synthetic-gateway-http",
            "policy_backend": self.backend,
        }


class RunningUvicorn:
    def __init__(self, app) -> None:
        self.app = app
        self.server = None
        self.thread = None
        self.port = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            self.port = listener.getsockname()[1]
        self.server = uvicorn.Server(
            uvicorn.Config(
                self.app,
                host="127.0.0.1",
                port=self.port,
                log_level="critical",
                access_log=False,
            )
        )
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not self.server.started:
            if not self.thread.is_alive():
                raise RuntimeError("local test service exited during startup")
            time.sleep(0.01)
        if not self.server.started:
            raise TimeoutError("local test service did not start")
        return self

    def __exit__(self, *_: object) -> None:
        if self.server is not None:
            self.server.should_exit = True
        if self.thread is not None:
            self.thread.join(timeout=5)
            if self.thread.is_alive():
                raise RuntimeError("local test service did not stop")


@contextmanager
def _running_agents(
    *,
    a2a_evaluator: SyntheticA2APolicy | None = None,
    agent_a_timeout: float = 5.0,
):
    scenarios = load_soc_scenarios()
    signers = {}
    trusted_keys = {}
    for name in (
        "scenario_a_allow",
        "scenario_b_deny",
        "scenario_c_hitl",
    ):
        agent_id = scenarios[name]["source_agent_id"]
        if agent_id in signers:
            continue
        signer, (key_id, public_key) = generate_agent_credentials(agent_id)
        signers[agent_id] = signer
        trusted_keys[key_id] = (agent_id, public_key)

    authenticator = Ed25519AgentAuthenticator(
        trusted_keys, expected_audience=_AUDIENCE
    )
    receiver = create_agent_b_runtime(
        a2a_evaluator=a2a_evaluator or SyntheticA2APolicy(),
        gateway_opa=SyntheticGatewayPolicy(),
        caller_authenticator=authenticator,
        enabled=True,
    )
    with RunningUvicorn(receiver.app) as agent_b:
        requester = create_agent_a_app(
            agent_b_url=agent_b.base_url,
            signers=signers,
            timeout_seconds=agent_a_timeout,
        )
        with RunningUvicorn(requester) as agent_a:
            yield scenarios, signers, receiver, agent_a, agent_b


def _wire_payload(
    scenario: dict[str, Any], now: datetime | None = None
) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    payload = build_synthetic_delegation(
        scenario,
        now,
        request_id=str(uuid4()),
        grant_id=str(uuid4()),
    )
    payload["issued_at"] = payload["issued_at"].isoformat()
    payload["expires_at"] = payload["expires_at"].isoformat()
    return payload


def _signed_headers(
    signer,
    scenario,
    payload: dict[str, Any],
    now: datetime | None = None,
) -> dict[str, str]:
    issued_at = now or datetime.now(timezone.utc)
    return {
        "Authorization": "Bearer "
        + signer.issue(
            user_id=scenario["user_id"],
            scopes=scenario["caller_scopes"],
            audience=scenario["audience"],
            now=issued_at,
        ),
        "X-Trace-ID": _TRACE_ID,
        "X-A2A-Request-Signature": signer.sign_request(payload, _TRACE_ID),
    }


def test_independent_agents_exchange_real_http_allow_deny_and_hitl():
    with _running_agents() as (scenarios, _, receiver, agent_a, _):
        allowed = httpx.post(
            agent_a.base_url + "/demo/scenario_a_allow", timeout=5
        )
        assert allowed.status_code == 200
        assert allowed.json()["agent_b_result"]["decision"] == "ALLOW"
        assert allowed.json()["agent_b_result"]["execution_succeeded"] is True
        allow_request_id = allowed.json()["request"]["request_id"]
        allow_trace_id = allowed.json()["trace_id"]
        allow_events = [
            event
            for event in receiver.flow.enforcement_audit.events
            if event.request_id == allow_request_id
        ]
        assert allow_events
        assert {event.trace_id for event in allow_events} == {allow_trace_id}
        assert len(receiver.flow.executor.executions) == 1

        denied = httpx.post(
            agent_a.base_url + "/demo/scenario_b_deny", timeout=5
        )
        assert denied.status_code == 403
        assert denied.json()["agent_b_result"]["decision"] == "DENY"
        assert denied.json()["agent_b_result"]["execution_attempted"] is False
        assert len(receiver.flow.executor.executions) == 1

        sensitive = httpx.post(
            agent_a.base_url + "/demo/scenario_c_hitl", timeout=5
        )
        sensitive_result = sensitive.json()
        assert sensitive.status_code == 200
        assert sensitive_result["agent_b_result"]["decision"] == "ALLOW"
        assert sensitive_result["agent_b_result"]["execution_succeeded"] is True
        assert len(
            [
                exchange
                for exchange in sensitive_result["exchanges"]
                if exchange["stage"] == "approval"
            ]
        ) == 2
        assert sensitive_result["approval_replay"]["decision"] == "DENY"
        assert sensitive_result["approval_replay"]["execution_attempted"] is False
        assert len(receiver.flow.executor.executions) == 2
        assert sensitive_result["credentials_redacted"] is True

        request_id = sensitive_result["request"]["request_id"]
        trace_id = sensitive_result["trace_id"]
        audit_events = [
            event
            for event in receiver.flow.enforcement_audit.events
            if event.request_id == request_id
        ]
        telemetry_events = [
            event
            for event in receiver.flow.telemetry_sink.events
            if event.request_id == request_id
        ]
        assert audit_events and telemetry_events
        assert {event.trace_id for event in audit_events} == {trace_id}
        assert {event.trace_id for event in telemetry_events} == {trace_id}
        assert all(
            "synthetic-dfir-user" not in repr(event.to_dict())
            and scenarios["scenario_c_hitl"]["resource"] not in repr(event.to_dict())
            for event in receiver.flow.authorization_audit.events
        )
        assert "Authorization" not in repr(sensitive_result)
        assert "Bearer " not in repr(sensitive_result)


def test_bad_signature_expired_credentials_and_invalid_trace_are_rejected():
    with _running_agents() as (scenarios, signers, receiver, _, agent_b):
        scenario = scenarios["scenario_a_allow"]
        payload = _wire_payload(scenario)
        valid_headers = _signed_headers(
            signers[scenario["source_agent_id"]], scenario, payload
        )
        valid_token = valid_headers["Authorization"].split(" ", 1)[1]
        parts = valid_token.split(".")
        parts[2] = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
        invalid_signature = ".".join(parts)
        response = httpx.post(
            agent_b.base_url + "/a2a/execute",
            headers={
                "Authorization": f"Bearer {invalid_signature}",
                "X-Trace-ID": _TRACE_ID,
            },
            json=payload,
        )
        assert response.status_code == 401
        assert response.json()["reason_code"] == "authentication_failed"

        signer = signers[scenario["source_agent_id"]]
        expired_now = datetime.now(timezone.utc) - timedelta(minutes=2)
        expired_payload = _wire_payload(scenario)
        expired_headers = {
            "Authorization": "Bearer "
            + signer.issue(
                user_id=scenario["user_id"],
                scopes=scenario["caller_scopes"],
                audience=scenario["audience"],
                now=expired_now,
                lifetime=timedelta(minutes=1),
            ),
            "X-Trace-ID": _TRACE_ID,
            "X-A2A-Request-Signature": signers[
                scenario["source_agent_id"]
            ].sign_request(expired_payload, _TRACE_ID),
        }
        expired = httpx.post(
            agent_b.base_url + "/a2a/execute",
            headers=expired_headers,
            json=expired_payload,
        )
        assert expired.status_code == 401

        wrong_audience_token = signer.issue(
            user_id=scenario["user_id"],
            scopes=scenario["caller_scopes"],
            audience="runtime-shield-untrusted-audience",
        )
        wrong_audience = httpx.post(
            agent_b.base_url + "/a2a/execute",
            headers={
                "Authorization": f"Bearer {wrong_audience_token}",
                "X-Trace-ID": _TRACE_ID,
                "X-A2A-Request-Signature": signer.sign_request(
                    payload, _TRACE_ID
                ),
            },
            json=payload,
        )
        assert wrong_audience.status_code == 401

        untrusted_signer, _ = generate_agent_credentials(
            "spiffe://runtime-shield/a2a-untrusted-agent"
        )
        untrusted_token = untrusted_signer.issue(
            user_id=scenario["user_id"],
            scopes=scenario["caller_scopes"],
            audience=scenario["audience"],
        )
        untrusted = httpx.post(
            agent_b.base_url + "/a2a/execute",
            headers={
                "Authorization": f"Bearer {untrusted_token}",
                "X-Trace-ID": _TRACE_ID,
                "X-A2A-Request-Signature": untrusted_signer.sign_request(
                    payload, _TRACE_ID
                ),
            },
            json=payload,
        )
        assert untrusted.status_code == 401

        invalid_trace = httpx.post(
            agent_b.base_url + "/a2a/execute",
            headers={"Authorization": expired_headers["Authorization"]},
            json=_wire_payload(scenario),
        )
        assert invalid_trace.status_code == 400
        assert invalid_trace.json()["reason_code"] == "trace_context_invalid"

        invalid_identity_payload = _wire_payload(scenario)
        invalid_identity_payload["source_agent_id"] = "not-a-spiffe-identity"
        invalid_identity = httpx.post(
            agent_b.base_url + "/a2a/execute",
            headers={
                "Authorization": valid_headers["Authorization"],
                "X-Trace-ID": _TRACE_ID,
                "X-A2A-Request-Signature": signer.sign_request(
                    invalid_identity_payload, _TRACE_ID
                ),
            },
            json=invalid_identity_payload,
        )
        assert invalid_identity.status_code == 403
        assert receiver.flow.executor.executions == []


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("source_agent_id", "spiffe://runtime-shield/a2a-untrusted-agent"),
        ("audience", "runtime-shield-other"),
        ("scopes", ["soc:case:read", "soc:admin"]),
    ],
)
def test_signed_caller_cannot_tamper_with_delegation(field, value):
    with _running_agents() as (scenarios, signers, receiver, _, agent_b):
        scenario = scenarios["scenario_a_allow"]
        original_payload = _wire_payload(scenario)
        payload = dict(original_payload)
        payload[field] = value
        response = httpx.post(
            agent_b.base_url + "/a2a/execute",
            headers=_signed_headers(
                signers[scenario["source_agent_id"]],
                scenario,
                original_payload,
            ),
            json=payload,
        )
        assert response.status_code == 403
        assert response.json()["reason_code"] == "request_signature_invalid"
        assert receiver.flow.executor.executions == []


def test_replayed_delegation_is_denied_by_agent_b_over_http():
    with _running_agents() as (scenarios, signers, receiver, _, agent_b):
        scenario = scenarios["scenario_a_allow"]
        payload = _wire_payload(scenario)
        headers = _signed_headers(
            signers[scenario["source_agent_id"]], scenario, payload
        )
        first = httpx.post(
            agent_b.base_url + "/a2a/execute", headers=headers, json=payload
        )
        replay = httpx.post(
            agent_b.base_url + "/a2a/execute", headers=headers, json=payload
        )
        assert first.status_code == 200
        assert replay.status_code == 403
        assert replay.json()["reason_code"] == "replay_detected"
        assert len(receiver.flow.executor.executions) == 1


def test_agent_a_timeout_is_reported_as_unknown_without_retry():
    slow_policy = SyntheticA2APolicy(delay_seconds=0.25)
    with _running_agents(
        a2a_evaluator=slow_policy,
        agent_a_timeout=0.05,
    ) as (scenarios, _, receiver, agent_a, _):
        response = httpx.post(
            agent_a.base_url + "/demo/scenario_a_allow", timeout=3
        )
        assert response.status_code == 504
        assert response.json()["decision"] == "UNKNOWN"
        assert response.json()["execution_outcome"] == "unknown"
        assert response.json()["retry_performed"] is False
        time.sleep(0.35)
        assert slow_policy.calls == 1
        assert len(receiver.flow.executor.executions) == 1
