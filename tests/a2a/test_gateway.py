from __future__ import annotations

from datetime import datetime, timedelta
import json

import pytest
from fastapi.testclient import TestClient

from src.a2a.audit import InMemoryAuditSink
from src.a2a.authorization import A2AAuthorizer
from src.a2a.decision import DecisionStatus
from src.a2a.delegation import DelegationRequest
from src.a2a.identity import AuthenticatedCaller, FixtureAuthenticator
from src.a2a.policy import PolicyEvaluationError
from src.a2a.test_gateway import create_test_app

from .conftest import make_request


TEST_TOKEN = "test-fixture-token"


class FixedClock:
    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


class FailingEvaluator:
    def evaluate(self, policy_input):
        raise PolicyEvaluationError("injected policy failure")


def build_client(scenario, now, evaluator) -> TestClient:
    caller = AuthenticatedCaller(
        user_id=scenario["user_id"],
        agent_id=scenario["source_agent_id"],
        scopes=frozenset(scenario["caller_scopes"]),
        audiences=frozenset({scenario["audience"]}),
        expires_at=now + timedelta(hours=1),
        workload_id=(
            "spiffe://runtime-shield/workload/"
            + scenario["source_agent_id"].rsplit("/", 1)[-1]
        ),
    )
    authorizer = A2AAuthorizer(
        FixtureAuthenticator({TEST_TOKEN: caller}),
        evaluator,
        InMemoryAuditSink(),
        clock=FixedClock(now),
    )
    return TestClient(create_test_app(authorizer))


def wire_request(scenario, now, **overrides):
    payload = make_request(scenario, now, **overrides)
    return DelegationRequest.model_validate(payload).model_dump(mode="json")


@pytest.fixture
def authorization_header():
    return {"Authorization": f"Bearer {TEST_TOKEN}"}


def test_http_gateway_allows_investigation_case_summary(
    scenarios, test_now, opa_evaluator, authorization_header
):
    scenario = scenarios["scenario_a_allow"]
    client = build_client(scenario, test_now, opa_evaluator)

    response = client.post(
        "/api/a2a/evaluate",
        headers=authorization_header,
        json=wire_request(scenario, test_now),
    )

    assert response.status_code == 200
    result = response.json()
    assert result["decision"] == DecisionStatus.ALLOW.value
    assert result["can_execute"] is True
    assert result["calling_agent_identity"] == scenario["source_agent_id"]
    assert result["target_agent"] == scenario["target_agent_id"]
    assert result["action"] == scenario["action"]
    assert result["resource"] == scenario["resource"]
    assert result["request_id"] == "4fe7bf27-4803-4f3d-b893-2970f3769291"


def test_http_gateway_denies_cti_privileged_operation(
    scenarios, test_now, opa_evaluator, authorization_header
):
    scenario = scenarios["scenario_b_deny"]
    client = build_client(scenario, test_now, opa_evaluator)

    response = client.post(
        "/api/a2a/evaluate",
        headers=authorization_header,
        json=wire_request(scenario, test_now),
    )

    assert response.status_code == 403
    assert response.json()["decision"] == DecisionStatus.DENY.value
    assert response.json()["can_execute"] is False
    assert response.json()["calling_agent_identity"] == scenario["source_agent_id"]


def test_http_gateway_holds_sensitive_action_without_execution(
    scenarios, test_now, opa_evaluator, authorization_header
):
    scenario = scenarios["scenario_c_hitl"]
    client = build_client(scenario, test_now, opa_evaluator)

    response = client.post(
        "/api/a2a/evaluate",
        headers=authorization_header,
        json=wire_request(scenario, test_now),
    )

    assert response.status_code == 202
    assert response.json()["decision"] == DecisionStatus.HITL_REQUIRED.value
    assert response.json()["requires_hitl"] is True
    assert response.json()["can_execute"] is False


def test_http_gateway_rejects_missing_authentication(scenarios, test_now, opa_evaluator):
    scenario = scenarios["scenario_a_allow"]
    client = build_client(scenario, test_now, opa_evaluator)

    response = client.post(
        "/api/a2a/evaluate",
        json=wire_request(scenario, test_now),
    )

    assert response.status_code == 401
    assert response.json()["decision"] == DecisionStatus.DENY.value
    assert response.json()["policy_reason"] == "authentication_failed"
    assert response.json()["calling_agent_identity"] is None


def test_http_gateway_rejects_expired_delegation(
    scenarios, test_now, opa_evaluator, authorization_header
):
    scenario = scenarios["scenario_a_allow"]
    client = build_client(scenario, test_now, opa_evaluator)
    payload = wire_request(
        scenario,
        test_now,
        issued_at=test_now - timedelta(minutes=3),
        expires_at=test_now - timedelta(seconds=1),
    )

    response = client.post(
        "/api/a2a/evaluate", headers=authorization_header, json=payload
    )

    assert response.status_code == 403
    assert response.json()["policy_reason"] == "delegation_expired_or_not_yet_valid"
    assert response.json()["can_execute"] is False


def test_http_gateway_rejects_invalid_delegation_schema(
    scenarios, test_now, opa_evaluator, authorization_header
):
    scenario = scenarios["scenario_a_allow"]
    client = build_client(scenario, test_now, opa_evaluator)
    payload = wire_request(scenario, test_now)
    payload["self_declared_agent"] = scenario["source_agent_id"]

    response = client.post(
        "/api/a2a/evaluate", headers=authorization_header, json=payload
    )

    assert response.status_code == 403
    assert response.json()["policy_reason"] == "invalid_delegation_schema"
    assert response.json()["can_execute"] is False


def test_http_gateway_uses_authenticated_identity_not_json_claim(
    scenarios, test_now, opa_evaluator, authorization_header
):
    scenario = scenarios["scenario_a_allow"]
    client = build_client(scenario, test_now, opa_evaluator)
    payload = wire_request(
        scenario,
        test_now,
        source_agent_id="spiffe://runtime-shield/a2a-cti-agent",
    )

    response = client.post(
        "/api/a2a/evaluate", headers=authorization_header, json=payload
    )

    assert response.status_code == 403
    assert response.json()["policy_reason"] == "source_agent_mismatch"
    assert response.json()["calling_agent_identity"] == scenario["source_agent_id"]


def test_http_gateway_rejects_replayed_delegation(
    scenarios, test_now, opa_evaluator, authorization_header
):
    scenario = scenarios["scenario_a_allow"]
    client = build_client(scenario, test_now, opa_evaluator)
    payload = wire_request(scenario, test_now)

    first = client.post(
        "/api/a2a/evaluate", headers=authorization_header, json=payload
    )
    replay = client.post(
        "/api/a2a/evaluate", headers=authorization_header, json=payload
    )

    assert first.status_code == 200
    assert replay.status_code == 403
    assert replay.json()["policy_reason"] == "replay_detected"
    assert replay.json()["can_execute"] is False


@pytest.mark.parametrize(
    ("override", "expected_reason"),
    [
        ({"audience": "other-service"}, "audience_mismatch"),
        (
            {"target_agent_id": "spiffe://runtime-shield/a2a-unknown-agent"},
            "no_matching_delegation",
        ),
    ],
)
def test_http_gateway_rejects_wrong_audience_or_target(
    scenarios,
    test_now,
    opa_evaluator,
    authorization_header,
    override,
    expected_reason,
):
    scenario = scenarios["scenario_a_allow"]
    client = build_client(scenario, test_now, opa_evaluator)

    response = client.post(
        "/api/a2a/evaluate",
        headers=authorization_header,
        json=wire_request(scenario, test_now, **override),
    )

    assert response.status_code == 403
    assert response.json()["policy_reason"] == expected_reason


def test_http_gateway_fails_closed_when_policy_evaluation_errors(
    scenarios, test_now, authorization_header
):
    scenario = scenarios["scenario_a_allow"]
    client = build_client(scenario, test_now, FailingEvaluator())

    response = client.post(
        "/api/a2a/evaluate",
        headers=authorization_header,
        json=wire_request(scenario, test_now),
    )

    assert response.status_code == 503
    assert response.json()["decision"] == DecisionStatus.DENY.value
    assert response.json()["policy_reason"] == "policy_evaluation_failed"
    assert response.json()["can_execute"] is False


def test_http_response_does_not_expose_credentials_or_case_content(
    scenarios, test_now, opa_evaluator, authorization_header
):
    scenario = scenarios["scenario_a_allow"]
    client = build_client(scenario, test_now, opa_evaluator)

    response = client.post(
        "/api/a2a/evaluate",
        headers=authorization_header,
        json=wire_request(scenario, test_now),
    )
    serialized = json.dumps(response.json())

    assert response.status_code == 200
    assert TEST_TOKEN not in serialized
    assert scenarios["synthetic_case_record"]["summary"] not in serialized
    assert scenarios["synthetic_case_record"]["indicator"] not in serialized
    assert "grant_id" not in response.json()
