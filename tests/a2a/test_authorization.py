from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from uuid import uuid4

import pytest
from pydantic import ValidationError

from src.a2a.audit import InMemoryAuditSink
from src.a2a.authorization import A2AAuthorizer
from src.a2a.decision import DecisionStatus
from src.a2a.delegation import DelegationRequest
from src.a2a.identity import (
    AuthenticatedCaller,
    FixtureAuthenticator,
    is_valid_agent_identity,
)
from src.a2a.policy import PolicyEvaluationError, PolicyResult

from .conftest import make_request


class FixedClock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


class FailingEvaluator:
    def evaluate(self, policy_input):
        raise PolicyEvaluationError("OPA unavailable")


class InvalidResultEvaluator:
    def evaluate(self, policy_input):
        return {"status": "ALLOW"}


class AllowEvaluator:
    def evaluate(self, policy_input):
        return PolicyResult(
            DecisionStatus.ALLOW,
            "test_allow",
            "test-policy",
        )


class FailingAuditSink:
    def record(self, event):
        raise OSError("audit unavailable")


def caller_from_scenario(scenario, now):
    return AuthenticatedCaller(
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


def make_authorizer(scenario, now, evaluator, sink=None):
    caller = caller_from_scenario(scenario, now)
    return A2AAuthorizer(
        FixtureAuthenticator({"test-fixture-token": caller}),
        evaluator,
        sink or InMemoryAuditSink(),
        clock=FixedClock(now),
    )


def test_fixture_authentication_rejects_unknown_credentials(scenarios, test_now):
    scenario = scenarios["scenario_a_allow"]
    authorizer = make_authorizer(scenario, test_now, FailingEvaluator())
    decision = authorizer.authorize(
        "caller-supplied-agent-name-is-not-authentication",
        make_request(scenario, test_now),
    )
    assert decision.status is DecisionStatus.DENY
    assert decision.reason_code == "authentication_failed"


def test_expired_authenticated_caller_is_rejected(scenarios, test_now):
    scenario = scenarios["scenario_a_allow"]
    caller = AuthenticatedCaller(
        user_id=scenario["user_id"],
        agent_id=scenario["source_agent_id"],
        scopes=frozenset(scenario["caller_scopes"]),
        audiences=frozenset({scenario["audience"]}),
        expires_at=test_now - timedelta(seconds=1),
        workload_id=(
            "spiffe://runtime-shield/workload/"
            + scenario["source_agent_id"].rsplit("/", 1)[-1]
        ),
    )
    sink = InMemoryAuditSink()
    authorizer = A2AAuthorizer(
        FixtureAuthenticator({"expired-fixture-token": caller}),
        FailingEvaluator(),
        sink,
        clock=FixedClock(test_now),
    )
    decision = authorizer.authorize(
        "expired-fixture-token", make_request(scenario, test_now)
    )
    assert decision.status is DecisionStatus.DENY
    assert decision.reason_code == "authentication_failed"


def test_invalid_agent_identity_is_rejected_by_trusted_context():
    assert not is_valid_agent_identity("agent-from-request")
    with pytest.raises(ValueError):
        AuthenticatedCaller(
            user_id="synthetic-user",
            agent_id="agent-from-request",
            scopes=frozenset(),
            audiences=frozenset(),
            expires_at=datetime.now(timezone.utc),
        )


def test_invalid_workload_identity_is_rejected_by_trusted_context():
    with pytest.raises(ValueError):
        AuthenticatedCaller(
            user_id="synthetic-user",
            agent_id="spiffe://runtime-shield/a2a-investigation-agent",
            scopes=frozenset(),
            audiences=frozenset(),
            expires_at=datetime.now(timezone.utc),
            workload_id="workload-from-request",
        )


def test_scenario_a_authorized_case_summary_is_allowed(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    authorizer = make_authorizer(scenario, test_now, opa_evaluator)
    decision = authorizer.authorize(
        "test-fixture-token", make_request(scenario, test_now)
    )
    assert decision.status is DecisionStatus.ALLOW
    assert decision.can_execute is True
    assert decision.requires_hitl is False


def test_missing_workload_identity_is_default_denied(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    caller = replace(caller_from_scenario(scenario, test_now), workload_id=None)
    authorizer = A2AAuthorizer(
        FixtureAuthenticator({"test-fixture-token": caller}),
        opa_evaluator,
        InMemoryAuditSink(),
        clock=FixedClock(test_now),
    )

    decision = authorizer.authorize(
        "test-fixture-token", make_request(scenario, test_now)
    )

    assert decision.status is DecisionStatus.DENY
    assert decision.reason_code == "no_matching_delegation"


def test_request_cannot_supply_trusted_workload_identity(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    authorizer = make_authorizer(scenario, test_now, opa_evaluator)
    payload = make_request(scenario, test_now)
    payload["workload_id"] = (
        "spiffe://runtime-shield/workload/a2a-investigation-agent"
    )

    decision = authorizer.authorize("test-fixture-token", payload)

    assert decision.status is DecisionStatus.DENY
    assert decision.reason_code == "invalid_delegation_schema"


def test_scenario_b_cti_privileged_operation_is_denied(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_b_deny"]
    authorizer = make_authorizer(scenario, test_now, opa_evaluator)
    decision = authorizer.authorize(
        "test-fixture-token", make_request(scenario, test_now)
    )
    assert decision.status is DecisionStatus.DENY
    assert decision.can_execute is False


def test_scenario_c_sensitive_host_isolation_requires_hitl(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_c_hitl"]
    authorizer = make_authorizer(scenario, test_now, opa_evaluator)
    decision = authorizer.authorize(
        "test-fixture-token", make_request(scenario, test_now)
    )
    assert decision.status is DecisionStatus.HITL_REQUIRED
    assert decision.requires_hitl is True
    assert decision.can_execute is False


def test_wrong_delegated_scope_is_denied_before_policy(scenarios, test_now):
    scenario = scenarios["scenario_a_allow"]
    authorizer = make_authorizer(scenario, test_now, FailingEvaluator())
    request = make_request(
        scenario, test_now, scopes=["soc:case:write"]
    )
    decision = authorizer.authorize("test-fixture-token", request)
    assert decision.status is DecisionStatus.DENY
    assert decision.reason_code == "scope_not_granted"


@pytest.mark.parametrize(
    ("override", "expected_reason"),
    [
        ({"audience": "other-service"}, "audience_mismatch"),
        ({"initiating_user_id": "another-user"}, "initiating_user_mismatch"),
        (
            {"source_agent_id": "spiffe://runtime-shield/a2a-cti-agent"},
            "source_agent_mismatch",
        ),
    ],
)
def test_inconsistent_user_agent_target_or_audience_is_denied(
    scenarios, test_now, override, expected_reason
):
    scenario = scenarios["scenario_a_allow"]
    authorizer = make_authorizer(scenario, test_now, FailingEvaluator())
    decision = authorizer.authorize(
        "test-fixture-token",
        make_request(scenario, test_now, **override),
    )
    assert decision.status is DecisionStatus.DENY
    assert decision.reason_code == expected_reason


def test_unknown_target_agent_is_denied_by_opa(scenarios, test_now, opa_evaluator):
    scenario = scenarios["scenario_a_allow"]
    authorizer = make_authorizer(scenario, test_now, opa_evaluator)
    decision = authorizer.authorize(
        "test-fixture-token",
        make_request(
            scenario,
            test_now,
            target_agent_id="spiffe://runtime-shield/a2a-unknown-agent",
        ),
    )
    assert decision.status is DecisionStatus.DENY
    assert decision.reason_code == "no_matching_delegation"


def test_expired_delegation_is_denied(scenarios, test_now):
    scenario = scenarios["scenario_a_allow"]
    authorizer = make_authorizer(scenario, test_now, FailingEvaluator())
    decision = authorizer.authorize(
        "test-fixture-token",
        make_request(
            scenario,
            test_now,
            issued_at=test_now - timedelta(minutes=3),
            expires_at=test_now - timedelta(seconds=1),
        ),
    )
    assert decision.status is DecisionStatus.DENY
    assert decision.reason_code == "delegation_expired_or_not_yet_valid"


def test_delegation_cannot_outlive_caller_authentication(
    scenarios, test_now
):
    scenario = scenarios["scenario_a_allow"]
    caller = caller_from_scenario(scenario, test_now)
    caller = AuthenticatedCaller(
        user_id=caller.user_id,
        agent_id=caller.agent_id,
        scopes=caller.scopes,
        audiences=caller.audiences,
        expires_at=test_now + timedelta(seconds=30),
        workload_id=caller.workload_id,
    )
    authorizer = A2AAuthorizer(
        FixtureAuthenticator({"test-fixture-token": caller}),
        FailingEvaluator(),
        InMemoryAuditSink(),
        clock=FixedClock(test_now),
    )
    decision = authorizer.authorize(
        "test-fixture-token",
        make_request(
            scenario,
            test_now,
            expires_at=test_now + timedelta(minutes=1),
        ),
    )
    assert decision.status is DecisionStatus.DENY
    assert decision.reason_code == "delegation_outlives_caller"


def test_unauthorized_resource_and_unknown_action_default_deny(
    scenarios, test_now, opa_evaluator
):
    scenario = scenarios["scenario_a_allow"]
    authorizer = make_authorizer(scenario, test_now, opa_evaluator)
    decision = authorizer.authorize(
        "test-fixture-token",
        make_request(
            scenario,
            test_now,
            action="soc.case.evidence.export",
            resource="soc://cases/LM-A2A-CASE-001/restricted-evidence",
        ),
    )
    assert decision.status is DecisionStatus.DENY
    assert decision.reason_code == "no_matching_delegation"


def test_missing_or_malformed_delegation_fails_closed(scenarios, test_now):
    scenario = scenarios["scenario_a_allow"]
    sink = InMemoryAuditSink()
    authorizer = make_authorizer(scenario, test_now, FailingEvaluator(), sink)
    assert authorizer.authorize("test-fixture-token", None).status is DecisionStatus.DENY
    malformed = make_request(scenario, test_now)
    malformed["untrusted_agent_name"] = "self-declared"
    decision = authorizer.authorize("test-fixture-token", malformed)
    assert decision.status is DecisionStatus.DENY
    assert decision.reason_code == "invalid_delegation_schema"


@pytest.mark.parametrize("evaluator", [FailingEvaluator(), InvalidResultEvaluator()])
def test_policy_errors_fail_closed(scenarios, test_now, evaluator):
    scenario = scenarios["scenario_a_allow"]
    authorizer = make_authorizer(scenario, test_now, evaluator)
    decision = authorizer.authorize(
        "test-fixture-token", make_request(scenario, test_now)
    )
    assert decision.status is DecisionStatus.DENY
    assert decision.reason_code == "policy_evaluation_failed"
    assert decision.can_execute is False


def test_audit_failure_fails_closed(scenarios, test_now):
    scenario = scenarios["scenario_a_allow"]
    authorizer = make_authorizer(
        scenario, test_now, AllowEvaluator(), FailingAuditSink()
    )
    decision = authorizer.authorize(
        "test-fixture-token", make_request(scenario, test_now)
    )
    assert decision.status is DecisionStatus.DENY
    assert decision.reason_code == "audit_recording_failed"


def test_audit_record_redacts_user_resource_and_credentials(scenarios, test_now):
    scenario = scenarios["scenario_a_allow"]
    sink = InMemoryAuditSink()
    authorizer = make_authorizer(scenario, test_now, FailingEvaluator(), sink)
    request = make_request(scenario, test_now)
    authorizer.authorize("test-fixture-token", request)
    event = sink.events[0].to_dict()
    serialized = json.dumps(event)
    assert scenario["user_id"] not in serialized
    assert scenario["resource"] not in serialized
    assert "test-fixture-token" not in serialized
    assert event["resource_ref"]
    assert event["subject_ref"]


def test_request_and_grant_ids_cannot_be_replayed(scenarios, test_now):
    scenario = scenarios["scenario_a_allow"]
    sink = InMemoryAuditSink()
    authorizer = make_authorizer(scenario, test_now, FailingEvaluator(), sink)
    request = make_request(scenario, test_now)
    first = authorizer.authorize("test-fixture-token", request)
    second = authorizer.authorize("test-fixture-token", request)
    assert first.reason_code == "policy_evaluation_failed"
    assert second.reason_code == "replay_detected"
    assert second.status is DecisionStatus.DENY


def test_duplicate_ids_and_unsafe_resources_fail_schema_validation(
    scenarios, test_now
):
    scenario = scenarios["scenario_a_allow"]
    authorizer = make_authorizer(scenario, test_now, FailingEvaluator())
    duplicate_ids = make_request(
        scenario,
        test_now,
        request_id="4fe7bf27-4803-4f3d-b893-2970f3769291",
        grant_id="4fe7bf27-4803-4f3d-b893-2970f3769291",
    )
    traversal = make_request(
        scenario,
        test_now,
        request_id=str(uuid4()),
        grant_id=str(uuid4()),
        resource="soc://cases/../secret",
    )
    assert authorizer.authorize("test-fixture-token", duplicate_ids).status is DecisionStatus.DENY
    assert authorizer.authorize("test-fixture-token", traversal).status is DecisionStatus.DENY


def test_schema_is_strict_and_rejects_extra_fields(scenarios, test_now):
    scenario = scenarios["scenario_a_allow"]
    request = make_request(scenario, test_now)
    request["claimed_source_agent"] = scenario["source_agent_id"]
    with pytest.raises(ValidationError):
        DelegationRequest.model_validate(request)
