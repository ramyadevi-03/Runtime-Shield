from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta
import json
from pathlib import Path

import pytest

from src.a2a.gateway_compatibility import (
    GatewayApprovalEvidence,
    GatewayApprovalProvenance,
    GatewayApprovalStatus,
    GatewayContractError,
    GatewayDelegationReference,
    GatewayEnforcementOutcome,
    GatewayEnforcementRequest,
    GatewayFinalStatus,
    GatewayIdentityEvidence,
    GatewayPolicyAction,
    GatewayPolicyDecision,
    GatewayRiskClassification,
    GatewayRiskAssessment,
    GatewayToolBinding,
    evaluate_gateway_policy_and_risk,
    operation_fingerprint,
    validate_gateway_approval,
    validate_gateway_decision,
    validate_request_binding,
)


FIXTURE_PATH = Path(__file__).parent / "fixtures" / "gateway_contract_cases.json"


def load_case():
    raw = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    identity = GatewayIdentityEvidence(
        **{
            **raw["identity"],
            "user_scopes": frozenset(raw["identity"]["user_scopes"]),
            "user_verified_at": datetime.fromisoformat(
                raw["identity"]["user_verified_at"]
            ),
            "workload_verified_at": datetime.fromisoformat(
                raw["identity"]["workload_verified_at"]
            ),
        }
    )
    delegation = GatewayDelegationReference(
        **{
            **raw["delegation"],
            "scopes": frozenset(raw["delegation"]["scopes"]),
            "expires_at": datetime.fromisoformat(
                raw["delegation"]["expires_at"]
            ),
        }
    )
    request = GatewayEnforcementRequest(
        identity=identity,
        delegation=delegation,
        **{
            **raw["request"],
            "required_permissions": frozenset(
                raw["request"]["required_permissions"]
            ),
        },
    )
    binding = GatewayToolBinding(
        **{
            **raw["binding"],
            "required_permissions": frozenset(
                raw["binding"]["required_permissions"]
            ),
        }
    )
    return raw, datetime.fromisoformat(raw["now"]), request, binding


def allow_decision(**overrides):
    values = {
        "allowed": True,
        "action": GatewayPolicyAction.ALLOW,
        "reason": "Synthetic compatibility allow",
        "risk_delta": 0,
        "redact_output": False,
        "quarantine": False,
        "requires_hitl": False,
        "rule_id": "synthetic_case_read",
        "policy_backend": "fixture",
        "risk_classification": GatewayRiskClassification.LOW,
        "effective_permissions": frozenset({"soc:case:read"}),
    }
    values.update(overrides)
    return GatewayPolicyDecision(**values)


def test_synthetic_gateway_contract_fixture_is_valid():
    raw, now, request, binding = load_case()
    validate_request_binding(
        request,
        binding,
        registered_tools=set(raw["registered_tools"]),
        registered_targets=set(raw["registered_targets"]),
        now=now,
    )
    decision = allow_decision()
    validate_gateway_decision(request, decision)

    assert request.identity.user_verification_method == "keycloak_jwt"
    assert request.identity.workload_verification_method == "spiffe_svid"
    assert request.required_permissions == frozenset({"soc:case:read"})


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("source_agent_id", "", "identity_evidence_invalid"),
        ("workload_spiffe_id", "spiffe://untrusted/workload/agent", "identity_evidence_invalid"),
        ("user_verification_method", "agent_claim", "identity_evidence_invalid"),
        ("identity_registry_ref", "", "identity_evidence_invalid"),
        ("workload_verification_ref", "", "identity_evidence_invalid"),
    ],
)
def test_missing_or_untrusted_identity_evidence_fails_closed(field, value, reason):
    _, _, request, _ = load_case()
    with pytest.raises(GatewayContractError, match=reason):
        replace(request.identity, **{field: value})


def test_conflicting_user_and_delegation_permissions_are_rejected():
    _, _, request, _ = load_case()
    with pytest.raises(GatewayContractError, match="enforcement_request_invalid"):
        replace(
            request,
            delegation=replace(
                request.delegation,
                scopes=frozenset({"soc:case:write"}),
            ),
        )


@pytest.mark.parametrize(
    ("registered_tools", "registered_targets", "reason"),
    [
        (set(), {"spiffe://runtime-shield/a2a-case-summarizer"}, "tool_not_registered"),
        ({"a2a.test.case_summary"}, set(), "target_not_registered"),
    ],
)
def test_unknown_tool_or_target_fails_before_policy(
    registered_tools, registered_targets, reason
):
    _, now, request, binding = load_case()
    with pytest.raises(GatewayContractError, match=reason):
        validate_request_binding(
            request,
            binding,
            registered_tools=registered_tools,
            registered_targets=registered_targets,
            now=now,
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("resource", "soc://cases/OTHER/summary"),
        ("tool_name", "a2a.test.unreviewed"),
        ("target_agent_id", "spiffe://runtime-shield/a2a-other-agent"),
        ("action", "soc.case.export"),
        ("arguments", {"case_id": "OTHER"}),
    ],
)
def test_altered_tool_operation_does_not_match_server_binding(field, value):
    _, now, request, binding = load_case()
    with pytest.raises(GatewayContractError, match="operation_binding_mismatch"):
        altered = replace(request, **{field: value})
        validate_request_binding(
            altered,
            binding,
            registered_tools={"a2a.test.case_summary", "a2a.test.unreviewed"},
            registered_targets={
                "spiffe://runtime-shield/a2a-case-summarizer",
                "spiffe://runtime-shield/a2a-other-agent",
            },
            now=now,
        )


def test_altered_required_permission_does_not_match_server_binding():
    _, now, request, binding = load_case()
    extra_scope = "soc:case:write"
    altered = replace(
        request,
        identity=replace(
            request.identity,
            user_scopes=request.identity.user_scopes | {extra_scope},
        ),
        delegation=replace(
            request.delegation,
            scopes=request.delegation.scopes | {extra_scope},
        ),
        required_permissions=frozenset({extra_scope}),
    )
    with pytest.raises(GatewayContractError, match="operation_binding_mismatch"):
        validate_request_binding(
            altered,
            binding,
            registered_tools={"a2a.test.case_summary"},
            registered_targets={"spiffe://runtime-shield/a2a-case-summarizer"},
            now=now,
        )


def test_missing_required_gateway_permission_fails_closed():
    _, _, request, _ = load_case()
    with pytest.raises(
        GatewayContractError, match="gateway_required_permission_missing"
    ):
        validate_gateway_decision(
            request,
            allow_decision(effective_permissions=frozenset()),
        )


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        (
            {"action": GatewayPolicyAction.DENY, "allowed": True},
            "policy_decision_invalid",
        ),
        (
            {"action": GatewayPolicyAction.ALLOW, "allowed": False},
            "policy_decision_invalid",
        ),
        ({"risk_delta": -1}, "policy_decision_invalid"),
    ],
)
def test_conflicting_or_malformed_policy_decisions_fail_closed(overrides, reason):
    with pytest.raises(GatewayContractError, match=reason):
        allow_decision(**overrides)


def test_gateway_denial_and_high_risk_have_unambiguous_outcomes():
    denied = allow_decision(
        allowed=False,
        action=GatewayPolicyAction.DENY,
        risk_classification=GatewayRiskClassification.HIGH,
    )
    outcome = GatewayEnforcementOutcome(
        GatewayFinalStatus.DENY,
        denied,
        GatewayApprovalEvidence(GatewayApprovalStatus.NOT_REQUIRED),
        execution_attempted=False,
        execution_succeeded=None,
        reason_code="gateway_policy_denied",
    )
    assert outcome.status is GatewayFinalStatus.DENY

    high_risk = allow_decision(
        risk_delta=10,
        risk_classification=GatewayRiskClassification.HIGH,
        quarantine=True,
        requires_hitl=True,
    )
    pending = GatewayEnforcementOutcome(
        GatewayFinalStatus.PENDING,
        high_risk,
        GatewayApprovalEvidence(GatewayApprovalStatus.PENDING),
        execution_attempted=False,
        execution_succeeded=None,
        reason_code="gateway_hitl_pending",
    )
    assert pending.approval.status is GatewayApprovalStatus.PENDING


def test_policy_timeout_and_risk_evaluator_failure_fail_closed_separately():
    _, _, request, _ = load_case()
    policy = allow_decision()

    class TimeoutPolicy:
        def evaluate(self, _request):
            raise TimeoutError("synthetic policy timeout")

    class FailingRisk:
        def evaluate(self, _request, _policy):
            raise OSError("synthetic risk service unavailable")

    class AllowPolicy:
        def evaluate(self, _request):
            return policy

    with pytest.raises(
        GatewayContractError, match="gateway_policy_evaluation_failed"
    ):
        evaluate_gateway_policy_and_risk(request, TimeoutPolicy(), FailingRisk())
    with pytest.raises(
        GatewayContractError, match="gateway_risk_evaluation_failed"
    ):
        evaluate_gateway_policy_and_risk(request, AllowPolicy(), FailingRisk())


def test_risk_assessment_can_deny_or_require_gateway_hitl():
    _, _, request, _ = load_case()
    policy = allow_decision()

    class PolicySource:
        def evaluate(self, _request):
            return policy

    class RiskSource:
        def __init__(self, assessment):
            self.assessment = assessment

        def evaluate(self, _request, _policy):
            return self.assessment

    hitl = evaluate_gateway_policy_and_risk(
        request,
        PolicySource(),
        RiskSource(
            GatewayRiskAssessment(
                risk_delta=10,
                risk_classification=GatewayRiskClassification.HIGH,
                quarantine=False,
                blocked=False,
                reason_code="risk_requires_review",
            )
        ),
    )
    assert hitl.effective_decision.requires_hitl is True
    assert hitl.effective_decision.allowed is True

    denied = evaluate_gateway_policy_and_risk(
        request,
        PolicySource(),
        RiskSource(
            GatewayRiskAssessment(
                risk_delta=200,
                risk_classification=GatewayRiskClassification.CRITICAL,
                quarantine=True,
                blocked=True,
                reason_code="risk_threshold_block",
            )
        ),
    )
    assert denied.effective_decision.action is GatewayPolicyAction.DENY
    assert denied.effective_decision.allowed is False
    assert denied.effective_decision.requires_hitl is False


def test_approval_requires_gateway_provenance_and_exact_unexpired_operation():
    _, now, request, _ = load_case()
    approval = GatewayApprovalEvidence(
        status=GatewayApprovalStatus.APPROVED,
        provenance=GatewayApprovalProvenance.GATEWAY_HITL_ADMIN_SESSION,
        approval_id="approval-compat-001",
        approver_subject="synthetic-admin-001",
        operation_fingerprint=operation_fingerprint(request),
        approved_at=now - timedelta(seconds=1),
        expires_at=now + timedelta(seconds=30),
    )
    validate_gateway_approval(request, approval, now=now)

    with pytest.raises(GatewayContractError, match="approval_operation_mismatch"):
        validate_gateway_approval(
            replace(request, resource="soc://cases/CHANGED/summary"),
            approval,
            now=now,
        )
    with pytest.raises(GatewayContractError, match="approval_expired"):
        validate_gateway_approval(
            request,
            replace(approval, expires_at=now),
            now=now,
        )
    with pytest.raises(GatewayContractError, match="approver_not_independent"):
        validate_gateway_approval(
            request,
            replace(approval, approver_subject=request.identity.user_subject),
            now=now,
        )


def test_agent_cannot_forge_gateway_approval_provenance():
    with pytest.raises(
        GatewayContractError, match="trusted_approval_evidence_invalid"
    ):
        GatewayApprovalEvidence(
            status=GatewayApprovalStatus.APPROVED,
            approval_id="agent-claimed-approval",
            approver_subject="agent",
            operation_fingerprint="0" * 64,
            approved_at=datetime.now().astimezone(),
            expires_at=datetime.now().astimezone() + timedelta(minutes=1),
        )


def test_final_allow_requires_policy_allow_and_successful_execution():
    with pytest.raises(GatewayContractError, match="enforcement_outcome_invalid"):
        GatewayEnforcementOutcome(
            GatewayFinalStatus.ALLOW,
            allow_decision(),
            GatewayApprovalEvidence(GatewayApprovalStatus.NOT_REQUIRED),
            execution_attempted=True,
            execution_succeeded=False,
            reason_code="execution_failed",
        )


def test_final_allow_cannot_skip_gateway_hitl():
    policy = allow_decision(
        risk_delta=10,
        risk_classification=GatewayRiskClassification.HIGH,
        requires_hitl=True,
    )
    with pytest.raises(GatewayContractError, match="enforcement_outcome_invalid"):
        GatewayEnforcementOutcome(
            GatewayFinalStatus.ALLOW,
            policy,
            GatewayApprovalEvidence(GatewayApprovalStatus.NOT_REQUIRED),
            execution_attempted=True,
            execution_succeeded=True,
            reason_code="gateway_allowed",
        )


def test_future_identity_proof_and_reused_request_grant_id_are_rejected():
    _, now, request, binding = load_case()
    future_verified = replace(
        request,
        identity=replace(
            request.identity,
            user_verified_at=now + timedelta(seconds=1),
        ),
    )
    with pytest.raises(
        GatewayContractError, match="identity_or_request_context_conflict"
    ):
        validate_request_binding(
            future_verified,
            binding,
            registered_tools={"a2a.test.case_summary"},
            registered_targets={"spiffe://runtime-shield/a2a-case-summarizer"},
            now=now,
        )

    reused_id = replace(
        request,
        delegation=replace(
            request.delegation,
            grant_id=request.request_id,
        ),
    )
    with pytest.raises(
        GatewayContractError, match="identity_or_request_context_conflict"
    ):
        validate_request_binding(
            reused_id,
            binding,
            registered_tools={"a2a.test.case_summary"},
            registered_targets={"spiffe://runtime-shield/a2a-case-summarizer"},
            now=now,
        )
