from src.a2a.decision import DecisionStatus


def test_rego_default_decision_is_deny(opa_evaluator):
    result = opa_evaluator.evaluate({})
    assert result.status is DecisionStatus.DENY
    assert result.reason_code == "no_matching_delegation"
