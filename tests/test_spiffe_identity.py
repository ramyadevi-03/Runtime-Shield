from src.spiffe_identity import (
    is_valid_spiffe_id,
    resolve_agent_identity_for_request,
    resolve_workload_spiffe_id,
)


def test_is_valid_spiffe_id():
    assert is_valid_spiffe_id("spiffe://runtime-shield/workload/keycloak-provider")
    assert is_valid_spiffe_id("spiffe://runtime-shield/bridge")
    for invalid in (
        "",
        "https://runtime-shield/bridge",
        "spiffe://other-domain/workload/a",
        "spiffe://runtime-shield/workload/../admin",
        "spiffe://runtime-shield/workload/a#frag",
        "spiffe://runtime-shield/workload/a?x=1",
        "spiffe://runtime-shield/workload/bad space",
        "spiffe://runtime-shield",
    ):
        assert not is_valid_spiffe_id(invalid)


def test_resolve_workload_spiffe_id_uses_configured_or_derived():
    configured = {
        "keycloak-provider": "spiffe://runtime-shield/workload/keycloak-provider",
        "bad-provider": "spiffe://evil-domain/workload/bad",
    }
    assert (
        resolve_workload_spiffe_id("keycloak-provider", configured)
        == "spiffe://runtime-shield/workload/keycloak-provider"
    )
    assert (
        resolve_workload_spiffe_id("database-provider", configured)
        == "spiffe://runtime-shield/workload/database-provider"
    )
    # Invalid configured entry falls back to sanitized derived workload ID
    assert (
        resolve_workload_spiffe_id("bad-provider", configured)
        == "spiffe://runtime-shield/workload/bad-provider"
    )
    assert resolve_workload_spiffe_id(None, configured) == "spiffe://runtime-shield/bridge"


def test_resolve_agent_identity_for_request_prefers_valid_explicit_id():
    configured = {
        "filesystem-provider": "spiffe://runtime-shield/workload/filesystem-provider",
    }
    assert (
        resolve_agent_identity_for_request(
            "spiffe://runtime-shield/agent/soc-triage",
            "filesystem-provider",
            configured_map=configured,
        )
        == "spiffe://runtime-shield/agent/soc-triage"
    )
    # Invalid explicit ID falls back to per-provider workload ID
    assert (
        resolve_agent_identity_for_request(
            "spiffe://attacker.example/agent",
            "filesystem-provider",
            configured_map=configured,
        )
        == "spiffe://runtime-shield/workload/filesystem-provider"
    )

