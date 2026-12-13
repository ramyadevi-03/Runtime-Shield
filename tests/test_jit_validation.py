from src.jit_validation import (
    build_tool_authorization_detail,
    is_valid_resource_indicator,
    validate_authorization_details,
    validate_jit_claims,
)


EXPECTED = {
    "iss": "https://id.example/realms/shield",
    "aud": ["runtime-shield-jit"],
    "scope": "tool:keycloak_read",
    "workload_id": "spiffe://runtime-shield/bridge",
    "iat": 100,
    "exp": 160,
}


def _valid(claims, **kwargs):
    return validate_jit_claims(
        claims,
        expected_issuer="https://id.example/realms/shield",
        expected_audience="runtime-shield-jit",
        required_scope="tool:keycloak_read",
        expected_workload="spiffe://runtime-shield/bridge",
        now=120,
        **kwargs,
    )


def test_jit_claims_require_issuer_audience_scope_expiry_and_workload():
    assert _valid(EXPECTED)
    for field, value in (
        ("iss", "https://attacker.example/"),
        ("aud", ["other-client"]),
        ("scope", "tool:read_file"),
        ("workload_id", "spiffe://runtime-shield/agent"),
        ("exp", 119),
        ("iat", 121),
    ):
        assert not _valid({**EXPECTED, field: value})


def test_jit_claims_reject_missing_or_malformed_claims():
    assert not _valid({key: value for key, value in EXPECTED.items() if key != "workload_id"})
    assert not _valid({**EXPECTED, "aud": {"not": "a-list"}})


def test_rfc8707_resource_indicator_validation():
    assert is_valid_resource_indicator("https://mcp.runtime-shield.internal/keycloak-provider")
    assert is_valid_resource_indicator("spiffe://runtime-shield/a2a-case-summarizer")
    for invalid in (
        "",
        "/relative/path",
        "https://mcp.runtime-shield.internal/provider#fragment",
        "https://",
        "https://mcp.example.com/with space",
    ):
        assert not is_valid_resource_indicator(invalid)


def test_rfc8707_jit_claims_bind_target_resource_audience():
    resource_uri = "https://mcp.runtime-shield.internal/keycloak-provider"
    other_uri = "https://mcp.runtime-shield.internal/filesystem-provider"
    bound_claims = {**EXPECTED, "aud": ["runtime-shield-jit", resource_uri]}

    assert _valid(bound_claims, expected_resource=resource_uri)
    assert not _valid(bound_claims, expected_resource=other_uri)
    assert not _valid(EXPECTED, expected_resource=resource_uri)
    assert not _valid(bound_claims, expected_resource="https://bad.example/#frag")


def test_rfc9396_authorization_details_binding():
    resource_uri = "https://mcp.runtime-shield.internal/keycloak-provider"
    detail = build_tool_authorization_detail(
        "keycloak_list_users",
        resource=resource_uri,
        action="call",
    )
    claims_with_rar = {
        **EXPECTED,
        "aud": ["runtime-shield-jit", resource_uri],
        "authorization_details": [detail],
    }

    assert validate_authorization_details(
        claims_with_rar,
        expected_tool="keycloak_list_users",
        expected_resource=resource_uri,
        expected_action="call",
        required=True,
    )
    assert _valid(
        claims_with_rar,
        expected_resource=resource_uri,
        expected_tool="keycloak_list_users",
        expected_action="call",
        require_authorization_details=True,
    )
    assert not _valid(
        claims_with_rar,
        expected_resource=resource_uri,
        expected_tool="keycloak_revoke_user_sessions",
        require_authorization_details=True,
    )
    assert not _valid(
        claims_with_rar,
        expected_resource="https://mcp.runtime-shield.internal/database-provider",
        expected_tool="keycloak_list_users",
    )
    assert not _valid(
        EXPECTED,
        expected_tool="keycloak_list_users",
        require_authorization_details=True,
    )
