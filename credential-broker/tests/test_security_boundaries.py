import json
from pathlib import Path

import pytest
from fastapi import HTTPException

from app.broker.manifest import verify_manifest
from app.config import Settings
from app.security.hashing import canonical_manifest_hash
from app.security.jwt_validator import verify_token
from app.security.redaction import redact


ROOT = Path(__file__).resolve().parents[1]


def test_manifest_hash_matches_registered_digest():
    manifest = json.loads((ROOT / "policies" / "dev-manifest.json").read_text())
    digest = canonical_manifest_hash(manifest)
    assert digest == "sha256:ef6a79401b0d41c9773560c22bfb8d47efb591562b6a2162162c227b748999a7"
    assert verify_manifest(digest, {digest})
    assert not verify_manifest(digest, set())
    assert not verify_manifest("sha256:" + "a" * 64, {digest})


def test_redaction_hides_secret_shaped_keys():
    result = redact({"api_key": "value", "nested": {"password": "value", "safe": "ok"}})
    assert result == {"api_key": "[REDACTED]", "nested": {"password": "[REDACTED]", "safe": "ok"}}


def make_settings(monkeypatch, **overrides):
    values = {
        "BROKER_DEV_AGENT_SECRET": "a" * 32,
        "BROKER_DEV_ADMIN_SECRET": "b" * 32,
        "BROKER_DEV_EGRESS_SECRET": "c" * 32,
        "DEV_AUTH": "true",
        "ENVIRONMENT": "development",
    }
    values.update(overrides)
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    return Settings()


def test_dev_identity_is_role_and_audience_bound(monkeypatch):
    settings = make_settings(monkeypatch)
    identity = verify_token(
        f"agent:demo-agent:agent-runtime:{settings.dev_agent_secret}",
        settings.jwt_audience_agent,
        settings,
    )
    assert identity.subject == "demo-agent"
    assert identity.workload == "agent-runtime"
    assert identity.roles == ["agent"]

    with pytest.raises(HTTPException):
        verify_token(
            f"agent:demo-agent:agent-runtime:{settings.dev_agent_secret}",
            settings.jwt_audience_admin,
            settings,
        )
    with pytest.raises(HTTPException):
        verify_token(
            "agent:demo-agent:agent-runtime:wrong-secret",
            settings.jwt_audience_agent,
            settings,
        )


def test_production_rejects_development_authentication(monkeypatch):
    with pytest.raises(ValueError):
        make_settings(
            monkeypatch,
            ENVIRONMENT="production",
            DEV_AUTH="true",
        )
