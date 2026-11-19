import asyncio

import pytest

import src.opensandbox_backend as backend


def _configure(monkeypatch):
    monkeypatch.setenv("RUNTIME_SHIELD_SANDBOX_BACKEND", "opensandbox")
    monkeypatch.setenv("OPENSANDBOX_SERVER_URL", "http://opensandbox-server:8090")
    monkeypatch.setenv("OPENSANDBOX_SERVER_API_KEY", "test-api-key")
    monkeypatch.setenv("OPENSANDBOX_VAULT_DEMO_TOKEN", "test-vault-token-1234567890")
    monkeypatch.setenv("OPENSANDBOX_VAULT_TARGET_HOST", "vault-upstream.test")
    monkeypatch.setenv("OPENSANDBOX_VAULT_TARGET_IP", "172.17.0.1")
    monkeypatch.setenv("OPENSANDBOX_VAULT_TARGET_PORT", "80")
    monkeypatch.setenv("OPENSANDBOX_DEMO_REPOSITORY", "runtime-shield/demo")


def test_backend_selection_requires_explicit_supported_value(monkeypatch):
    monkeypatch.setenv("RUNTIME_SHIELD_SANDBOX_BACKEND", "local")
    assert backend.selected_backend() == "local"
    monkeypatch.setenv("RUNTIME_SHIELD_SANDBOX_BACKEND", "opensandbox")
    assert backend.selected_backend() == "opensandbox"
    monkeypatch.setenv("RUNTIME_SHIELD_SANDBOX_BACKEND", "auto")
    with pytest.raises(backend.OpenSandboxUnavailable):
        backend.selected_backend()


def test_config_validates_binding_constraints(monkeypatch):
    _configure(monkeypatch)
    cfg = backend._config()
    assert cfg["host"] == "vault-upstream.test"
    assert cfg["target_ip"] == "172.17.0.1"
    assert cfg["port"] == 80
    assert cfg["profile"].name == "low"

    monkeypatch.setenv("OPENSANDBOX_VAULT_TARGET_HOST", "dummy-upstream")
    with pytest.raises(backend.OpenSandboxUnavailable):
        backend._config()

    monkeypatch.setenv("OPENSANDBOX_VAULT_TARGET_HOST", "vault-upstream.test")
    monkeypatch.setenv("OPENSANDBOX_VAULT_TARGET_PORT", "8088")
    with pytest.raises(backend.OpenSandboxUnavailable):
        backend._config()


def test_config_maps_risk_to_profiles(monkeypatch):
    _configure(monkeypatch)
    assert backend._config(risk_delta=0)["profile"].name == "low"
    assert backend._config(risk_delta=10)["profile"].name == "standard"
    monkeypatch.setenv("OPENSANDBOX_HIGH_SERVER_URL", "https://opensandbox-high.example")
    monkeypatch.setenv("OPENSANDBOX_HIGH_SERVER_API_KEY", "high-key")
    assert backend._config(risk_delta=20)["profile"].name == "high"


def test_high_and_critical_use_dedicated_endpoints_when_configured(monkeypatch):
    _configure(monkeypatch)
    monkeypatch.setenv("OPENSANDBOX_HIGH_SERVER_URL", "https://opensandbox-high.example")
    monkeypatch.setenv("OPENSANDBOX_HIGH_SERVER_API_KEY", "high-key")
    monkeypatch.setenv("OPENSANDBOX_HIGH_SANDBOX_IMAGE", "runtime-shield-provider:high")
    cfg = backend._config(risk_delta=20)
    assert cfg["profile"].name == "high"
    assert cfg["profile"].strong_isolation is True
    assert cfg["server_url"] == "https://opensandbox-high.example"
    assert cfg["api_key"] == "high-key"
    assert cfg["image"] == "runtime-shield-provider:high"

    monkeypatch.setenv("OPENSANDBOX_CRITICAL_SERVER_URL", "https://opensandbox-critical.example")
    monkeypatch.setenv("OPENSANDBOX_CRITICAL_SERVER_API_KEY", "critical-key")
    critical = backend._config(risk_delta=100)
    assert critical["profile"].name == "critical"
    assert critical["server_url"] == "https://opensandbox-critical.example"


def test_missing_elevated_endpoints_fall_back_labeled(monkeypatch):
    _configure(monkeypatch)
    monkeypatch.delenv("OPENSANDBOX_HIGH_SERVER_URL", raising=False)
    monkeypatch.delenv("OPENSANDBOX_HIGH_SERVER_API_KEY", raising=False)
    monkeypatch.delenv("OPENSANDBOX_CRITICAL_SERVER_URL", raising=False)
    monkeypatch.delenv("OPENSANDBOX_CRITICAL_SERVER_API_KEY", raising=False)
    monkeypatch.delenv("OPENSANDBOX_ALLOW_HARDENED_FALLBACK", raising=False)

    high = backend._config(risk_delta=20)
    assert high["profile"].name == "high-fallback"
    assert high["profile"].is_fallback is True
    assert high["profile"].strong_isolation is False
    assert high["server_url"] == "http://opensandbox-server:8090"
    assert high["api_key"] == "test-api-key"
    assert "not configured" in high["fallback_reason"]

    critical = backend._config(risk_delta=100)
    assert critical["profile"].name == "critical-fallback"
    assert critical["profile"].strong_isolation is False

    monkeypatch.setenv("OPENSANDBOX_ALLOW_HARDENED_FALLBACK", "false")
    with pytest.raises(backend.OpenSandboxUnavailable):
        backend._config(risk_delta=20)


def test_misconfigured_elevated_url_without_key_does_not_fallback(monkeypatch):
    _configure(monkeypatch)
    monkeypatch.setenv("OPENSANDBOX_HIGH_SERVER_URL", "https://opensandbox-high.example")
    monkeypatch.delenv("OPENSANDBOX_HIGH_SERVER_API_KEY", raising=False)
    monkeypatch.setenv("OPENSANDBOX_ALLOW_HARDENED_FALLBACK", "true")
    with pytest.raises(backend.OpenSandboxUnavailable):
        backend._config(risk_delta=20)


def test_local_fallback_cannot_downgrade_elevated_profile(monkeypatch):
    _configure(monkeypatch)
    monkeypatch.setenv("RUNTIME_SHIELD_SANDBOX_BACKEND", "local")
    with pytest.raises(backend.OpenSandboxUnavailable):
        asyncio.run(backend.execute_repository_read("runtime-shield/demo", "req", risk_delta=100))


def test_read_script_contains_no_credential(monkeypatch):
    _configure(monkeypatch)
    cfg = backend._config()
    script = backend._build_read_script(
        cfg["target_ip"], cfg["port"], cfg["host"], cfg["repository"]
    )
    assert "test-vault-token" not in script
    assert "vault-upstream.test" in script
    assert "/repository?repository=runtime-shield/demo" in script
    assert "172.17.0.1" in script


def test_repository_is_allowlisted(monkeypatch):
    _configure(monkeypatch)
    assert backend._validate_repository("runtime-shield/demo") == "runtime-shield/demo"
    with pytest.raises(backend.OpenSandboxExecutionError):
        backend._validate_repository("attacker/repo")


def test_content_sanitizer_drops_unexpected_fields_and_rejects_secret(monkeypatch):
    _configure(monkeypatch)
    secret = "test-vault-token-1234567890"
    safe = backend._safe_content(
        [{"name": "README.md", "type": "file", "authorization": f"Bearer {secret}"}],
        secret,
    )
    assert safe == [{"name": "README.md", "type": "file"}]
    with pytest.raises(backend.OpenSandboxExecutionError):
        backend._safe_content([{"name": f"leak-{secret}", "type": "file"}], secret)


def test_sandbox_tool_identity():
    assert backend.is_sandbox_tool("sandbox.read_repository")
    assert not backend.is_sandbox_tool("github.read_repository")
