import pytest

import src.opensandbox_process as process


def test_sandbox_environment_rejects_client_secrets():
    cfg = {
        "service_url": "https://auth.example.test",
    }
    with pytest.raises(process.OpenSandboxUnavailable) as exc:
        process._safe_exec_env(
            "keycloak-provider",
            {"KEYCLOAK_URL": "http://keycloak:8080", "KEYCLOAK_CLIENT_SECRET": "do-not-pass"},
            cfg,
        )
    assert "KEYCLOAK_CLIENT_SECRET" in str(exc.value)


def test_sandbox_environment_rewrites_without_secrets():
    cfg = {"service_url": "https://auth.example.test"}
    env = process._safe_exec_env(
        "keycloak-provider",
        {"KEYCLOAK_URL": "http://keycloak:8080", "KEYCLOAK_REALM": "master"},
        cfg,
    )
    assert env["KEYCLOAK_URL"] == "https://auth.example.test"
    assert env["KEYCLOAK_REALM"] == "master"
    assert env["LOCAL_DEV_MODE"] == "false"
    assert env["PROVIDER_NAME"] == "keycloak-provider"


def test_provider_is_alive_checks_lifecycle_state():
    import threading

    class Status:
        state = "Running"

    class Info:
        status = Status()

    class Sandbox:
        def get_info(self):
            return Info()

    proc = object.__new__(process.OpenSandboxProviderProcess)
    proc._closed = threading.Event()
    proc._done = threading.Event()
    proc.returncode = None
    proc._sandbox = Sandbox()
    assert proc.is_alive() is True
    proc._closed.set()
    assert proc.is_alive() is False


def test_line_reader_delivers_complete_lines_and_final_fragment():
    reader = process._LineReader()
    reader.append(b'{"jsonrpc":"2.0"}\n{"id":2}')
    assert reader.readline() == '{"jsonrpc":"2.0"}\n'
    reader.close()
    assert reader.readline() == '{"id":2}'
    assert reader.readline() == ""


def test_line_reader_handles_split_utf8_chunks():
    reader = process._LineReader()
    # "é" split across two output frames.
    reader.append(b'{"name":"caf\xc3')
    reader.append(b'\xa9"}\n')
    reader.close()
    assert reader.readline() == '{"name":"café"}\n'


def test_provider_high_profile_falls_back_to_standard(monkeypatch):
    monkeypatch.setenv("OPENSANDBOX_SERVER_URL", "http://opensandbox-server:8090")
    monkeypatch.setenv("OPENSANDBOX_SERVER_API_KEY", "standard-key")
    monkeypatch.setenv("OPENSANDBOX_PROVIDER_IMAGE", "runtime-shield-provider:opensandbox")
    monkeypatch.delenv("OPENSANDBOX_HIGH_SERVER_URL", raising=False)
    monkeypatch.delenv("OPENSANDBOX_HIGH_SERVER_API_KEY", raising=False)
    monkeypatch.delenv("OPENSANDBOX_ALLOW_HARDENED_FALLBACK", raising=False)

    cfg = process._provider_config("high")
    assert cfg["profile"].name == "high-fallback"
    assert cfg["is_fallback"] is True
    assert cfg["strong_isolation"] is False
    assert cfg["server_url"] == "http://opensandbox-server:8090"
    assert cfg["api_key"] == "standard-key"

    monkeypatch.setenv("OPENSANDBOX_ALLOW_HARDENED_FALLBACK", "false")
    with pytest.raises(process.OpenSandboxUnavailable):
        process._provider_config("high")
