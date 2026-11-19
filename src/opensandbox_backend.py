"""OpenSandbox remote execution backend.

The remote path is the primary sandbox for the fixed, audited repository read.
It runs inside an OpenSandbox sandbox. The sandbox receives no credential
value; OpenSandbox's egress Credential Vault injects the real bearer token on
the way to the allowlisted upstream. The local broker/egress path remains
available only as an explicit fallback with
RUNTIME_SHIELD_SANDBOX_BACKEND=local.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import time
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from src.observability import (
    current_trace_id,
    operation_span,
    record_event,
    redact_text,
    safe_json,
    trace_headers,
)
from src.sandbox_profiles import (
    DEFAULT_PROFILE,
    SandboxProfile,
    allow_hardened_fallback,
    hardened_fallback,
    profile_env,
    resolve_profile,
)

logger = logging.getLogger("runtime_shield.opensandbox")

SANDBOX_TOOL = "sandbox.read_repository"
DEFAULT_REPOSITORY = "runtime-shield/demo"
_LOCAL_CREDENTIAL_TOOL = "github.read_repository"


class OpenSandboxUnavailable(RuntimeError):
    """The remote sandbox control plane is unavailable or misconfigured."""


class OpenSandboxExecutionError(RuntimeError):
    """The sandbox ran, but the allowlisted operation failed."""


@dataclass
class SandboxResult:
    repository: str
    content: List[Dict[str, str]]
    backend: str
    sandbox_id: str = ""
    duration_ms: int = 0
    profile: str = DEFAULT_PROFILE
    is_fallback: bool = False
    strong_isolation: bool = True

    def public(self) -> Dict[str, Any]:
        # Sandbox identity stays in trace/audit telemetry, not in the agent
        # response.  Presidio can mistake UUID fragments for PII and the agent
        # never needs the remote container id.
        return {
            "repository": self.repository,
            "content": self.content,
            "backend": self.backend,
            "sandbox_profile": self.profile,
            "sandbox_fallback": self.is_fallback,
            "strong_isolation": self.strong_isolation,
            "duration_ms": self.duration_ms,
        }


def selected_backend() -> str:
    value = os.getenv("RUNTIME_SHIELD_SANDBOX_BACKEND", "opensandbox").strip().lower()
    if value not in {"local", "opensandbox"}:
        raise OpenSandboxUnavailable(
            "RUNTIME_SHIELD_SANDBOX_BACKEND must be 'local' or 'opensandbox'"
        )
    return value


def is_sandbox_tool(tool_name: str) -> bool:
    return tool_name == SANDBOX_TOOL


def _allowed_repository() -> str:
    return os.getenv("OPENSANDBOX_DEMO_REPOSITORY", DEFAULT_REPOSITORY).strip()


def _config(
    risk_delta: int | float | None = None,
    requested_profile: Optional[str] = None,
) -> Dict[str, Any]:
    profile = resolve_profile(risk_delta, requested=requested_profile)
    default_url = os.getenv(
        "OPENSANDBOX_SERVER_URL", "http://opensandbox-server:8090"
    )
    fallback_reason = ""
    if profile.requires_dedicated_endpoint:
        dedicated_url = os.getenv(f"{profile.env_prefix}_SERVER_URL", "").strip()
        dedicated_key = os.getenv(f"{profile.env_prefix}_SERVER_API_KEY", "").strip()
        if dedicated_url and dedicated_key:
            server_url = dedicated_url
            api_key = dedicated_key
        elif not dedicated_url and allow_hardened_fallback():
            # Explicit, labelled fallback to the standard lifecycle server.
            # The profile keeps its shorter TTL/resource settings, but the
            # runtime is whatever the standard server uses; do not claim
            # Kata/Firecracker-level isolation.
            server_url = os.getenv("OPENSANDBOX_SERVER_URL", default_url).strip()
            api_key = os.getenv("OPENSANDBOX_SERVER_API_KEY", "").strip()
            fallback_reason = (
                f"{profile.env_prefix}_SERVER_URL is not configured; "
                "using the standard lifecycle server with the elevated profile"
            )
            profile = hardened_fallback(profile, fallback_reason)
        elif not dedicated_key:
            raise OpenSandboxUnavailable(
                f"{profile.env_prefix}_SERVER_URL is set but {profile.env_prefix}_SERVER_API_KEY is missing"
            )
        else:
            raise OpenSandboxUnavailable(
                f"{profile.name} profile requires {profile.env_prefix}_SERVER_URL or an allowed hardened fallback"
            )
    else:
        server_url = profile_env(profile, "SERVER_URL", default_url).strip()
        api_key = profile_env(profile, "SERVER_API_KEY", "").strip()
    parsed = urlsplit(server_url.rstrip("/"))
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise OpenSandboxUnavailable("OpenSandbox lifecycle endpoint is invalid")
    if not api_key:
        raise OpenSandboxUnavailable(
            f"OpenSandbox API key is not configured for profile {profile.name}"
        )
    image = profile_env(profile, "SANDBOX_IMAGE", profile.image).strip()
    if not image:
        raise OpenSandboxUnavailable("OpenSandbox sandbox image is empty")
    secret = os.getenv("OPENSANDBOX_VAULT_DEMO_TOKEN", "")
    if not secret or len(secret) < 16:
        raise OpenSandboxUnavailable("OPENSANDBOX_VAULT_DEMO_TOKEN is not configured")
    host = profile_env(
        profile, "VAULT_TARGET_HOST", "vault-upstream.test"
    ).strip()
    if "." not in host:
        raise OpenSandboxUnavailable(
            "OpenSandbox vault target host must be an FQDN"
        )
    target_ip = profile_env(profile, "VAULT_TARGET_IP", "172.17.0.1").strip()
    try:
        ipaddress.IPv4Address(target_ip)
    except ValueError as exc:
        raise OpenSandboxUnavailable(
            "OpenSandbox vault target must be an IPv4 address"
        ) from exc
    port_text = profile_env(profile, "VAULT_TARGET_PORT", "80")
    try:
        port = int(port_text or "80")
    except ValueError as exc:
        raise OpenSandboxUnavailable("OpenSandbox vault target port is invalid") from exc
    if port not in (80, 443):
        raise OpenSandboxUnavailable(
            "OpenSandbox vault target port must be 80 or 443"
        )
    scheme = "https" if port == 443 else "http"
    return {
        "server_url": server_url.rstrip("/"),
        "domain": parsed.netloc,
        "protocol": parsed.scheme,
        "api_key": api_key,
        "image": image,
        "secret": secret,
        "host": host,
        "target_ip": target_ip,
        "port": port,
        "scheme": scheme,
        "timeout_seconds": int(
            profile_env(profile, "TIMEOUT_SECONDS", str(profile.timeout_seconds)) or profile.timeout_seconds
        ),
        "ready_timeout_seconds": max(
            10,
            int(
                profile_env(
                    profile, "READY_TIMEOUT_SECONDS", str(profile.ready_timeout_seconds)
                )
                or profile.ready_timeout_seconds
            ),
        ),
        "command_timeout_seconds": max(
            5,
            int(
                profile_env(
                    profile, "COMMAND_TIMEOUT_SECONDS", str(profile.command_timeout_seconds)
                )
                or profile.command_timeout_seconds
            ),
        ),
        "cpu": profile_env(profile, "RESOURCE_CPU", profile.cpu),
        "memory": profile_env(profile, "RESOURCE_MEMORY", profile.memory),
        "repository": _allowed_repository(),
        "profile": profile,
        "is_fallback": profile.is_fallback,
        "strong_isolation": profile.strong_isolation,
        "fallback_reason": fallback_reason,
    }


def _build_read_script(target_ip: str, port: int, host: str, repository: str) -> str:
    """Build the fixed in-sandbox script.  It contains no credential value."""
    if repository != _allowed_repository():
        raise OpenSandboxExecutionError("Repository is not allowlisted")
    # The script deliberately uses an explicit Host header and a direct IP.
    # This exercises Credential Vault host matching without relying on sandbox
    # DNS or on a shell binary being present in the image.
    return f'''import http.client, json

try:
    conn = http.client.HTTPConnection({target_ip!r}, {port}, timeout=15)
    conn.request(
        "GET",
        "/repository?repository={repository}",
        headers={{"Host": {host!r}, "Accept": "application/json"}},
    )
    response = conn.getresponse()
    body = response.read().decode("utf-8", "replace")
    print(json.dumps({{"status": response.status, "body": body}}))
except Exception as exc:
    print(json.dumps({{"status": 0, "error": type(exc).__name__}}))
'''


def health_check(timeout: float = 3.0, *, risk_delta: int | float | None = None, requested_profile: Optional[str] = None) -> Dict[str, Any]:
    """Check the OpenSandbox lifecycle server before a high-risk execution."""
    cfg = _config(risk_delta, requested_profile)
    try:
        import httpx

        response = httpx.get(
            cfg["server_url"] + "/health",
            headers={
                "OPEN-SANDBOX-API-KEY": cfg["api_key"],
                **trace_headers(),
            },
            timeout=timeout,
            follow_redirects=False,
        )
    except Exception as exc:
        raise OpenSandboxUnavailable(
            f"OpenSandbox server is unreachable ({type(exc).__name__})"
        ) from None
    if response.status_code != 200:
        raise OpenSandboxUnavailable(
            f"OpenSandbox health check failed with HTTP {response.status_code}"
        )
    return {"ok": True, "server_url": cfg["server_url"]}


def _validate_repository(repository: str) -> str:
    repo = (repository or "").strip()
    if repo != _allowed_repository():
        raise OpenSandboxExecutionError("Repository is not allowlisted")
    return repo


def _safe_content(value: Any, secret: str) -> List[Dict[str, str]]:
    if not isinstance(value, list):
        raise OpenSandboxExecutionError("Upstream response has no content list")
    safe: List[Dict[str, str]] = []
    for item in value[:50]:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name:
            continue
        kind = item.get("type")
        if secret and (secret in name or (isinstance(kind, str) and secret in kind)):
            raise OpenSandboxExecutionError("Upstream response contained a credential")
        clean = {
            "name": redact_text(name[:255]),
            "type": redact_text(kind[:32]) if isinstance(kind, str) else "file",
        }
        serialized = json.dumps(clean)
        if secret and secret in serialized:
            raise OpenSandboxExecutionError("Upstream response contained a credential")
        safe.append(clean)
    return safe


def _execute_remote_sync(
    repository: str,
    request_id: str,
    parent_span: Any = None,
    risk_delta: int | float | None = None,
    requested_profile: Optional[str] = None,
) -> SandboxResult:
    """Blocking OpenSandbox SDK execution; called via asyncio.to_thread."""
    cfg = _config(risk_delta, requested_profile)
    repo = _validate_repository(repository)
    started = time.time()
    sandbox_id = ""
    sandbox = None
    config = None

    try:
        from opensandbox import SandboxSync
        from opensandbox.config import ConnectionConfigSync
        from opensandbox.models.execd import RunCommandOpts
        from opensandbox.models.sandboxes import (
            Credential,
            CredentialBinding,
            CredentialProxyConfig,
            NetworkPolicy,
            NetworkRule,
            SandboxImageSpec,
        )

        config = ConnectionConfigSync(
            domain=cfg["domain"],
            protocol=cfg["protocol"],
            api_key=cfg["api_key"],
            request_timeout=timedelta(seconds=cfg["ready_timeout_seconds"]),
            headers=trace_headers(),
        )
        sandbox_metadata = {
            "runtime_shield_request_id": (redact_text(request_id) or "unknown")[:128],
        }
        trace_id = current_trace_id()
        if trace_id:
            sandbox_metadata["runtime_shield_trace_id"] = trace_id[:64]
        with operation_span(
            "sandbox.create",
            parent=parent_span,
            attributes={
                "sandbox.backend": "opensandbox",
                "sandbox.profile": cfg["profile"].name,
                "sandbox.fallback": cfg["profile"].is_fallback,
                "sandbox.strong_isolation": cfg["profile"].strong_isolation,
                "sandbox.image": cfg["image"],
                "sandbox.operation": "create",
                "sandbox.repository": repo,
                "runtime_shield.request_id": request_id,
            },
        ) as create_span:
            sandbox = SandboxSync.create(
                SandboxImageSpec(cfg["image"]),
                connection_config=config,
                timeout=timedelta(seconds=cfg["timeout_seconds"]),
                ready_timeout=timedelta(seconds=cfg["ready_timeout_seconds"]),
                env={"PYTHONUNBUFFERED": "1"},
                metadata=sandbox_metadata,
                resource={"cpu": cfg["cpu"], "memory": cfg["memory"]},
                network_policy=NetworkPolicy(
                    defaultAction="deny",
                    egress=[
                        NetworkRule(action="allow", target=cfg["host"]),
                        NetworkRule(action="allow", target=cfg["target_ip"]),
                    ],
                ),
                credential_proxy=CredentialProxyConfig(enabled=True),
            )
            sandbox_id = sandbox.id
            if create_span is not None:
                create_span.set_attribute("sandbox.id", sandbox_id)
                create_span.set_attribute("sandbox.credential_proxy", True)
                create_span.set_attribute("sandbox.network_default", "deny")

        with operation_span(
            "sandbox.credential_vault.create",
            parent=parent_span,
            attributes={
                "sandbox.backend": "opensandbox",
                "sandbox.id": sandbox_id,
                "sandbox.operation": "credential_vault.create",
                "sandbox.vault.credential": "github-production",
                "sandbox.vault.binding": "repo-read",
                "sandbox.vault.target_host": cfg["host"],
                "sandbox.vault.target_path": "/repository",
            },
        ) as vault_span:
            state = sandbox.credential_vault.create(
                credentials=[
                    Credential(name="github-production", source={"value": cfg["secret"]})
                ],
                bindings=[
                    CredentialBinding(
                        name="repo-read",
                        match={
                            "schemes": [cfg["scheme"]],
                            "hosts": [cfg["host"]],
                            "methods": ["GET"],
                            "paths": ["/repository"],
                        },
                        auth={"type": "bearer", "credential": "github-production"},
                    )
                ],
            )
            if vault_span is not None:
                vault_span.set_attribute("sandbox.vault.revision", int(state.revision))
                # The sanitized state must never contain the secret.
                if cfg["secret"] in state.model_dump_json(by_alias=True):
                    raise OpenSandboxExecutionError(
                        "Credential Vault returned unsanitized data"
                    )

        script = _build_read_script(
            cfg["target_ip"], cfg["port"], cfg["host"], repo
        )
        script_path = "/tmp/runtime_shield_read_repo.py"
        with operation_span(
            "sandbox.file.write",
            parent=parent_span,
            attributes={
                "sandbox.backend": "opensandbox",
                "sandbox.id": sandbox_id,
                "sandbox.operation": "file.write",
                "sandbox.file.path": script_path,
                "sandbox.file.bytes": len(script.encode("utf-8")),
            },
        ) as file_span:
            sandbox.files.write_file(script_path, script)
            if file_span is not None:
                file_span.set_attribute("sandbox.file.secret_absent", cfg["secret"] not in script)

        with operation_span(
            "sandbox.exec",
            parent=parent_span,
            attributes={
                "sandbox.backend": "opensandbox",
                "sandbox.id": sandbox_id,
                "sandbox.operation": "exec",
                "sandbox.command": "python /tmp/runtime_shield_read_repo.py",
            },
        ) as exec_span:
            execution = sandbox.commands.run(
                "python /tmp/runtime_shield_read_repo.py",
                opts=RunCommandOpts(
                    timeout=timedelta(seconds=cfg["command_timeout_seconds"])
                ),
            )
            stdout = "".join(part.text for part in execution.logs.stdout)
            stderr = "".join(part.text for part in execution.logs.stderr)
            if exec_span is not None:
                exec_span.set_attribute("sandbox.exit_code", execution.exit_code if execution.exit_code is not None else -1)
                exec_span.set_attribute("sandbox.stdout.bytes", len(stdout.encode("utf-8")))
                exec_span.set_attribute("sandbox.stderr.bytes", len(stderr.encode("utf-8")))
                exec_span.set_attribute("sandbox.stdout.preview", stdout[:500])
                exec_span.set_attribute(
                    "sandbox.secret_absent",
                    cfg["secret"] not in stdout and cfg["secret"] not in stderr,
                )
            if execution.error is not None:
                raise OpenSandboxExecutionError(
                    redact_text(f"Sandbox command failed: {execution.error.value}")
                )

        payload = None
        for line in reversed(stdout.strip().splitlines()):
            try:
                candidate = json.loads(line)
            except Exception:
                continue
            if isinstance(candidate, dict) and "status" in candidate:
                payload = candidate
                break
        if not isinstance(payload, dict):
            raise OpenSandboxExecutionError("Sandbox returned no parseable result")
        if int(payload.get("status", 0)) != 200:
            raise OpenSandboxExecutionError(
                f"Credential-backed upstream request failed with status {payload.get('status')}"
            )
        try:
            body = json.loads(payload.get("body", ""))
        except Exception:
            raise OpenSandboxExecutionError("Upstream returned invalid JSON") from None
        if not isinstance(body, dict) or body.get("repository") != repo:
            raise OpenSandboxExecutionError("Upstream response repository mismatch")
        content = _safe_content(body.get("content"), cfg["secret"])
        result = SandboxResult(
            repository=repo,
            content=content,
            backend="opensandbox",
            sandbox_id=sandbox_id,
            duration_ms=int((time.time() - started) * 1000),
            profile=cfg["profile"].name,
            is_fallback=cfg["is_fallback"],
            strong_isolation=cfg["strong_isolation"],
        )
        record_event(
            "sandbox.result.validated",
            {
                "sandbox.id": sandbox_id,
                "sandbox.repository": repo,
                "sandbox.content.items": len(content),
            },
        )
        return result
    except OpenSandboxUnavailable:
        raise
    except OpenSandboxExecutionError:
        raise
    except Exception as exc:
        # Do not propagate SDK exception text: it can contain request bodies.
        raise OpenSandboxExecutionError(
            redact_text(f"OpenSandbox execution failed ({type(exc).__name__})")
        ) from None
    finally:
        if sandbox is not None:
            with operation_span(
                "sandbox.destroy",
                parent=parent_span,
                attributes={
                    "sandbox.backend": "opensandbox",
                    "sandbox.id": sandbox_id,
                    "sandbox.operation": "destroy",
                },
            ) as destroy_span:
                try:
                    sandbox.destroy()
                    if destroy_span is not None:
                        destroy_span.set_attribute("sandbox.destroyed", True)
                except Exception as exc:
                    logger.warning(
                        "OpenSandbox destroy failed for %s: %s",
                        sandbox_id,
                        type(exc).__name__,
                    )
                    if destroy_span is not None:
                        destroy_span.set_attribute("sandbox.destroyed", False)
        if config is not None:
            try:
                config.close_transport_if_owned()
            except Exception:
                pass


async def execute_repository_read(
    repository: str,
    request_id: str,
    parent_span: Any = None,
    risk_delta: int | float | None = None,
    profile_name: Optional[str] = None,
) -> SandboxResult:
    """Execute the allowlisted repository read on the selected backend."""
    repo = _validate_repository(repository)
    profile = resolve_profile(risk_delta, requested=profile_name)
    backend = selected_backend()
    if backend == "local":
        if profile.requires_dedicated_endpoint:
            raise OpenSandboxUnavailable(
                f"{profile.name} requests cannot be downgraded to the local broker"
            )
        from src.credential_tools import execute_registered_tool

        started = time.time()
        result = await execute_registered_tool(
            _LOCAL_CREDENTIAL_TOOL, {"repository": repo}, request_id
        )
        return SandboxResult(
            repository=repo,
            content=_safe_content(result.get("content"), ""),
            backend="local-broker",
            duration_ms=int((time.time() - started) * 1000),
            profile=profile.name,
            is_fallback=profile.is_fallback,
            strong_isolation=profile.strong_isolation,
        )

    health_check(risk_delta=risk_delta, requested_profile=profile_name)
    return await asyncio.to_thread(
        _execute_remote_sync,
        repo,
        request_id,
        parent_span,
        risk_delta,
        profile_name,
    )


__all__ = [
    "SANDBOX_TOOL",
    "OpenSandboxUnavailable",
    "OpenSandboxExecutionError",
    "SandboxResult",
    "selected_backend",
    "is_sandbox_tool",
    "health_check",
    "execute_repository_read",
]
