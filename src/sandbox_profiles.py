"""Risk-based OpenSandbox profile selection.

OpenSandbox is the primary execution plane for sandboxed, credential-backed
work. The profile is selected from the policy risk score, never from
agent-supplied tool arguments.

High and critical profiles use dedicated lifecycle endpoints when configured.
If the endpoint is absent, the gateway can use the standard server with a
clearly labelled ``high-fallback`` or ``critical-fallback`` profile. That
fallback keeps the elevated TTL and the normal network/vault/HITL controls, but
it records ``strong_isolation=false`` because the server runtime may still be
runc. Set ``OPENSANDBOX_ALLOW_HARDENED_FALLBACK=false`` to restore strict
fail-closed behaviour.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, replace
from typing import Optional


PROFILE_NAMES = ("low", "standard", "high", "critical")
DEFAULT_PROFILE = "standard"


@dataclass(frozen=True)
class SandboxProfile:
    """One OpenSandbox execution profile.

    ``env_prefix`` is the environment-variable namespace for profile-specific
    settings. The standard profile keeps the existing ``OPENSANDBOX_*`` names
    for backwards compatibility.
    """

    name: str
    min_risk_delta: int
    env_prefix: str
    timeout_seconds: int
    ready_timeout_seconds: int
    command_timeout_seconds: int
    cpu: str
    memory: str
    image: str
    requires_dedicated_endpoint: bool
    is_fallback: bool = False
    strong_isolation: bool = True
    fallback_reason: str = ""


PROFILES = {
    "low": SandboxProfile(
        name="low",
        min_risk_delta=0,
        env_prefix="OPENSANDBOX_LOW",
        timeout_seconds=120,
        ready_timeout_seconds=60,
        command_timeout_seconds=20,
        cpu="0.5",
        memory="256Mi",
        image="python:3.12-slim",
        requires_dedicated_endpoint=False,
    ),
    "standard": SandboxProfile(
        name="standard",
        min_risk_delta=10,
        env_prefix="OPENSANDBOX",
        timeout_seconds=180,
        ready_timeout_seconds=60,
        command_timeout_seconds=30,
        cpu="1",
        memory="512Mi",
        image="python:3.12-slim",
        requires_dedicated_endpoint=False,
    ),
    "high": SandboxProfile(
        name="high",
        min_risk_delta=20,
        env_prefix="OPENSANDBOX_HIGH",
        timeout_seconds=120,
        ready_timeout_seconds=60,
        command_timeout_seconds=20,
        cpu="1",
        memory="512Mi",
        image="python:3.12-slim",
        requires_dedicated_endpoint=True,
    ),
    "critical": SandboxProfile(
        name="critical",
        min_risk_delta=100,
        env_prefix="OPENSANDBOX_CRITICAL",
        timeout_seconds=60,
        ready_timeout_seconds=45,
        command_timeout_seconds=15,
        cpu="1",
        memory="512Mi",
        image="python:3.12-slim",
        requires_dedicated_endpoint=True,
    ),
}


def allow_hardened_fallback() -> bool:
    """Whether an elevated profile may use the standard server explicitly."""
    return os.getenv("OPENSANDBOX_ALLOW_HARDENED_FALLBACK", "true").strip().lower() != "false"


def hardened_fallback(profile: SandboxProfile, reason: str) -> SandboxProfile:
    """Return a clearly labelled standard-server fallback for an elevated profile."""
    return replace(
        profile,
        name=f"{profile.name}-fallback",
        requires_dedicated_endpoint=False,
        is_fallback=True,
        strong_isolation=False,
        fallback_reason=reason,
    )


def get_profile(name: str | None = None) -> SandboxProfile:
    """Return a named profile, rejecting unknown values."""
    key = (name or DEFAULT_PROFILE).strip().lower()
    if key not in PROFILES:
        raise ValueError(
            f"Unknown OpenSandbox profile {key!r}; expected one of {', '.join(PROFILE_NAMES)}"
        )
    return PROFILES[key]


def profile_for_risk(risk_delta: int | float | None) -> SandboxProfile:
    """Map the policy risk score to an OpenSandbox profile.

    Thresholds match the policy telemetry used by HITL:

    * >= 100 -> critical
    * >= 20  -> high
    * >= 10  -> standard
    * below 10 -> low
    """
    try:
        score = float(risk_delta or 0)
    except (TypeError, ValueError):
        score = 0.0
    if score >= PROFILES["critical"].min_risk_delta:
        return PROFILES["critical"]
    if score >= PROFILES["high"].min_risk_delta:
        return PROFILES["high"]
    if score >= PROFILES["standard"].min_risk_delta:
        return PROFILES["standard"]
    return PROFILES["low"]


def resolve_profile(
    risk_delta: int | float | None = None,
    requested: Optional[str] = None,
) -> SandboxProfile:
    """Resolve a policy-requested profile or derive one from the risk score.

    ``requested`` is intended for trusted policy output (OPA), not for tool
    arguments. Unknown names are rejected so a typo fails closed.
    """
    if requested:
        return get_profile(requested)
    forced = os.getenv("OPENSANDBOX_FORCE_PROFILE", "").strip()
    if forced:
        return get_profile(forced)
    return profile_for_risk(risk_delta)


def profile_env(profile: SandboxProfile, key: str, default: str | None = None) -> str | None:
    """Read a profile-specific setting with standard-profile fallback.

    Endpoint/API-key settings for elevated profiles are handled separately in
    the backend so they cannot silently fall back to the standard server.
    """
    if profile.name == "standard":
        return os.getenv(f"OPENSANDBOX_{key}", default)
    return os.getenv(
        f"{profile.env_prefix}_{key}",
        os.getenv(f"OPENSANDBOX_{key}", default),
    )


__all__ = [
    "DEFAULT_PROFILE",
    "PROFILE_NAMES",
    "PROFILES",
    "SandboxProfile",
    "allow_hardened_fallback",
    "hardened_fallback",
    "get_profile",
    "profile_for_risk",
    "profile_env",
    "resolve_profile",
]
