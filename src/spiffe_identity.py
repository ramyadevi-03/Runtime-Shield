"""Per-agent and per-provider SPIFFE workload identity helpers."""

from __future__ import annotations

from collections.abc import Mapping
import re


_TRUST_DOMAIN_PATTERN = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,127}\Z")
_WORKLOAD_SEGMENT_PATTERN = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,62}\Z")


def is_valid_spiffe_id(
    spiffe_id: str,
    *,
    trust_domain: str | None = "runtime-shield",
) -> bool:
    """Validate a SPIFFE URI (`spiffe://<trust_domain>/<path>`) without fragments or traversal."""
    if not isinstance(spiffe_id, str) or not spiffe_id.startswith("spiffe://"):
        return False
    if len(spiffe_id) > 256 or any(ord(ch) < 32 or ch.isspace() for ch in spiffe_id):
        return False
    if "#" in spiffe_id or "?" in spiffe_id:
        return False

    remainder = spiffe_id[len("spiffe://"):]
    if "/" not in remainder:
        return False
    domain, path = remainder.split("/", 1)
    if not _TRUST_DOMAIN_PATTERN.fullmatch(domain):
        return False
    if trust_domain is not None and domain != trust_domain:
        return False
    segments = path.split("/")
    if not segments or any(not seg or seg in {".", ".."} or not _WORKLOAD_SEGMENT_PATTERN.fullmatch(seg) for seg in segments):
        return False
    return True


def _sanitize_workload_name(name: str) -> str:
    cleaned = re.sub(r"[^a-z0-9._-]+", "-", name.strip().lower()).strip(".-_")
    return cleaned[:63]


def resolve_workload_spiffe_id(
    provider_name: str | None,
    configured_map: Mapping[str, str] | None = None,
    *,
    trust_domain: str = "runtime-shield",
    default_bridge_id: str = "spiffe://runtime-shield/bridge",
) -> str:
    """Resolve a distinct SPIFFE workload ID for a provider or logical agent."""
    if not _TRUST_DOMAIN_PATTERN.fullmatch(trust_domain):
        raise ValueError("trust_domain is invalid")
    if isinstance(provider_name, str) and provider_name.strip():
        if configured_map and provider_name in configured_map:
            candidate = configured_map[provider_name]
            if is_valid_spiffe_id(candidate, trust_domain=trust_domain):
                return candidate
        sanitized = _sanitize_workload_name(provider_name)
        if sanitized:
            candidate = f"spiffe://{trust_domain}/workload/{sanitized}"
            if is_valid_spiffe_id(candidate, trust_domain=trust_domain):
                return candidate
    return default_bridge_id


def resolve_agent_identity_for_request(
    explicit_agent_id: str | None,
    provider_name: str | None = None,
    *,
    configured_map: Mapping[str, str] | None = None,
    trust_domain: str = "runtime-shield",
    fallback_id: str = "spiffe://runtime-shield/bridge",
) -> str:
    """Return a validated per-agent SPIFFE ID, preferring verified explicit ID over provider workload ID."""
    if isinstance(explicit_agent_id, str) and is_valid_spiffe_id(
        explicit_agent_id, trust_domain=trust_domain
    ):
        return explicit_agent_id
    return resolve_workload_spiffe_id(
        provider_name,
        configured_map,
        trust_domain=trust_domain,
        default_bridge_id=fallback_id,
    )

