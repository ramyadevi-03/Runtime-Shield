"""Claim checks applied after signature/issuer verification of a JIT token.

Supports RFC 8707 (Resource Indicators) and RFC 9396 (Rich Authorization Requests).
"""
from collections.abc import Sequence
import time
from urllib.parse import urlsplit


RUNTIME_SHIELD_RAR_TYPE = "runtime_shield_tool"


def is_valid_resource_indicator(resource: str) -> bool:
    """Validate an RFC 8707 §2 resource URI (absolute URI, no fragment)."""
    if not isinstance(resource, str) or not resource or len(resource) > 2048:
        return False
    if any(ord(ch) < 32 or ch.isspace() for ch in resource):
        return False
    parsed = urlsplit(resource)
    if not parsed.scheme or parsed.fragment:
        return False
    if parsed.scheme in ("http", "https") and not parsed.netloc:
        return False
    if not parsed.netloc and not parsed.path:
        return False
    return True


def build_tool_authorization_detail(
    tool_name: str,
    *,
    resource: str | None = None,
    action: str = "call",
    locations: Sequence[str] | None = None,
) -> dict:
    """Build one RFC 9396 authorization_details object for a tool invocation."""
    if not isinstance(tool_name, str) or not tool_name:
        raise ValueError("tool_name must be a non-empty string")
    if not isinstance(action, str) or not action:
        raise ValueError("action must be a non-empty string")
    detail: dict = {
        "type": RUNTIME_SHIELD_RAR_TYPE,
        "actions": [action],
        "tools": [tool_name],
    }
    resolved_locations = list(locations) if locations is not None else ([resource] if resource else [])
    if resolved_locations:
        detail["locations"] = resolved_locations
    if resource:
        if not is_valid_resource_indicator(resource):
            raise ValueError("resource must be a valid RFC 8707 URI")
        detail["identifier"] = resource
    return detail


def validate_authorization_details(
    claims: dict,
    *,
    expected_tool: str | None = None,
    expected_resource: str | None = None,
    expected_action: str | None = None,
    required: bool = False,
) -> bool:
    """Validate RFC 9396 authorization_details claims against expected tool/resource."""
    details = claims.get("authorization_details")
    if details is None:
        return not required
    if not isinstance(details, list) or not details:
        return False
    for entry in details:
        if not isinstance(entry, dict):
            continue
        if entry.get("type") != RUNTIME_SHIELD_RAR_TYPE:
            continue
        tools = entry.get("tools")
        if expected_tool is not None:
            if not isinstance(tools, list) or expected_tool not in tools:
                continue
        actions = entry.get("actions")
        if expected_action is not None:
            if not isinstance(actions, list) or expected_action not in actions:
                continue
        if expected_resource is not None:
            locations = entry.get("locations")
            identifier = entry.get("identifier")
            in_locations = isinstance(locations, list) and expected_resource in locations
            if identifier != expected_resource and not in_locations:
                continue
        return True
    return False


def validate_jit_claims(
    claims: dict,
    *,
    expected_issuer: str,
    expected_audience: str,
    required_scope: str,
    expected_workload: str,
    expected_resource: str | None = None,
    expected_tool: str | None = None,
    expected_action: str | None = None,
    require_authorization_details: bool = False,
    now: float | None = None,
) -> bool:
    if not isinstance(claims, dict):
        return False
    now = time.time() if now is None else now
    audience = claims.get("aud")
    audiences = (
        {audience}
        if isinstance(audience, str)
        else set(audience)
        if isinstance(audience, list) and all(isinstance(x, str) for x in audience)
        else set()
    )
    raw_scope = claims.get("scope", "")
    scopes = (
        set(raw_scope.split())
        if isinstance(raw_scope, str)
        else set(raw_scope)
        if isinstance(raw_scope, list) and all(isinstance(x, str) for x in raw_scope)
        else set()
    )
    issued_at = claims.get("iat")
    expires_at = claims.get("exp")
    if expected_resource is not None:
        if not is_valid_resource_indicator(expected_resource):
            return False
        if expected_resource not in audiences:
            return False
    if not validate_authorization_details(
        claims,
        expected_tool=expected_tool,
        expected_resource=expected_resource,
        expected_action=expected_action,
        required=require_authorization_details,
    ):
        return False
    return bool(
        claims.get("iss") == expected_issuer
        and expected_audience in audiences
        and required_scope
        and required_scope in scopes
        and claims.get("workload_id") == expected_workload
        and isinstance(issued_at, (int, float))
        and issued_at <= now
        and isinstance(expires_at, (int, float))
        and expires_at > now
        and expires_at > issued_at
    )
