"""Fail-closed HTTP execution adapter for the existing Runtime Shield Gateway."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import logging
import math
import re
from typing import Protocol
from urllib.parse import quote, urlsplit

import httpx

from src.a2a.gateway_adapter import GatewayExecutionNotStarted
from src.a2a.identity import is_valid_agent_identity
from src.a2a.tool_mapping import A2AToolMapping, ConstrainedToolRequest


_LOGGER = logging.getLogger(__name__)
_TRACE_ID_PATTERN = re.compile(r"\A[0-9a-f]{32}\Z")
_WORKLOAD_ID_PATTERN = re.compile(
    r"\Aspiffe://runtime-shield/workload/[a-z][a-z0-9-]{0,62}\Z"
)
_JWT_PATTERN = re.compile(
    r"\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\Z"
)
_REPOSITORY_TOOL = "sandbox.read_repository"
_ALLOWED_REPOSITORY_ARGUMENTS = {"repository": "runtime-shield/demo"}


@dataclass(frozen=True)
class VerifiedGatewayCredential:
    """Verified Keycloak and workload evidence returned by a trusted provider.

    The provider must verify the JWT signature, issuer, audience and lifetime,
    and validate the workload SVID before creating this value. The Gateway
    independently verifies the supplied bearer token and SVID. `workload_id`
    is the token claim; `workload_svid_id` is the SPIFFE URI SAN bound to the
    delegated target agent.
    """

    bearer_token: str = field(repr=False)
    issuer: str
    audiences: frozenset[str]
    subject: str
    workload_id: str
    workload_svid_id: str
    workload_svid_pem: str = field(repr=False)
    expires_at: datetime
    verified_at: datetime
    verification_method: str

    def __post_init__(self) -> None:
        if not isinstance(self.audiences, frozenset):
            raise ValueError("verified Gateway audiences must be immutable")
        object.__setattr__(self, "audiences", frozenset(self.audiences))
        if (
            not isinstance(self.bearer_token, str)
            or len(self.bearer_token) > 16_384
            or _JWT_PATTERN.fullmatch(self.bearer_token) is None
            or not isinstance(self.issuer, str)
            or not self.issuer
            or len(self.issuer) > 2_048
            or not isinstance(self.subject, str)
            or not self.subject
            or len(self.subject) > 256
            or not isinstance(self.workload_svid_id, str)
            or not is_valid_agent_identity(self.workload_svid_id)
            or not isinstance(self.workload_id, str)
            or not _WORKLOAD_ID_PATTERN.fullmatch(self.workload_id)
            or not isinstance(self.workload_svid_pem, str)
            or len(self.workload_svid_pem) > 32_768
            or "-----BEGIN CERTIFICATE-----" not in self.workload_svid_pem
            or "-----END CERTIFICATE-----" not in self.workload_svid_pem
            or not self.audiences
            or any(
                not isinstance(value, str) or not value or len(value) > 256
                for value in self.audiences
            )
            or not _aware(self.expires_at)
            or not _aware(self.verified_at)
            or self.verification_method != "keycloak_jwt+spiffe_svid"
        ):
            raise ValueError("verified Gateway credential context is invalid")


class GatewayCredentialProvider(Protocol):
    """Trusted adapter to the configured Keycloak/SPIFFE credential provider."""

    async def get_verified_credential(
        self, request: ConstrainedToolRequest
    ) -> VerifiedGatewayCredential | None:
        """Return verified, user- and target-workload-bound credentials."""


class GatewayHttpToolExecutor:
    """Forward one fixed, read-only tool mapping to the Gateway HTTP endpoint."""

    def __init__(
        self,
        *,
        base_url: str,
        credential_provider: GatewayCredentialProvider | None,
        mappings: Iterable[A2AToolMapping],
        expected_issuer: str,
        expected_audience: str,
        timeout_seconds: float = 10.0,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        endpoint = _validate_loopback_base_url(base_url)
        if (
            not isinstance(expected_issuer, str)
            or not expected_issuer
            or not isinstance(expected_audience, str)
            or not expected_audience
        ):
            raise ValueError("Gateway issuer and audience configuration are required")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("Gateway HTTP timeout must be finite and positive")
        checked_mappings = tuple(mappings)
        if not checked_mappings or any(
            not isinstance(mapping, A2AToolMapping)
            or mapping.synthetic is not False
            or not is_valid_agent_identity(mapping.target_agent_id)
            or mapping.tool_name != _REPOSITORY_TOOL
            or dict(mapping.arguments) != _ALLOWED_REPOSITORY_ARGUMENTS
            for mapping in checked_mappings
        ):
            raise ValueError("Gateway HTTP mappings exceed the read-only allowlist")
        if len({(item.action, item.resource) for item in checked_mappings}) != len(
            checked_mappings
        ):
            raise ValueError("Gateway HTTP mappings must be unique")

        self.endpoint = endpoint + "/v1/tool/execute"
        self._credential_provider = credential_provider
        self._expected_issuer = expected_issuer
        self._expected_audience = expected_audience
        self._timeout_seconds = timeout_seconds
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._bindings = {
            (item.action, item.resource): item for item in checked_mappings
        }

    async def execute(self, request: ConstrainedToolRequest) -> bool:
        mapping = self._validate_request_binding(request)
        if self._credential_provider is None:
            raise GatewayExecutionNotStarted("gateway_credentials_unavailable")
        try:
            credential = await self._credential_provider.get_verified_credential(
                request
            )
        except Exception as exc:
            _LOGGER.warning(
                "Gateway credential provider failed (%s); dispatch denied",
                type(exc).__name__,
            )
            raise GatewayExecutionNotStarted(
                "gateway_credentials_unavailable"
            ) from None
        if credential is None:
            raise GatewayExecutionNotStarted("gateway_credentials_unavailable")
        self._validate_credential(credential, request)

        body = {
            "jsonrpc": "2.0",
            "id": request.request_id,
            "method": "tools/call",
            "params": {
                "name": mapping.tool_name,
                "arguments": dict(mapping.arguments),
            },
        }
        headers = {
            "Authorization": f"Bearer {credential.bearer_token}",
            "X-Request-ID": request.request_id,
            "X-SPIFFE-ID": credential.workload_svid_id,
            "X-SPIFFE-CERT": quote(credential.workload_svid_pem, safe=""),
        }
        if request.trace_id is not None:
            headers["X-Trace-ID"] = request.trace_id

        try:
            async with httpx.AsyncClient(
                timeout=self._timeout_seconds,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                response = await client.post(
                    self.endpoint,
                    json=body,
                    headers=headers,
                )
        except httpx.HTTPError as exc:
            _LOGGER.error(
                "Gateway HTTP execution outcome is unknown (%s); request is not retryable",
                type(exc).__name__,
            )
            raise RuntimeError("gateway_http_outcome_unknown") from None

        if response.status_code == 401:
            raise GatewayExecutionNotStarted("gateway_authentication_failed")
        if response.status_code == 403:
            raise GatewayExecutionNotStarted("gateway_policy_denied")
        if not 200 <= response.status_code < 300:
            _LOGGER.error(
                "Gateway returned HTTP %s; execution outcome is not confirmed",
                response.status_code,
            )
            raise RuntimeError("gateway_http_outcome_unknown")
        try:
            payload = response.json()
        except ValueError:
            raise RuntimeError("gateway_http_response_invalid") from None
        if (
            not isinstance(payload, Mapping)
            or payload.get("jsonrpc") != "2.0"
            or payload.get("id") != request.request_id
            or "error" in payload
        ):
            raise RuntimeError("gateway_http_response_invalid")
        result = payload.get("result")
        content = result.get("content") if isinstance(result, Mapping) else None
        is_error = result.get("isError", False) if isinstance(result, Mapping) else None
        if (
            not isinstance(content, list)
            or type(is_error) is not bool
            or not any(
                isinstance(item, Mapping)
                and item.get("type") == "text"
                and isinstance(item.get("text"), str)
                for item in content
            )
        ):
            raise RuntimeError("gateway_http_response_invalid")
        return not is_error

    def _validate_request_binding(
        self, request: ConstrainedToolRequest
    ) -> A2AToolMapping:
        if not isinstance(request, ConstrainedToolRequest):
            raise GatewayExecutionNotStarted("gateway_request_invalid")
        if any(
            not isinstance(value, str) or not value or len(value) > 512
            for value in (
                request.request_id,
                request.grant_id,
                request.initiating_user_id,
                request.source_agent_id,
                request.target_agent_id,
                request.audience,
                request.action,
                request.resource,
            )
        ):
            raise GatewayExecutionNotStarted("gateway_request_binding_invalid")
        if (
            not is_valid_agent_identity(request.source_agent_id)
            or not is_valid_agent_identity(request.target_agent_id)
        ):
            raise GatewayExecutionNotStarted("gateway_request_binding_invalid")
        mapping = self._bindings.get((request.action, request.resource))
        if (
            mapping is None
            or request.tool_name != mapping.tool_name
            or request.target_agent_id != mapping.target_agent_id
            or dict(request.arguments) != dict(mapping.arguments)
            or request.required_scopes != mapping.required_scopes
            or not request.required_scopes.issubset(request.delegated_scopes)
            or not isinstance(request.workload_identity, str)
            or not _WORKLOAD_ID_PATTERN.fullmatch(request.workload_identity)
            or not _aware(request.expires_at)
            or request.expires_at <= self._clock()
            or (
                request.trace_id is not None
                and (
                    not isinstance(request.trace_id, str)
                    or _TRACE_ID_PATTERN.fullmatch(request.trace_id) is None
                )
            )
        ):
            raise GatewayExecutionNotStarted("gateway_request_binding_invalid")
        return mapping

    def _validate_credential(
        self,
        credential: VerifiedGatewayCredential,
        request: ConstrainedToolRequest,
    ) -> None:
        now = self._clock()
        expected_agent_id = request.target_agent_id
        expected_workload_id = (
            "spiffe://runtime-shield/workload/"
            + expected_agent_id.rsplit("/", 1)[-1]
        )
        if (
            not isinstance(credential, VerifiedGatewayCredential)
            or credential.issuer != self._expected_issuer
            or self._expected_audience not in credential.audiences
            or credential.subject != request.initiating_user_id
            or credential.workload_id != expected_workload_id
            or credential.workload_svid_id != expected_agent_id
            or credential.expires_at <= now
            or credential.verified_at > now
        ):
            raise GatewayExecutionNotStarted(
                "gateway_identity_binding_failed"
            )


def _validate_loopback_base_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        port = parsed.port
        address = ipaddress.ip_address(host or "")
    except (TypeError, ValueError):
        raise ValueError("Gateway endpoint must be a loopback IPv4 or IPv6 URL") from None
    if (
        parsed.scheme != "http"
        or not address.is_loopback
        or port is None
        or not 1 <= port <= 65535
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Gateway endpoint must be an explicit loopback HTTP URL")
    return f"http://{parsed.netloc}"


def _aware(value: datetime) -> bool:
    return (
        isinstance(value, datetime)
        and value.tzinfo is not None
        and value.utcoffset() is not None
    )
