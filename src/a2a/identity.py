"""Trusted caller context and an explicitly test-only authentication adapter."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
import re
from typing import Protocol


_AGENT_ID_PATTERN = re.compile(
    r"\Aspiffe://runtime-shield/[a-z][a-z0-9-]{0,62}\Z"
)
_WORKLOAD_ID_PATTERN = re.compile(
    r"\Aspiffe://runtime-shield/workload/[a-z][a-z0-9-]{0,62}\Z"
)
_SCOPE_PATTERN = re.compile(r"\A[a-z][a-z0-9:._-]{0,127}\Z")


class AuthenticationError(ValueError):
    """Raised when the trusted authentication interface rejects a caller."""


def is_valid_agent_identity(agent_id: str) -> bool:
    return bool(_AGENT_ID_PATTERN.fullmatch(agent_id))


@dataclass(frozen=True)
class AuthenticatedCaller:
    """Identity facts returned by an authentication provider, never request JSON."""

    user_id: str
    agent_id: str
    scopes: frozenset[str]
    audiences: frozenset[str]
    expires_at: datetime
    workload_id: str | None = None

    def __post_init__(self) -> None:
        if (
            not self.user_id
            or not self.user_id.strip()
            or len(self.user_id) > 128
            or any(ord(char) < 32 for char in self.user_id)
        ):
            raise ValueError("user_id must be a non-empty authenticated subject")
        if not is_valid_agent_identity(self.agent_id):
            raise ValueError("agent_id must be a Runtime Shield SPIFFE identity")
        if self.workload_id is not None and not _WORKLOAD_ID_PATTERN.fullmatch(
            self.workload_id
        ):
            raise ValueError("workload_id must be a Runtime Shield workload identity")
        if not isinstance(self.scopes, frozenset) or not isinstance(
            self.audiences, frozenset
        ):
            raise ValueError("caller scopes and audiences must be immutable sets")
        if any(not _SCOPE_PATTERN.fullmatch(scope) for scope in self.scopes):
            raise ValueError("caller scopes contain an invalid value")
        if any(
            not audience
            or len(audience) > 256
            or any(ord(char) < 32 for char in audience)
            for audience in self.audiences
        ):
            raise ValueError("caller audiences contain an invalid value")
        if self.expires_at.tzinfo is None or self.expires_at.utcoffset() is None:
            raise ValueError("caller expiry must include a timezone")


class CallerAuthenticator(Protocol):
    """Trusted interface that maps credentials to verified caller context."""

    def authenticate(
        self, credential: str, now: datetime
    ) -> AuthenticatedCaller:
        """Return verified identity facts or raise AuthenticationError."""


class FixtureAuthenticator:
    """Test fixture authenticator; it is not suitable for production use."""

    def __init__(self, token_contexts: Mapping[str, AuthenticatedCaller]) -> None:
        self._token_contexts = dict(token_contexts)

    def authenticate(self, credential: str, now: datetime) -> AuthenticatedCaller:
        caller = self._token_contexts.get(credential)
        if caller is None:
            raise AuthenticationError("unrecognized test credential")
        if caller.expires_at <= now:
            raise AuthenticationError("test credential expired")
        return caller
