"""Delegation request schema, validation and process-local replay protection."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import Enum
import re
from threading import Lock
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from src.a2a.identity import AuthenticatedCaller, is_valid_agent_identity


_RESOURCE_PATTERN = re.compile(r"\Asoc://[A-Za-z0-9._/-]{1,240}\Z")
_SCOPE_PATTERN = re.compile(r"\A[a-z][a-z0-9:._-]{0,127}\Z")
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class DelegationRequest(BaseModel):
    """Strict wire schema for one delegated A2A operation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    grant_id: UUID
    request_id: UUID
    initiating_user_id: str = Field(min_length=1, max_length=128)
    source_agent_id: str = Field(min_length=1, max_length=128)
    target_agent_id: str = Field(min_length=1, max_length=128)
    action: str = Field(pattern=r"^[a-z][a-z0-9_.-]{1,95}$")
    resource: str = Field(min_length=1, max_length=256)
    scopes: tuple[str, ...] = Field(min_length=1, max_length=16)
    audience: str = Field(min_length=1, max_length=256)
    issued_at: datetime
    expires_at: datetime

    @field_validator("source_agent_id", "target_agent_id")
    @classmethod
    def validate_agent_id(cls, value: str) -> str:
        if not is_valid_agent_identity(value):
            raise ValueError("agent identity is invalid")
        return value

    @field_validator("resource")
    @classmethod
    def validate_resource(cls, value: str) -> str:
        if (
            not _RESOURCE_PATTERN.fullmatch(value)
            or any(segment in {".", ".."} for segment in value[6:].split("/"))
        ):
            raise ValueError("resource must be a normalized synthetic SOC URI")
        return value

    @field_validator("scopes")
    @classmethod
    def validate_scopes(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(values)) != len(values):
            raise ValueError("delegation scopes must be unique")
        if any(not _SCOPE_PATTERN.fullmatch(scope) for scope in values):
            raise ValueError("delegation scopes contain an invalid value")
        return values

    @field_validator("issued_at", "expires_at")
    @classmethod
    def validate_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("delegation timestamps must include a timezone")
        return value


class DelegationValidationError(ValueError):
    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


def datetime_to_ns(value: datetime) -> int:
    utc_value = value.astimezone(timezone.utc)
    delta = utc_value - _EPOCH
    return (
        (delta.days * 86400 + delta.seconds) * 1_000_000_000
        + delta.microseconds * 1_000
    )


def validate_delegation(
    request: DelegationRequest,
    caller: AuthenticatedCaller,
    now: datetime,
    *,
    expected_audience: str,
    max_lifetime: timedelta,
) -> None:
    if now.tzinfo is None or now.utcoffset() is None:
        raise DelegationValidationError("invalid_server_clock")
    if request.request_id == request.grant_id:
        raise DelegationValidationError("identifiers_must_be_distinct")
    if request.initiating_user_id != caller.user_id:
        raise DelegationValidationError("initiating_user_mismatch")
    if request.source_agent_id != caller.agent_id:
        raise DelegationValidationError("source_agent_mismatch")
    if request.audience != expected_audience or expected_audience not in caller.audiences:
        raise DelegationValidationError("audience_mismatch")
    if not set(request.scopes).issubset(caller.scopes):
        raise DelegationValidationError("scope_not_granted")
    if request.issued_at > now or request.expires_at <= now:
        raise DelegationValidationError("delegation_expired_or_not_yet_valid")
    if request.expires_at <= request.issued_at:
        raise DelegationValidationError("invalid_delegation_window")
    if request.expires_at - request.issued_at > max_lifetime:
        raise DelegationValidationError("delegation_lifetime_exceeded")
    if request.expires_at > caller.expires_at:
        raise DelegationValidationError("delegation_outlives_caller")


class ReplayClaim(str, Enum):
    CLAIMED = "claimed"
    REPLAY = "replay"
    FULL = "full"


class ReplayGuard:
    """Bounded, process-local uniqueness guard for request and grant UUIDs."""

    def __init__(self, max_entries: int = 10_000) -> None:
        if max_entries < 2:
            raise ValueError("max_entries must be at least two")
        self._max_entries = max_entries
        self._seen_until_ns: dict[str, int] = {}
        self._lock = Lock()

    def claim(
        self,
        request_id: UUID,
        grant_id: UUID,
        retain_until_ns: int,
        now_ns: int,
    ) -> ReplayClaim:
        request_key = str(request_id)
        grant_key = str(grant_id)
        with self._lock:
            self._seen_until_ns = {
                key: expiry
                for key, expiry in self._seen_until_ns.items()
                if expiry > now_ns
            }
            if request_key in self._seen_until_ns or grant_key in self._seen_until_ns:
                return ReplayClaim.REPLAY
            if len(self._seen_until_ns) + 2 > self._max_entries:
                return ReplayClaim.FULL
            self._seen_until_ns[request_key] = retain_until_ns
            self._seen_until_ns[grant_key] = retain_until_ns
        return ReplayClaim.CLAIMED
