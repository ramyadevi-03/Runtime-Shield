"""Short-lived Ed25519 credentials for isolated local A2A agent services."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
import json
import math
import re
from typing import Any
from uuid import UUID, uuid4

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.exceptions import InvalidSignature

from src.a2a.identity import (
    AuthenticationError,
    AuthenticatedCaller,
    is_valid_agent_identity,
)


_KEY_ID_PATTERN = re.compile(r"\A[a-zA-Z0-9._-]{1,96}\Z")
_SIGNATURE_PATTERN = re.compile(r"\A[A-Za-z0-9_-]{86}\Z")
_TRACE_ID_PATTERN = re.compile(r"\A[0-9a-f]{32}\Z")
_REQUEST_SIGNATURE_CONTEXT = b"runtime-shield-a2a-request-v1\0"
_WORKLOAD_PATTERN = re.compile(
    r"\Aspiffe://runtime-shield/workload/[a-z][a-z0-9-]{0,62}\Z"
)
_MAX_CREDENTIAL_LIFETIME = timedelta(minutes=5)


class RequestSignatureError(AuthenticationError):
    """Raised when a signed HTTP delegation body or trace is altered."""


class AgentCredentialSigner:
    """Issue a short-lived signed credential using one agent's private key."""

    def __init__(
        self,
        *,
        key_id: str,
        agent_id: str,
        workload_id: str,
        private_key: Ed25519PrivateKey,
    ) -> None:
        if (
            _KEY_ID_PATTERN.fullmatch(key_id) is None
            or not is_valid_agent_identity(agent_id)
            or _WORKLOAD_PATTERN.fullmatch(workload_id) is None
            or not isinstance(private_key, Ed25519PrivateKey)
        ):
            raise ValueError("development agent signing identity is invalid")
        self.key_id = key_id
        self.agent_id = agent_id
        self.workload_id = workload_id
        self._private_key = private_key

    def issue(
        self,
        *,
        user_id: str,
        scopes: Sequence[str],
        audience: str,
        now: datetime | None = None,
        lifetime: timedelta = timedelta(minutes=2),
    ) -> str:
        issued_at = now or datetime.now(timezone.utc)
        if (
            issued_at.tzinfo is None
            or issued_at.utcoffset() is None
            or not timedelta(0) < lifetime <= _MAX_CREDENTIAL_LIFETIME
            or not isinstance(user_id, str)
            or not user_id
            or not isinstance(audience, str)
            or not audience
        ):
            raise ValueError("development agent credential claims are invalid")
        if isinstance(scopes, (str, bytes)) or any(
            not isinstance(scope, str) or not scope for scope in scopes
        ):
            raise ValueError("development agent scopes are invalid")
        normalized_scopes = tuple(sorted(set(scopes)))
        if not normalized_scopes:
            raise ValueError("development agent scopes are invalid")

        issued_at_seconds = issued_at.timestamp()
        expires_at_seconds = (issued_at + lifetime).timestamp()
        if expires_at_seconds <= issued_at_seconds:
            raise ValueError("development agent credential lifetime is too short")
        claims = {
            "iss": self.agent_id,
            "sub": user_id,
            "aud": audience,
            "scope": list(normalized_scopes),
            "workload": self.workload_id,
            "iat": issued_at_seconds,
            "exp": expires_at_seconds,
            "jti": str(uuid4()),
        }
        return jwt.encode(
            claims,
            self._private_key,
            algorithm="EdDSA",
            headers={"kid": self.key_id, "typ": "JWT"},
        )

    def private_key_pem(self) -> str:
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("ascii")

    def sign_request(
        self, payload: Mapping[str, Any], trace_id: str
    ) -> str:
        message = _canonical_request_message(payload, trace_id)
        signature = self._private_key.sign(message)
        return base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")


class Ed25519AgentAuthenticator:
    """Verify signed development credentials against an explicit key allowlist."""

    def __init__(
        self,
        trusted_keys: Mapping[str, tuple[str, Ed25519PublicKey]],
        *,
        expected_audience: str,
        max_lifetime: timedelta = _MAX_CREDENTIAL_LIFETIME,
    ) -> None:
        if not expected_audience or not timedelta(0) < max_lifetime <= _MAX_CREDENTIAL_LIFETIME:
            raise ValueError("development credential verifier configuration is invalid")
        checked: dict[str, tuple[str, Ed25519PublicKey]] = {}
        for key_id, (agent_id, public_key) in trusted_keys.items():
            if (
                _KEY_ID_PATTERN.fullmatch(key_id) is None
                or not is_valid_agent_identity(agent_id)
                or not isinstance(public_key, Ed25519PublicKey)
            ):
                raise ValueError("development trust entry is invalid")
            checked[key_id] = (agent_id, public_key)
        if not checked:
            raise ValueError("development trust store must not be empty")
        self._trusted_keys = checked
        self._audience = expected_audience
        self._max_lifetime = max_lifetime

    def authenticate(self, credential: str, now: datetime) -> AuthenticatedCaller:
        if (
            not isinstance(credential, str)
            or not credential
            or len(credential) > 4096
            or now.tzinfo is None
            or now.utcoffset() is None
        ):
            raise AuthenticationError("signed development credential is invalid")
        try:
            header = jwt.get_unverified_header(credential)
            if (
                not isinstance(header, dict)
                or set(header) - {"alg", "kid", "typ"}
                or header.get("alg") != "EdDSA"
                or header.get("typ") != "JWT"
                or not isinstance(header.get("kid"), str)
            ):
                raise AuthenticationError("signed development credential is invalid")
            trusted = self._trusted_keys.get(header["kid"])
            if trusted is None:
                raise AuthenticationError("signed development credential is invalid")
            expected_agent_id, public_key = trusted
            claims: Any = jwt.decode(
                credential,
                public_key,
                algorithms=["EdDSA"],
                options={
                    "require": [
                        "iss",
                        "sub",
                        "aud",
                        "scope",
                        "workload",
                        "iat",
                        "exp",
                        "jti",
                    ],
                    "verify_aud": False,
                    "verify_exp": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                },
            )
        except AuthenticationError:
            raise
        except (jwt.PyJWTError, TypeError, ValueError, UnicodeError) as exc:
            raise AuthenticationError(
                "signed development credential is invalid"
            ) from exc

        if not isinstance(claims, dict) or set(claims) != {
            "iss",
            "sub",
            "aud",
            "scope",
            "workload",
            "iat",
            "exp",
            "jti",
        }:
            raise AuthenticationError("signed development credential claims are invalid")
        issued_at = claims["iat"]
        expires_at = claims["exp"]
        scopes = claims["scope"]
        if (
            claims["iss"] != expected_agent_id
            or claims["aud"] != self._audience
            or isinstance(issued_at, bool)
            or not isinstance(issued_at, (int, float))
            or not math.isfinite(issued_at)
            or isinstance(expires_at, bool)
            or not isinstance(expires_at, (int, float))
            or not math.isfinite(expires_at)
            or issued_at > now.timestamp()
            or expires_at <= now.timestamp()
            or expires_at <= issued_at
            or expires_at - issued_at > self._max_lifetime.total_seconds()
            or not isinstance(scopes, list)
            or not scopes
            or any(not isinstance(scope, str) for scope in scopes)
            or len(set(scopes)) != len(scopes)
            or not isinstance(claims["jti"], str)
        ):
            raise AuthenticationError("signed development credential claims are invalid")
        expected_workload_id = (
            "spiffe://runtime-shield/workload/"
            + expected_agent_id.rsplit("/", 1)[-1]
        )
        try:
            UUID(claims["jti"])
            caller = AuthenticatedCaller(
                user_id=claims["sub"],
                agent_id=claims["iss"],
                scopes=frozenset(scopes),
                audiences=frozenset({claims["aud"]}),
                expires_at=datetime.fromtimestamp(expires_at, timezone.utc),
                workload_id=claims["workload"],
            )
        except (TypeError, ValueError, OverflowError) as exc:
            raise AuthenticationError(
                "signed development credential identity is invalid"
            ) from exc
        if caller.workload_id != expected_workload_id:
            raise AuthenticationError("signed development workload is invalid")
        return caller

    def verify_request_signature(
        self,
        credential: str,
        payload: Mapping[str, Any],
        trace_id: str,
        signature: str,
        now: datetime,
    ) -> AuthenticatedCaller:
        caller = self.authenticate(credential, now)
        if _SIGNATURE_PATTERN.fullmatch(signature) is None:
            raise RequestSignatureError("signed A2A request is invalid")
        try:
            header = jwt.get_unverified_header(credential)
            _, public_key = self._trusted_keys[header["kid"]]
            encoded = signature.encode("ascii")
            raw_signature = base64.b64decode(
                encoded + b"==",
                altchars=b"-_",
                validate=True,
            )
            public_key.verify(
                raw_signature,
                _canonical_request_message(payload, trace_id),
            )
        except (
            InvalidSignature,
            KeyError,
            TypeError,
            ValueError,
            UnicodeError,
            binascii.Error,
        ) as exc:
            raise RequestSignatureError("signed A2A request is invalid") from exc
        return caller


def generate_agent_credentials(
    agent_id: str,
) -> tuple[AgentCredentialSigner, tuple[str, Ed25519PublicKey]]:
    """Create an ephemeral signing key and its receiver-side public trust entry."""
    if not is_valid_agent_identity(agent_id):
        raise ValueError("development agent identity is invalid")
    key_id = "dev-" + uuid4().hex
    private_key = Ed25519PrivateKey.generate()
    signer = AgentCredentialSigner(
        key_id=key_id,
        agent_id=agent_id,
        workload_id=(
            "spiffe://runtime-shield/workload/"
            + agent_id.rsplit("/", 1)[-1]
        ),
        private_key=private_key,
    )
    return signer, (key_id, private_key.public_key())


def load_agent_signer(
    *,
    key_id: str,
    agent_id: str,
    workload_id: str,
    private_key_pem: str,
) -> AgentCredentialSigner:
    try:
        private_key = serialization.load_pem_private_key(
            private_key_pem.encode("ascii"),
            password=None,
        )
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ValueError("development signing key could not be loaded") from exc
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("development signing key must use Ed25519")
    return AgentCredentialSigner(
        key_id=key_id,
        agent_id=agent_id,
        workload_id=workload_id,
        private_key=private_key,
    )


def load_trusted_agent_key(
    *,
    key_id: str,
    agent_id: str,
    public_key_pem: str,
) -> tuple[str, Ed25519PublicKey]:
    try:
        public_key = serialization.load_pem_public_key(
            public_key_pem.encode("ascii")
        )
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ValueError("development verification key could not be loaded") from exc
    if not isinstance(public_key, Ed25519PublicKey):
        raise ValueError("development verification key must use Ed25519")
    if _KEY_ID_PATTERN.fullmatch(key_id) is None or not is_valid_agent_identity(
        agent_id
    ):
        raise ValueError("development trust entry is invalid")
    return agent_id, public_key


def _canonical_request_message(
    payload: Mapping[str, Any], trace_id: str
) -> bytes:
    if not isinstance(payload, Mapping) or _TRACE_ID_PATTERN.fullmatch(trace_id) is None:
        raise ValueError("signed A2A request context is invalid")
    try:
        canonical = json.dumps(
            {"payload": payload, "trace_id": trace_id},
            separators=(",", ":"),
            sort_keys=True,
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("signed A2A request payload is invalid") from exc
    return _REQUEST_SIGNATURE_CONTEXT + canonical
