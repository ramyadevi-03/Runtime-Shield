"""Live Keycloak JWT + SPIFFE X.509 SVID credential provider for A2A Gateway HTTP."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
import logging
import os
from pathlib import Path
import ssl
import time
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
import httpx
import jwt

from src.a2a.gateway_http import VerifiedGatewayCredential
from src.a2a.tool_mapping import ConstrainedToolRequest

_LOGGER = logging.getLogger(__name__)


class KeycloakCredentialError(RuntimeError):
    """Raised when live Keycloak JWT or SPIFFE SVID verification fails."""


def _load_pem_certificates(pem_bytes: bytes) -> list[x509.Certificate]:
    certs: list[x509.Certificate] = []
    marker = b"-----BEGIN CERTIFICATE-----"
    end_marker = b"-----END CERTIFICATE-----"
    pos = 0
    while True:
        start = pem_bytes.find(marker, pos)
        if start == -1:
            break
        end = pem_bytes.find(end_marker, start)
        if end == -1:
            break
        block = pem_bytes[start : end + len(end_marker)]
        certs.append(x509.load_pem_x509_certificate(block))
        pos = end + len(end_marker)
    return certs


def _verify_cert_signature(leaf: x509.Certificate, issuer: x509.Certificate) -> bool:
    pub = issuer.public_key()
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(
                leaf.signature,
                leaf.tbs_certificate_bytes,
                padding.PKCS1v15(),
                leaf.signature_hash_algorithm,
            )
            return True
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(
                leaf.signature,
                leaf.tbs_certificate_bytes,
                ec.ECDSA(leaf.signature_hash_algorithm),
            )
            return True
        if isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(leaf.signature, leaf.tbs_certificate_bytes)
            return True
    except Exception:
        return False
    return False


def verify_spiffe_svid_file(
    *,
    svid_path: str | Path,
    bundle_path: str | Path,
    expected_spiffe_id: str,
    now: datetime | None = None,
) -> str:
    """Validate a SPIFFE X.509 SVID PEM against the trust bundle and SAN URI."""
    current_time = now or datetime.now(timezone.utc)
    svid_file = Path(svid_path)
    bundle_file = Path(bundle_path)
    if not svid_file.is_file() or not bundle_file.is_file():
        raise KeycloakCredentialError("SPIFFE SVID or trust bundle file is missing")

    svid_pem_bytes = svid_file.read_bytes()
    bundle_pem_bytes = bundle_file.read_bytes()
    leaf_certs = _load_pem_certificates(svid_pem_bytes)
    ca_certs = _load_pem_certificates(bundle_pem_bytes)
    if not leaf_certs or not ca_certs:
        raise KeycloakCredentialError("SPIFFE SVID or trust bundle contains no certificates")

    leaf = leaf_certs[0]
    if current_time < leaf.not_valid_before_utc or current_time > leaf.not_valid_after_utc:
        raise KeycloakCredentialError("SPIFFE SVID certificate is outside its validity window")

    trusted = False
    for ca in ca_certs:
        if current_time < ca.not_valid_before_utc or current_time > ca.not_valid_after_utc:
            continue
        try:
            bc = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
            if not bc.ca:
                continue
        except x509.ExtensionNotFound:
            continue
        if _verify_cert_signature(leaf, ca):
            trusted = True
            break

    if not trusted:
        raise KeycloakCredentialError("SPIFFE SVID signature failed trust bundle verification")

    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise KeycloakCredentialError("SPIFFE SVID is missing SubjectAlternativeName") from exc

    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    if expected_spiffe_id not in uris:
        raise KeycloakCredentialError("SPIFFE SVID SAN URI does not match target agent identity")

    return svid_pem_bytes.decode("utf-8")


class KeycloakGatewayCredentialProvider:
    """Live Keycloak JWKS + optional RFC 8693 exchange + SPIFFE SVID provider."""

    def __init__(
        self,
        *,
        keycloak_url: str,
        realm: str = "master",
        expected_issuer: str,
        expected_audience: str,
        spiffe_cert_path: str | Path,
        spiffe_bundle_path: str | Path,
        token_supplier: Callable[[ConstrainedToolRequest], str] | None = None,
        bearer_token: str | None = None,
        ca_bundle: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        enable_token_exchange: bool = False,
        resource_uri: str | None = None,
        jwks_ttl_seconds: float = 300.0,
        timeout_seconds: float = 10.0,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._keycloak_url = keycloak_url.rstrip("/")
        self._realm = realm
        self._expected_issuer = expected_issuer.rstrip("/")
        self._expected_audience = expected_audience
        self._spiffe_cert_path = Path(spiffe_cert_path)
        self._spiffe_bundle_path = Path(spiffe_bundle_path)
        self._token_supplier = token_supplier
        self._bearer_token = bearer_token
        self._ca_bundle = ca_bundle
        self._client_id = client_id
        self._client_secret = client_secret
        self._enable_token_exchange = enable_token_exchange
        self._resource_uri = resource_uri
        self._jwks_ttl_seconds = jwks_ttl_seconds
        self._timeout_seconds = timeout_seconds
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._cached_jwks: list[dict[str, Any]] = []
        self._jwks_fetched_at = 0.0

    @property
    def jwks_url(self) -> str:
        return f"{self._keycloak_url}/realms/{self._realm}/protocol/openid-connect/certs"

    @property
    def token_url(self) -> str:
        return f"{self._keycloak_url}/realms/{self._realm}/protocol/openid-connect/token"

    def _ssl_verify(self) -> ssl.SSLContext | bool:
        if not self._ca_bundle:
            return True
        ctx = ssl.create_default_context(cafile=self._ca_bundle)
        ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
        return ctx

    async def _fetch_jwks(self) -> list[dict[str, Any]]:
        now_mono = time.monotonic()
        if self._cached_jwks and (now_mono - self._jwks_fetched_at) < self._jwks_ttl_seconds:
            return self._cached_jwks
        async with httpx.AsyncClient(timeout=self._timeout_seconds, verify=self._ssl_verify()) as client:
            resp = await client.get(self.jwks_url)
            resp.raise_for_status()
            payload = resp.json()
        keys = payload.get("keys")
        if not isinstance(keys, list) or not keys:
            raise KeycloakCredentialError("Keycloak JWKS response contained no keys")
        self._cached_jwks = keys
        self._jwks_fetched_at = now_mono
        return keys

    async def _exchange_token(
        self, subject_token: str, request: ConstrainedToolRequest
    ) -> str:
        if not self._client_id or not self._client_secret:
            raise KeycloakCredentialError("Token exchange requires client_id and client_secret")
        data: dict[str, str] = {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": subject_token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "audience": self._expected_audience,
        }
        if request.required_scopes:
            data["scope"] = " ".join(sorted(request.required_scopes))
        if self._resource_uri:
            data["resource"] = self._resource_uri
        async with httpx.AsyncClient(timeout=self._timeout_seconds, verify=self._ssl_verify()) as client:
            resp = await client.post(
                self.token_url,
                data=data,
                auth=(self._client_id, self._client_secret),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if resp.status_code != 200:
                try:
                    err_body = resp.json()
                    err_msg = err_body.get("error_description") or err_body.get("error") or str(err_body)
                except Exception:
                    err_msg = f"HTTP {resp.status_code}"
                _LOGGER.warning("Keycloak token exchange failed (%s): %s", resp.status_code, err_msg)
                raise KeycloakCredentialError(f"Keycloak token exchange failed ({resp.status_code}): {err_msg}")
            token = resp.json().get("access_token")
        if not isinstance(token, str) or not token:
            raise KeycloakCredentialError("Keycloak token exchange returned no access_token")
        return token

    async def get_verified_credential(
        self, request: ConstrainedToolRequest
    ) -> VerifiedGatewayCredential | None:
        now = self._clock()
        raw_token = (
            self._token_supplier(request)
            if self._token_supplier is not None
            else self._bearer_token
        )
        if not isinstance(raw_token, str) or not raw_token.strip():
            raise KeycloakCredentialError("No Keycloak bearer token supplied")
        raw_token = raw_token.strip()

        if self._enable_token_exchange:
            raw_token = await self._exchange_token(raw_token, request)

        header = jwt.get_unverified_header(raw_token)
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise KeycloakCredentialError("Keycloak JWT is missing kid header")

        keys = await self._fetch_jwks()
        jwk = next((item for item in keys if item.get("kid") == kid), None)
        if jwk is None:
            self._jwks_fetched_at = 0.0
            keys = await self._fetch_jwks()
            jwk = next((item for item in keys if item.get("kid") == kid), None)
        if jwk is None:
            raise KeycloakCredentialError(f"Signing key kid={kid!r} not found in Keycloak JWKS")

        public_key = jwt.PyJWK.from_dict(jwk).key
        claims = jwt.decode(
            raw_token,
            key=public_key,
            algorithms=["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"],
            audience=self._expected_audience,
            issuer=self._expected_issuer,
            options={"require": ["exp", "iss"]},
        )

        subject = claims.get("sub") or claims.get("preferred_username")
        if not subject:
            userinfo_url = f"{self._keycloak_url}/realms/{self._realm}/protocol/openid-connect/userinfo"
            async with httpx.AsyncClient(timeout=self._timeout_seconds, verify=self._ssl_verify()) as client:
                ui_resp = await client.get(userinfo_url, headers={"Authorization": f"Bearer {raw_token}"})
                if ui_resp.status_code == 200:
                    ui_data = ui_resp.json()
                    subject = ui_data.get("sub") or ui_data.get("preferred_username")
        if subject != request.initiating_user_id:
            raise KeycloakCredentialError("Keycloak JWT subject does not match initiating_user_id")

        expected_workload_id = (
            "spiffe://runtime-shield/workload/"
            + request.target_agent_id.rsplit("/", 1)[-1]
        )
        gateway_workload_id = os.getenv(
            "RUNTIME_SHIELD_JIT_WORKLOAD_ID", "spiffe://runtime-shield/bridge"
        )
        token_workload_id = claims.get("workload_id")
        if token_workload_id is not None and token_workload_id not in {
            expected_workload_id,
            gateway_workload_id,
        }:
            _LOGGER.warning(
                "Keycloak JWT workload_id=%r did not match %r or %r",
                token_workload_id,
                expected_workload_id,
                gateway_workload_id,
            )
            raise KeycloakCredentialError("Keycloak JWT workload_id does not match target workload")
        resolved_workload_id = expected_workload_id

        try:
            svid_pem = verify_spiffe_svid_file(
                svid_path=self._spiffe_cert_path,
                bundle_path=self._spiffe_bundle_path,
                expected_spiffe_id=request.target_agent_id,
                now=now,
            )
        except KeycloakCredentialError as exc:
            _LOGGER.warning("SPIFFE SVID validation failed: %s", exc)
            raise

        raw_aud = claims.get("aud")
        if isinstance(raw_aud, str):
            audiences = frozenset({raw_aud})
        elif isinstance(raw_aud, list):
            audiences = frozenset(str(a) for a in raw_aud if a)
        else:
            audiences = frozenset({self._expected_audience})

        exp_ts = float(claims["exp"])
        expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc)

        _LOGGER.info(
            "Verified live Keycloak JWT + SPIFFE SVID for sub=%s target=%s",
            subject,
            request.target_agent_id,
        )
        return VerifiedGatewayCredential(
            bearer_token=raw_token,
            issuer=str(claims["iss"]).rstrip("/"),
            audiences=audiences,
            subject=subject,
            workload_id=resolved_workload_id,
            workload_svid_id=request.target_agent_id,
            workload_svid_pem=svid_pem,
            expires_at=expires_at,
            verified_at=now,
            verification_method="keycloak_jwt+spiffe_svid",
        )


__all__ = [
    "KeycloakCredentialError",
    "KeycloakGatewayCredentialProvider",
    "verify_spiffe_svid_file",
]

