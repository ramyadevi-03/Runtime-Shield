"""Unit tests for live Keycloak JWT + SPIFFE SVID credential provider and A2A E2E wiring."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import jwt

from src.a2a.keycloak_credentials import (
    KeycloakCredentialError,
    KeycloakGatewayCredentialProvider,
    verify_spiffe_svid_file,
)
from src.a2a.live_e2e import LiveA2AConfig, build_live_executor
from src.a2a.tool_mapping import ConstrainedToolRequest


def _write_test_spiffe_pki(
    directory: Path,
    spiffe_id: str,
    now: datetime,
) -> tuple[Path, Path]:
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test SPIFFE CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Agent")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_id)]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_path = directory / "ca.crt"
    leaf_path = directory / "agent.crt"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    leaf_path.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    return leaf_path, ca_path


class KeycloakCredentialsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime.now(timezone.utc)
        self.target_agent = "spiffe://runtime-shield/sandbox-reader"
        self.workload_id = "spiffe://runtime-shield/workload/sandbox-reader"
        self.request = ConstrainedToolRequest(
            request_id="req-live-001",
            grant_id="grant-live-001",
            initiating_user_id="user-alice",
            source_agent_id="spiffe://runtime-shield/planner",
            target_agent_id=self.target_agent,
            audience="runtime-shield-jit",
            action="read_repository",
            resource="repo:runtime-shield/demo",
            tool_name="sandbox.read_repository",
            arguments={"repository": "runtime-shield/demo"},
            required_scopes=frozenset({"repository:read"}),
            delegated_scopes=frozenset({"repository:read"}),
            workload_identity=self.workload_id,
            expires_at=self.now + timedelta(minutes=5),
            trace_id="0123456789abcdef0123456789abcdef",
        )

    def test_verify_spiffe_svid_file_accepts_matching_san_and_rejects_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            leaf_path, ca_path = _write_test_spiffe_pki(Path(tmp), self.target_agent, self.now)
            pem = verify_spiffe_svid_file(
                svid_path=leaf_path,
                bundle_path=ca_path,
                expected_spiffe_id=self.target_agent,
                now=self.now,
            )
            self.assertIn("-----BEGIN CERTIFICATE-----", pem)

            with self.assertRaises(KeycloakCredentialError):
                verify_spiffe_svid_file(
                    svid_path=leaf_path,
                    bundle_path=ca_path,
                    expected_spiffe_id="spiffe://runtime-shield/agent/other",
                    now=self.now,
                )

    def test_keycloak_provider_verifies_jwks_jwt_and_spiffe_svid(self) -> None:
        signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signing_key.public_key()))
        jwk["kid"] = "kc-test-key-1"
        jwk["alg"] = "RS256"

        token = jwt.encode(
            {
                "iss": "https://localhost:8443/realms/master",
                "sub": "user-alice",
                "aud": "runtime-shield-jit",
                "workload_id": self.workload_id,
                "iat": int(self.now.timestamp()),
                "exp": int((self.now + timedelta(minutes=5)).timestamp()),
            },
            signing_key,
            algorithm="RS256",
            headers={"kid": "kc-test-key-1"},
        )

        with tempfile.TemporaryDirectory() as tmp:
            leaf_path, ca_path = _write_test_spiffe_pki(Path(tmp), self.target_agent, self.now)
            provider = KeycloakGatewayCredentialProvider(
                keycloak_url="https://localhost:8443",
                realm="master",
                expected_issuer="https://localhost:8443/realms/master",
                expected_audience="runtime-shield-jit",
                spiffe_cert_path=leaf_path,
                spiffe_bundle_path=ca_path,
                bearer_token=token,
                clock=lambda: self.now,
            )

            async def _fake_jwks() -> list[dict[str, object]]:
                return [jwk]

            with patch.object(provider, "_fetch_jwks", side_effect=_fake_jwks):
                cred = asyncio.run(provider.get_verified_credential(self.request))

            self.assertIsNotNone(cred)
            assert cred is not None
            self.assertEqual(cred.subject, "user-alice")
            self.assertEqual(cred.workload_id, self.workload_id)
            self.assertEqual(cred.workload_svid_id, self.target_agent)
            self.assertEqual(cred.verification_method, "keycloak_jwt+spiffe_svid")

    def test_build_live_executor_binds_read_only_sandbox_tool(self) -> None:
        config = LiveA2AConfig(
            gateway_base_url="http://127.0.0.1:8000",
            keycloak_url="https://localhost:8443",
            keycloak_realm="master",
            expected_issuer="https://localhost:8443/realms/master",
            expected_audience="runtime-shield-jit",
            spiffe_cert_path=Path("spire/certs/agent.crt"),
            spiffe_bundle_path=Path("spire/certs/ca.crt"),
            initiating_user_id="user-alice",
            source_agent_id="spiffe://runtime-shield/planner",
            target_agent_id=self.target_agent,
            bearer_token="header.payload.sig",
        )
        executor, mapping = build_live_executor(config)
        self.assertEqual(executor.endpoint, "http://127.0.0.1:8000/v1/tool/execute")
        self.assertEqual(mapping.tool_name, "sandbox.read_repository")
        self.assertFalse(mapping.synthetic)


if __name__ == "__main__":
    unittest.main()
