# A2A Live & Offline Testing Procedure

This guide explains how to test the A2A Gateway reauthorization fix, live Keycloak + SPIFFE credential verification, and real OpenSandbox execution.

---

## 1. Offline Unit & Regression Tests (No Docker Required)

### 1.1 Run the Keycloak + SPIFFE Credential Unit Tests
These tests use `unittest` and run directly with `venv/bin/python`:

```bash
venv/bin/python -m unittest tests/a2a/test_keycloak_credentials.py -v
```

Expected: `Ran 3 tests ... OK`.

### 1.2 Syntax Check Modified Modules
```bash
venv/bin/python -m py_compile \
  src/a2a/gateway_adapter.py \
  src/a2a/runtime_shield_gateway.py \
  src/gateway_route.py \
  src/a2a/keycloak_credentials.py \
  src/a2a/live_e2e.py \
  tests/a2a/test_gateway_adapter.py \
  tests/a2a/test_keycloak_credentials.py
```

### 1.3 Full A2A Pytest Suite (including Reauthorization Regression)
Ensure `pytest` is installed in your virtual environment (`pip install pytest`), then run:

```bash
pytest tests/a2a/ -v
pytest tests/test_gateway_route_integration.py -v
```

Verify `test_reauthorization_hitl_required_denies_instead_of_looping` passes.

---

## 2. Live E2E Testing (Keycloak + SPIFFE + OpenSandbox)

### 2.1 Prerequisites
1. Ensure `.env`, `spire/certs/`, and `keycloak-tls/` are initialized per [README.md](../README.md):
   ```bash
   venv/bin/python generate_certs.py
   venv/bin/python generate_keycloak_tls.py
   ```
2. Start the required services (including `opensandbox-server`, `keycloak`, `spire-server`, `spire-agent`, `opa`, and `gateway`):
   ```bash
   docker compose up -d keycloak spire-server spire-agent opa opensandbox-server gateway
   ```
3. Configure Keycloak clients & JIT scopes if not already done:
   ```bash
   venv/bin/python configure_keycloak.py --jit-only
   ```

### 2.2 Run the Live A2A OpenSandbox E2E Harness
`src/a2a/live_e2e.py` loads `.env` automatically, logs in to Keycloak (`admin-cli` by default, using `KEYCLOAK_ADMIN_PASSWORD` or `A2A_KEYCLOAK_USERNAME`/`A2A_KEYCLOAK_PASSWORD`), extracts `sub`, exchanges the token via RFC 8693, validates the SPIFFE SVID (`spire/certs/llm-agent.crt`), and optionally auto-approves HITL when `A2A_AUTO_APPROVE_HITL=true`:

```bash
A2A_AUTO_APPROVE_HITL=true \
KEYCLOAK_URL=https://localhost:8443 \
KEYCLOAK_ISSUER_URL=https://host.docker.internal:8443/realms/master \
OPENSANDBOX_SERVER_URL=http://127.0.0.1:8091 \
venv/bin/python -m src.a2a.live_e2e
```

*(Defaults: `A2A_GATEWAY_URL=http://127.0.0.1:5001`, `A2A_DASHBOARD_URL=http://127.0.0.1:9090`, `A2A_TARGET_AGENT_ID=spiffe://runtime-shield/llm-agent`, `SPIFFE_SVID_PATH=spire/certs/llm-agent.crt`.)*

**Expected output:**
- `opensandbox_health_check()` succeeds against `OPENSANDBOX_SERVER_URL`.
- `KeycloakGatewayCredentialProvider` verifies the live Keycloak JWT via JWKS and validates the SPIFFE X.509 SVID against `SPIFFE_BUNDLE_PATH`.
- `GatewayHttpToolExecutor` dispatches `sandbox.read_repository` to `http://127.0.0.1:5001/v1/tool/execute`.
- The script prints JSON with `"status": "ok"`, `"tool_name": "sandbox.read_repository"`, and OpenSandbox health metadata.

### 2.4 Negative Verification Checks
1. **Untrusted / Mismatched SPIFFE SAN:** Point `A2A_TARGET_AGENT_ID` to a different SPIFFE ID not present in `SPIFFE_SVID_PATH` -> fails closed with `gateway_credentials_unavailable`.
2. **Invalid / Expired Keycloak Token:** Pass an expired or wrong-audience token in `A2A_USER_TOKEN` -> fails closed before any HTTP request reaches `bridge.py`.
3. **OpenSandbox Unavailable:** Stop `opensandbox-server` and run `venv/bin/python -m src.a2a.live_e2e` -> fails closed on `opensandbox_health_check()` without executing on the host.

