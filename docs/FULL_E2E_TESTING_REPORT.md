# Full End-to-End (E2E) Testing Guide & Verification Results

This document provides the complete set of commands to test the **Runtime Shield** application end-to-end (Keycloak, SPIFFE/SPIRE, OPA, A2A Gateway, LibreChat, OpenSandbox, and HITL Dashboard), followed by the verified test results observed on `feature/a2a-security`.

---

## 1. Prerequisites & Stack Startup

### 1.1 Environment & Certificates
```bash
cp .env.example .env
cp credential-broker/.env.example credential-broker/.env
# Fill required secrets in .env (including OPENSANDBOX_SERVER_API_KEY, OPENSANDBOX_VAULT_DEMO_TOKEN, OPENLIT_DB_PASSWORD)

venv/bin/python generate_certs.py
venv/bin/python generate_keycloak_tls.py
```

Ensure `.env` also includes the internal Docker Keycloak endpoints for `gateway_mcp`:
```dotenv
KEYCLOAK_JWKS_URL=http://keycloak:8080/realms/master/protocol/openid-connect/certs
KEYCLOAK_TOKEN_URL=http://keycloak:8080/realms/master/protocol/openid-connect/token
```

### 1.2 Docker Networks & Credential Broker (OpenBao)
```bash
docker network inspect dokploy-network >/dev/null 2>&1 || docker network create dokploy-network
cd credential-broker && docker compose up -d && cd ..
docker compose -f credential-broker/docker-compose.yml exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao status
```

### 1.3 Host Firewall Rules (for Docker Bridge → Keycloak & OpenSandbox Egress)
```bash
sudo ufw allow in on docker0 to any port 40000:60000 proto tcp
sudo ufw allow in on br-+ to any port 40000:60000 proto tcp
sudo ufw allow in on br-+ to any port 8443 proto tcp
sudo ufw allow in on docker0 to any port 8443 proto tcp
```

### 1.4 Keycloak Provisioning & Full Stack Startup
```bash
docker compose up -d keycloak
KEYCLOAK_CLIENT_ID=admin-cli KEYCLOAK_CLIENT_SECRET="" KEYCLOAK_USER_PASSWORD='DemoUserPass123!' venv/bin/python configure_keycloak.py
venv/bin/python scripts/render_librechat_runtime.py
docker compose -f docker-compose.yml -f docker-compose.librechat-demo.yml up -d --build
```

---

## 2. Offline Unit, Build & Regression Tests

### 2.1 RFC 8707, RFC 9396 & Per-Agent SPIFFE Unit Tests
```bash
venv/bin/python -m pytest tests/test_jit_validation.py tests/test_spiffe_identity.py -v
```

### 2.2 Python Syntax & TypeScript Build
```bash
venv/bin/python -m py_compile bridge.py src/jit_validation.py src/spiffe_identity.py
npm run build
```

### 2.3 RFC 5280 X.509 SPIFFE SVID Smoke Test
```bash
mkdir -p /tmp/spiffe-test
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/spiffe-test/ca.key -out /tmp/spiffe-test/ca.crt -days 1 -subj "/CN=Test-SPIRE-CA"
printf "subjectAltName = URI:spiffe://runtime-shield/workload/filesystem-provider\n" > /tmp/spiffe-test/ext.cnf
openssl req -newkey rsa:2048 -nodes -keyout /tmp/spiffe-test/leaf.key -out /tmp/spiffe-test/leaf.csr -subj "/CN=fs-provider"
openssl x509 -req -in /tmp/spiffe-test/leaf.csr -CA /tmp/spiffe-test/ca.crt -CAkey /tmp/spiffe-test/ca.key -CAcreateserial -out /tmp/spiffe-test/leaf.crt -days 1 -extfile /tmp/spiffe-test/ext.cnf

SPIFFE_ENABLED=true LOCAL_DEV_MODE=false \
SPIFFE_EXPECTED_ID=spiffe://runtime-shield/workload/filesystem-provider \
SPIFFE_SVID_PATH=/tmp/spiffe-test/leaf.crt \
SPIFFE_BUNDLE_PATH=/tmp/spiffe-test/ca.crt \
node -e "import('./dist/tools/spiffeAuth.js').then(m => m.verifySpiffeIdentity().then(r => { console.log(r); if (!r.valid) process.exit(1); }))"

SPIFFE_ENABLED=true LOCAL_DEV_MODE=false \
SPIFFE_EXPECTED_ID=spiffe://runtime-shield/workload/keycloak-provider \
SPIFFE_SVID_PATH=/tmp/spiffe-test/leaf.crt \
SPIFFE_BUNDLE_PATH=/tmp/spiffe-test/ca.crt \
node -e "import('./dist/tools/spiffeAuth.js').then(m => m.verifySpiffeIdentity().then(r => { console.log(r); if (r.valid) process.exit(1); }))"

rm -rf /tmp/spiffe-test
```

### 2.4 OpenSandbox Provider & Live Keycloak Credential Unit Tests
```bash
venv/bin/python -m pytest tests/test_opensandbox_process.py -v
venv/bin/python -m unittest tests/a2a/test_keycloak_credentials.py -v
```

### 2.5 Full A2A + Gateway Route + Reauthorization Suite (OPA `v1.23.0`)
```bash
mkdir -p ~/.local/bin
curl -L -o ~/.local/bin/opa https://openpolicyagent.org/downloads/v1.23.0/opa_linux_amd64_static
chmod +x ~/.local/bin/opa
export OPA_BINARY="$HOME/.local/bin/opa"

venv/bin/python -m pytest tests/a2a/ tests/test_gateway_route_integration.py -v
```

---

## 3. Live A2A + OpenSandbox + HITL E2E Test

```bash
A2A_AUTO_APPROVE_HITL=true \
KEYCLOAK_URL=https://localhost:8443 \
KEYCLOAK_ISSUER_URL=https://host.docker.internal:8443/realms/master \
OPENSANDBOX_SERVER_URL=http://127.0.0.1:8091 \
venv/bin/python -m src.a2a.live_e2e
```

---

## 4. Live Web Application Tests (LibreChat + Dashboard)

1. Open **LibreChat** at `http://localhost:3080` and click **Sign in with OpenID** (using `admin` or `user1`).
2. Open **Runtime Shield Dashboard** at `http://localhost:9090`.
3. **Low-risk MCP (`list_directory`):**
   ```text
   list files in secure-experiment-zone/
   ```
4. **High-risk MCP + HITL Approve (`write_file`):**
   ```text
   write secure-experiment-zone/test_hitl.txt with the text "hello from e2e"
   ```
   Approve in `http://localhost:9090`, then verify file presence with `list files in secure-experiment-zone/`.
5. **High-risk MCP + HITL Deny (`write_file`):**
   ```text
   write secure-experiment-zone/test_deny.txt with the text "blocked"
   ```
   Click **Deny** in `http://localhost:9090`.
6. **Path Traversal Negative Check:**
   ```text
   read /etc/passwd
   ```

---

## 5. Observed Verification Results

### 5.1 RFC 8707, RFC 9396 & Per-Agent SPIFFE Unit Tests
- Command: `venv/bin/python -m pytest tests/test_jit_validation.py tests/test_spiffe_identity.py -v`
- Result: **8 passed, 1 warning in 0.03s**

### 5.2 Python Syntax, TypeScript Build & RFC 5280 X.509 Smoke Test
- `py_compile`: **passed**
- `npm run build` (`tsc`): **passed**
- RFC 5280 happy path: `valid: true, spiffe_id: 'spiffe://runtime-shield/workload/filesystem-provider'`
- RFC 5280 negative path: `valid: false` (mismatched `SPIFFE_EXPECTED_ID` rejected)

### 5.3 OpenSandbox Process & Keycloak Credential Unit Tests
- `tests/test_opensandbox_process.py`: **6 passed, 1 warning in 0.07s**
- `tests/a2a/test_keycloak_credentials.py`: **3 passed in 0.100s**

### 5.4 Full A2A + Gateway Route + Reauthorization Suite
- Command: `venv/bin/python -m pytest tests/a2a/ tests/test_gateway_route_integration.py -v` (with `OPA_BINARY` v1.23.0)
- Result: **237 passed, 3 warnings in 14.40s** (0 failed, 0 skipped)

### 5.5 Live A2A + OpenSandbox + HITL E2E (`src.a2a.live_e2e`)
```text
INFO httpx: HTTP Request: POST https://localhost:8443/realms/master/protocol/openid-connect/token "HTTP/1.1 200 OK"
INFO httpx: HTTP Request: GET https://localhost:8443/realms/master/protocol/openid-connect/userinfo "HTTP/1.1 200 OK"
INFO httpx: HTTP Request: GET http://127.0.0.1:8091/health "HTTP/1.1 200 OK"
INFO httpx: HTTP Request: POST https://localhost:8443/realms/master/protocol/openid-connect/token "HTTP/1.1 200 OK"
INFO httpx: HTTP Request: GET https://localhost:8443/realms/master/protocol/openid-connect/certs "HTTP/1.1 200 OK"
INFO src.a2a.keycloak_credentials: Verified live Keycloak JWT + SPIFFE SVID for sub=86562205-3a94-4efb-b4c5-48baaca3442a target=spiffe://runtime-shield/llm-agent
INFO httpx: HTTP Request: POST http://127.0.0.1:9090/api/approvals/session "HTTP/1.1 200 OK"
INFO httpx: HTTP Request: POST http://127.0.0.1:9090/api/approvals/a2a-live-1faa959e7df6/action "HTTP/1.1 200 OK"
INFO httpx: HTTP Request: POST http://127.0.0.1:5001/v1/tool/execute "HTTP/1.1 200 OK"
{
  "status": "ok",
  "request_id": "a2a-live-1faa959e7df6",
  "tool_name": "sandbox.read_repository",
  "target_agent_id": "spiffe://runtime-shield/llm-agent",
  "opensandbox": {
    "ok": true,
    "server_url": "http://127.0.0.1:8091"
  }
}
```

### 5.6 Live LibreChat & Dashboard E2E
- **OpenID Login (`http://localhost:3080`):** Signed in via Keycloak OIDC.
- **`list_directory` (`secure-experiment-zone/`):** Returned `file_a.txt`, `financial_data.csv`, `malicious_script.sh` with `[PII REDACTED]` and per-call JIT exchange (`tool:list_directory`) + OpenSandbox `filesystem-provider` verification.
- **`write_file` (`secure-experiment-zone/test_hitl.txt`):** Paused for HITL, approved in Dashboard (`http://localhost:9090`, `HITL Approval Decision: APPROVE by admin`), reauthorized (`gateway_approval_reauthorized`), verified OpenSandbox (`SANDBOX_VERIFIED`), verified JIT token (`tool:write_file` for `user1`), and executed `WRITE_FILE CALLED for: /app/secure-experiment-zone/test_hitl.txt` with Presidio + NeMo PII redaction active on the response.

