# End-to-End Testing Guide: Target-Bound Tokens (RFC 8707 / 9396) & Per-Agent SPIFFE IDs

This guide explains how to test both implementations from [AGENTIC_IDENTITY_CHANGES.md](./AGENTIC_IDENTITY_CHANGES.md) — from fast unit checks up to full end-to-end execution with **Keycloak**, **SPIRE**, **bridge.py**, and the **TypeScript MCP providers**.

---

## 1. Prerequisites

1. **Python 3.11+** with project dependencies installed:
   ```bash
   python3 -m venv .venv
   .venv/bin/pip install -r requirements.txt
   ```
2. **Node.js 20+ & npm** (to compile and run the TypeScript MCP servers in `src/`):
   ```bash
   npm install
   npm run build
   ```
3. **Docker & Docker Compose** (for full E2E with Keycloak, SPIRE, OPA, and OpenSandbox). Ensure certificates and `.env` are initialized per [README.md](../README.md):
   ```bash
   .venv/bin/python generate_certs.py
   .venv/bin/python generate_keycloak_tls.py
   docker compose up -d keycloak spire-server spire-agent opa
   ```

---

## 2. Phase A — Offline Unit & Build Verification (No Docker Required)

### 2.1 Python Unit Tests & Syntax Check
Run the RFC 8707, RFC 9396, and Per-Agent SPIFFE unit tests:

```bash
.venv/bin/pytest tests/test_jit_validation.py tests/test_spiffe_identity.py -v
```
*(If `pytest` is not installed, run them directly with Python:)*
```bash
python3 -c "
import tests.test_jit_validation as t1, tests.test_spiffe_identity as t2
for m in (t1, t2):
    for n in dir(m):
        if n.startswith('test_'):
            getattr(m, n)()
            print('PASS:', m.__name__, n)
"
python3 -m py_compile bridge.py src/jit_validation.py src/spiffe_identity.py
```

### 2.2 TypeScript Build & RFC 5280 X.509 Smoke Test
Compile `src/index.ts`, `src/tools/rbac.ts`, and `src/tools/spiffeAuth.ts`:

```bash
npm run build
```

Verify `resolveExpectedSpiffeId()` and real X.509 certificate validation in `dist/tools/spiffeAuth.js` using a temporary test cert signed by a separate CA (must fail) vs your CA (must pass):

```bash
# 1. Generate a temporary test CA + leaf cert with SAN URI:spiffe://runtime-shield/workload/filesystem-provider
mkdir -p /tmp/spiffe-test
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/spiffe-test/ca.key -out /tmp/spiffe-test/ca.crt -days 1 -subj "/CN=Test-SPIRE-CA"
cat > /tmp/spiffe-test/ext.cnf << 'EOF'
subjectAltName = URI:spiffe://runtime-shield/workload/filesystem-provider
EOF
openssl req -newkey rsa:2048 -nodes -keyout /tmp/spiffe-test/leaf.key -out /tmp/spiffe-test/leaf.csr -subj "/CN=fs-provider"
openssl x509 -req -in /tmp/spiffe-test/leaf.csr -CA /tmp/spiffe-test/ca.crt -CAkey /tmp/spiffe-test/ca.key -CAcreateserial -out /tmp/spiffe-test/leaf.crt -days 1 -extfile /tmp/spiffe-test/ext.cnf

# 2. Happy path: matching SPIFFE_EXPECTED_ID + valid CA bundle -> valid: true
SPIFFE_ENABLED=true LOCAL_DEV_MODE=false \
SPIFFE_EXPECTED_ID=spiffe://runtime-shield/workload/filesystem-provider \
SPIFFE_SVID_PATH=/tmp/spiffe-test/leaf.crt \
SPIFFE_BUNDLE_PATH=/tmp/spiffe-test/ca.crt \
node -e "import('./dist/tools/spiffeAuth.js').then(m => m.verifySpiffeIdentity().then(r => { console.log(r); if (!r.valid) process.exit(1); }))"

# 3. Negative test: mismatched SPIFFE_EXPECTED_ID -> valid: false
SPIFFE_ENABLED=true LOCAL_DEV_MODE=false \
SPIFFE_EXPECTED_ID=spiffe://runtime-shield/workload/keycloak-provider \
SPIFFE_SVID_PATH=/tmp/spiffe-test/leaf.crt \
SPIFFE_BUNDLE_PATH=/tmp/spiffe-test/ca.crt \
node -e "import('./dist/tools/spiffeAuth.js').then(m => m.verifySpiffeIdentity().then(r => { console.log(r); if (r.valid) process.exit(1); }))"

rm -rf /tmp/spiffe-test
```

---

## 3. Phase B — End-to-End Test: Target-Bound Tokens (RFC 8707 & RFC 9396)

### 3.1 Configure Keycloak & Environment
1. **Keycloak Audience Mapper:** In Keycloak (or `configure_keycloak.py`), ensure the `runtime-shield-jit` client scope includes an **Audience** protocol mapper (`oidc-audience-mapper`) or custom token-exchange mapper so the `resource` parameter (`https://mcp.runtime-shield.internal/filesystem-provider`, etc.) is echoed into the exchanged token's `aud` claim.
   - *Note:* If your Keycloak setup does not echo `resource` into `aud` yet, keep `RUNTIME_SHIELD_STRICT_RESOURCE_AUD=false` while testing basic exchange, and set it to `true` once the mapper is active.
2. **Enable strict flags in `.env` (or shell):**
   ```dotenv
   LOCAL_DEV_MODE=false
   RUNTIME_SHIELD_STRICT_RESOURCE_AUD=true
   RUNTIME_SHIELD_ENABLE_RAR=true
   RUNTIME_SHIELD_REQUIRE_RAR=true
   ```

### 3.2 Run Happy-Path E2E Token Exchange + Tool Call
1. Start the gateway:
   ```bash
   .venv/bin/python bridge.py
   ```
2. Trigger a `filesystem-provider` tool call (e.g., `list_directory` on `secure-experiment-zone/`) with a valid Keycloak user token.
3. **Verify in gateway logs (`bridge.py`):**
   - Look for:
     `🔄 JIT: Exchanging user token for downscoped 'tool:list_directory' token (Audience: runtime-shield-jit, Resource: https://mcp.runtime-shield.internal/filesystem-provider)`
     `🎟️ JIT Token Issued and verified (TTL: ...)`
4. **Verify in provider stderr (`src/index.ts` + `src/tools/rbac.ts`):**
   - `Expected Audience: 'https://mcp.runtime-shield.internal/filesystem-provider'`
   - `✅ [JIT Security Gateway] JIT Token verified successfully`

### 3.3 Run Negative E2E Tests (Must Fail Closed)
1. **Cross-Provider Token Replay:**
   - Capture a JIT token issued for `filesystem-provider` (`aud: https://mcp.runtime-shield.internal/filesystem-provider`).
   - Present that token directly to `keycloak-provider` (`RUNTIME_SHIELD_RESOURCE_URI=https://mcp.runtime-shield.internal/keycloak-provider`).
   - **Expected:** `src/tools/rbac.ts` throws `jwt audience invalid. expected: https://mcp.runtime-shield.internal/keycloak-provider`.
2. **RAR Tool Mismatch (RFC 9396):**
   - Present a token whose `authorization_details` has `tools: ["list_directory"]` to a `write_file` call.
   - **Expected:** `src/tools/rbac.ts` throws `Token authorization_details do not match tool 'write_file'`.
3. **`azp`-Only Token Rejection:**
   - Present a token that has `azp: "https://mcp.runtime-shield.internal/filesystem-provider"` but lacks `aud`.
   - **Expected:** Rejected with `Missing aud claim in JWT token` because `azp` fallback is disabled when `expectedResource` is set.

---

## 4. Phase C — End-to-End Test: Per-Agent Workload IDs (SPIFFE & RFC 5280)

### 4.1 Register Per-Provider Entries in SPIRE
Register distinct workload entries in `spire-server` matching `mcp-firewall.yaml`:

```bash
docker exec spire-server /opt/spire/bin/spire-server entry create \
  -spiffeID spiffe://runtime-shield/workload/filesystem-provider \
  -parentID spiffe://runtime-shield/spire/agent/x509pop/... \
  -selector unix:uid:10001

docker exec spire-server /opt/spire/bin/spire-server entry create \
  -spiffeID spiffe://runtime-shield/workload/keycloak-provider \
  -parentID spiffe://runtime-shield/spire/agent/x509pop/... \
  -selector unix:uid:10001
```
*(Or, for local disk-SVID testing, generate `spire/certs/<provider>.crt` signed by `spire/certs/ca.crt` with SAN `URI:spiffe://runtime-shield/workload/<provider>`.)*

### 4.2 Enable Strict Per-Agent SPIFFE Mode
```dotenv
SPIFFE_ENABLED=true
LOCAL_DEV_MODE=false
RUNTIME_SHIELD_PER_AGENT_SPIFFE=true
```

### 4.3 Run Happy-Path & Negative E2E Checks
1. **Provider Launch Env Check:**
   - Start `bridge.py` and confirm `build_provider_launch_spec()` injects:
     - `SPIFFE_EXPECTED_ID=spiffe://runtime-shield/workload/filesystem-provider` (for `filesystem-provider`)
     - `SPIFFE_EXPECTED_ID=spiffe://runtime-shield/workload/keycloak-provider` (for `keycloak-provider`)
2. **Provider Startup Attestation (`src/index.ts` → `src/tools/spiffeAuth.ts`):**
   - **Happy path:** Provider logs:
     `✅ SPIFFE Verification Active: Trusted Workload SVID verified: spiffe://runtime-shield/workload/<provider>`
   - **Wrong SVID / Spoofed Cert:** Point `SPIFFE_SVID_PATH` to a cert with a different SPIFFE ID or signed by a different CA.
     - **Expected:** Provider exits with code `1`:
       `❌ SPIFFE Attestation Failed: Local SVID SPIFFE ID '...' does not match expected workload '...'` (or `Local SVID failed cryptographic X.509 validation against trust bundle`).
   - **Missing Trust Bundle in Strict Mode:** Unset `SPIFFE_BUNDLE_PATH` while `SPIFFE_ENABLED=true` and `LOCAL_DEV_MODE=false`.
     - **Expected:** Provider exits with code `1`: `SPIFFE trust bundle is required in strict mode`.

---

## 5. Quick Verification Checklist

| Check | Expected Result |
|---|---|
| `pytest tests/test_jit_validation.py tests/test_spiffe_identity.py` | 8/8 tests pass |
| `npm run build` | Compiles `dist/` with 0 TypeScript errors |
| `bridge.py` token exchange | Sends `resource` (RFC 8707) and `authorization_details` (RFC 9396 when enabled) |
| Cross-provider JIT token replay | Rejected (`jwt audience invalid`) |
| Wrong-tool RAR token | Rejected (`Token authorization_details do not match tool`) |
| Provider SPIFFE attestation | Each provider verifies its own `SPIFFE_EXPECTED_ID` against `SPIFFE_BUNDLE_PATH` |
| Spoofed / wrong-CA / expired SVID | Provider refuses startup (exit code `1`) |

