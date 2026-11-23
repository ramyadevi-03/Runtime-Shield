# Runtime Shield

Runtime Shield is an identity-aware security gateway between AI agents and the tools they call. It checks the user, the workload, the policy, human approval, the sandbox and the credential boundary before any tool runs.

The local Compose deployment starts the standard **lifecycle server** (`opensandbox-server`). The gateway does not start the lifecycle server itself; it creates **sandboxes** through that server. High and critical profiles point at additional lifecycle-server deployments, each with its own OpenSandbox runtime profile.

**OpenSandbox is the primary execution plane.** Every local MCP provider gets its own OpenSandbox sandbox, created through the lifecycle API. The same code path works with a local OpenSandbox server and a remote one. The old Docker/bubblewrap/nsjail/Windows tiers remain only as an explicit development fallback.

---

## What happens on a tool call

```text
Agent / LibreChat
       │
       ▼
Runtime Shield gateway
       │
       ├── Keycloak OIDC: who is the user?
       ├── SPIFFE X.509: which workload is calling?
       ├── OPA: is this tool/resource allowed?
       ├── HITL: does an administrator approve?
       ├── OpenSandbox: create a sandbox and run the tool
       │     ├── one sandbox per MCP provider
       │     ├── pipe-mode PTY for stdio MCP
       │     ├── named workspace and database volumes
       │     ├── default-deny network
       │     └── resource limits and automatic renewal
       └── OpenLIT / OTel: record the trace
```

For the repository-read tool, the sandbox is short-lived and uses the OpenSandbox Credential Vault. For MCP providers, the sandbox is long-lived for the life of the gateway and is renewed automatically.

---

## OpenSandbox is used in two places

### 1. MCP provider sandboxes

Each configured provider is launched by `JailFactory` as an OpenSandbox sandbox:

- `filesystem-provider`
- `keycloak-provider`
- `database-provider`
- `scanner-provider`
- `system-monitor-provider`

The long-lived provider PTY runs as UID 10001 inside the OpenSandbox boundary. OpenSandbox also supports bubblewrap-isolated sessions for one-shot command execution inside a sandbox; that inner isolation is separate from the long-lived MCP provider channel. The sandbox uses a named workspace volume, a named database volume where needed, default-deny egress, and a pipe-mode PTY for MCP JSON-RPC over stdin/stdout/stderr. Locally the gateway connects directly to the sandbox execd channel; production uses the authenticated lifecycle-server proxy.

The provider environment is filtered. These are rejected at the sandbox boundary:

- `KEYCLOAK_CLIENT_SECRET`
- `RUNTIME_SHIELD_JIT_CLIENT_SECRET`
- provider API keys
- LLM API keys
- broker and egress tokens

The gateway performs the JIT token exchange. The sandbox receives only public Keycloak JWKS configuration and the short-lived provider-bound token for the call.

### 2. Repository-read sandbox

`sandbox.read_repository` creates a short-lived OpenSandbox sandbox for the fixed `runtime-shield/demo` repository read:

1. create the sandbox with default-deny network
2. write the credential into the OpenSandbox Credential Vault
3. write a script that contains no credential
4. run the script
5. the egress sidecar injects the bearer token only on the allowlisted host
6. return only repository content
7. destroy the sandbox

If the lifecycle server is unavailable, the tool returns HTTP 503. There is no silent local fallback.

---

## Risk-based sandbox profiles

The profile is selected from policy risk, never from agent-supplied arguments.

| Profile | Risk | Endpoint | Typical use |
|---|---:|---|---|
| `low` | 0–9 | standard lifecycle server | small read-only work |
| `standard` | 10–19 | standard lifecycle server | normal repository reads and provider work |
| `high` | 20–99 | dedicated high endpoint | sensitive or high-risk tools |
| `critical` | 100+ | dedicated critical endpoint | destructive or critical operations |

If a high or critical lifecycle URL is missing, the gateway uses the standard server with a clearly labelled `high-fallback` or `critical-fallback` profile. That keeps the elevated TTL, default-deny network, vault and HITL controls, but records `strong_isolation=false`. Set `OPENSANDBOX_ALLOW_HARDENED_FALLBACK=false` to restore strict fail-closed behaviour.

### Where the high and critical endpoints come from

`OPENSANDBOX_HIGH_SERVER_URL` and `OPENSANDBOX_CRITICAL_SERVER_URL` are **not created by the local Compose stack**. They are addresses of separate OpenSandbox lifecycle servers that you deploy yourself. OpenSandbox's secure runtime is a server-wide setting, so one process cannot offer both `runsc` and Kata from the same endpoint.

Typical setup:

| Endpoint | OpenSandbox server config | Purpose |
|---|---|---|
| `OPENSANDBOX_SERVER_URL` | `[secure_runtime] type = ""` (runc) | low/standard |
| `OPENSANDBOX_HIGH_SERVER_URL` | `[secure_runtime] type = "kata"` and `docker_runtime = "kata-runtime"` or Kubernetes `kata-qemu` | high |
| `OPENSANDBOX_CRITICAL_SERVER_URL` | `[secure_runtime] type = "firecracker"` and Kubernetes `kata-fc` | critical |

Set the values in the root `.env`:

```dotenv
OPENSANDBOX_HIGH_SERVER_URL=https://opensandbox-high.example.com
OPENSANDBOX_HIGH_SERVER_API_KEY=<high-server-key>
OPENSANDBOX_CRITICAL_SERVER_URL=https://opensandbox-critical.example.com
OPENSANDBOX_CRITICAL_SERVER_API_KEY=<critical-server-key>
```

For the production profile, put the same values in `deploy/production/.env.example` -> `.env` (root). Compose reads `.env` by default and passes the variables into the gateway. For a bare Python process, export them in the shell or let `load_dotenv()` read the root `.env`.

If the URL is blank, the request uses `high-fallback` / `critical-fallback` on the standard server by default, and records that stronger runtime isolation was not available. Set `OPENSANDBOX_ALLOW_HARDENED_FALLBACK=false` to make missing elevated endpoints fail closed. If the URL is set but its API key is missing, the request fails closed instead of guessing a key.



A local broker fallback is available only with:

```dotenv
RUNTIME_SHIELD_SANDBOX_BACKEND=local
```

It is an explicit development choice. High and critical profiles cannot be downgraded to it.

---

## Local deployment

### Prerequisites

- Linux with Docker Engine and Docker Compose v2.24+
- Python 3.11+ for the setup helper
- at least 4 GB RAM recommended for the full stack

### Fresh unzip is not one command

A fresh unzip intentionally does not contain `.env`, `keycloak-tls/`, `spire/certs/` or `librechat.runtime.yaml`. Running `docker compose up` immediately fails on required environment variables, certificates or the LibreChat runtime file. The full first-run sequence is:

```bash
# 1. Environment files
cp .env.example .env
cp credential-broker/.env.example credential-broker/.env
# Fill every required value. Use strong random secrets.

# 2. Certificates
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python generate_certs.py
.venv/bin/python generate_keycloak_tls.py

# 3. Docker network
docker network inspect dokploy-network >/dev/null 2>&1 || docker network create dokploy-network

# 4. Broker/OpenBao
cd credential-broker
docker compose up -d
# Complete OpenBao init/unseal/AppRole as described in docs/DEPLOYMENT.md.
cd ..

# 5. Keycloak clients (Keycloak must be running)
docker compose up -d keycloak
.venv/bin/python configure_keycloak.py --librechat-oidc-only
.venv/bin/python configure_keycloak.py --jit-only

# 6. Rendered LibreChat config
.venv/bin/python scripts/render_librechat_runtime.py

# 7. Full stack
docker compose -f docker-compose.yml -f docker-compose.librechat-demo.yml up -d --build
```

The commands after step 4 assume the `.env` and broker configuration are complete. For the exact OpenBao role/KV steps see [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).

### Minimum values to start

The root `.env` must have non-empty values for these variables before Compose can start. Temporary values are acceptable for the three Keycloak secrets because `configure_keycloak.py` overwrites them later.

| Variable | Minimum |
|---|---|
| `KEYCLOAK_ADMIN_PASSWORD` | strong password |
| `KEYCLOAK_HTTPS_KEY_STORE_PASSWORD` | at least 16 characters; used by `generate_keycloak_tls.py` |
| `JWT_SECRET` | strong random |
| `JWT_REFRESH_SECRET` | strong random |
| `CREDS_KEY` | 64 hex characters |
| `CREDS_IV` | 32 hex characters |
| `OPENID_CLIENT_SECRET` | temporary non-empty value; replaced by Keycloak setup |
| `OPENID_SESSION_SECRET` | strong random |
| `RUNTIME_SHIELD_JIT_CLIENT_SECRET` | temporary non-empty value; replaced by Keycloak setup |
| `RUNTIME_SHIELD_MCP_CLIENT_SECRET` | temporary non-empty value; replaced by Keycloak setup |
| `RUNTIME_SHIELD_GATEWAY_API_KEY` | strong random |
| `RUNTIME_SHIELD_FS_PROVIDER_TOKEN` | strong random |
| `BROKER_DEV_AGENT_SECRET` | 32+ random; same in broker `.env` |
| `BROKER_DEV_EGRESS_SECRET` | 32+ random; same in broker `.env` |
| `RUNTIME_SHIELD_EGRESS_EXECUTOR_TOKEN` | strong random |
| `OPENSANDBOX_SERVER_API_KEY` | strong random |
| `OPENSANDBOX_VAULT_DEMO_TOKEN` | 32+ random |
| `OPENLIT_DB_PASSWORD` | strong random |

Recommended but not strictly required for the stack to start:

- `DASHBOARD_API_KEY`
- `OPENID_CLIENT_ID` and the Keycloak issuer/JWKS/token URLs when using non-default hostnames
- `OPENSANDBOX_HIGH_SERVER_URL` / `OPENSANDBOX_CRITICAL_SERVER_URL` — now optional because the labelled hardened fallback is the default
- model-provider API keys — optional for the deterministic demo

Broker `.env` minimum:

| Variable | Minimum |
|---|---|
| `BROKER_DEV_AGENT_SECRET` | same value as the root `.env` |
| `BROKER_DEV_EGRESS_SECRET` | same value as the root `.env` |
| `BROKER_DEV_ADMIN_SECRET` | unique 32+ random |

`OPENBAO_ROLE_ID` and `OPENBAO_SECRET_ID` are required for the broker-backed `github.read_repository` tool, but the gateway stack can start before they are provisioned. Complete the OpenBao initialization/unseal/AppRole steps before testing that tool.

Generate values with:

```bash
openssl rand -hex 32    # CREDS_KEY, random secrets
openssl rand -hex 16    # CREDS_IV
openssl rand -base64 32 # passwords/tokens
```

### Start

The first build creates `runtime-shield-provider:opensandbox`. The gateway then creates one OpenSandbox sandbox per MCP provider.

### Verify

```bash
docker compose ps
docker ps --format '{{.Names}} {{.Image}}' | grep sandbox
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5001/v1/models
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9090/api/policy/status
```

Expected:

- gateway: `200`
- dashboard: `200`
- LibreChat: `http://localhost:3080`
- OpenLIT: `http://localhost:3000`
- OpenSandbox health: `http://127.0.0.1:8091/health`
- one `runtime-shield-provider:opensandbox` container per provider
- stopping the gateway destroys its provider sandboxes; the Compose stack allows 90 seconds for that cleanup

The browser runbook with embedded screenshots is [`Full_Replication_and_Running_Steps.docx`](Full_Replication_and_Running_Steps.docx).

### Windows

A Windows gateway uses OpenSandbox by default. The native `WindowsJailer` (Job Object + restricted token) is used only with `RUNTIME_SHIELD_PROVIDER_BACKEND=legacy`.

The five built-in MCP providers are Linux programs, so they run in Linux OpenSandbox sandboxes even when the user or gateway is on Windows. That is expected: the sandbox does not have to match the client OS.

OpenSandbox also has a Windows **guest** profile, but it is not a native Windows container. It runs a Windows guest inside a Linux KVM/QEMU container (`dockur/windows`) and requires:

- `/dev/kvm`
- `/dev/net/tun`
- at least 2 CPUs, 4 GB RAM and 64 GB disk
- a Linux host or Kubernetes cluster with KVM

That is a separate Windows guest tool profile, not the default provider image. The current VPS cannot run it because it has no `/dev/kvm`.

### Local OpenSandbox note

The local OpenSandbox server uses the Docker socket. That is root-equivalent on the host and is suitable for development and demonstration, not multi-tenant production. The production profile does not run the local OpenSandbox server; it uses a remote lifecycle endpoint.

---

## Production deployment

Use the hardened single-host profile:

```bash
cp deploy/production/.env.example .env
chmod 600 .env
# Fill every value.

docker compose \
  -f docker-compose.yml \
  -f deploy/production/docker-compose.prod.yml \
  up -d --build
```

The production profile:

- publishes only Caddy `80/443`
- uses PostgreSQL for Keycloak
- requires MongoDB authentication
- disables the local OpenSandbox server and demo upstreams
- points the gateway at a remote OpenSandbox lifecycle server
- adds TLS, security headers and OpenLIT Basic Auth at the edge
- applies restart policies, health checks, resource limits and log rotation

Full instructions, Keycloak client details and production boundaries are in [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).

### Production boundaries

This is a hardened single-host baseline, not an HA design. For real production, use managed PostgreSQL, MongoDB and ClickHouse, external Keycloak/OpenBao, and a remote OpenSandbox on Kubernetes with Kata or Firecracker. OpenSandbox gVisor mode is not compatible with the egress Credential Vault; use Kata, Firecracker or Kubernetes for that combination.

---

## Configuration

Important OpenSandbox settings:

```dotenv
RUNTIME_SHIELD_SANDBOX_BACKEND=opensandbox
RUNTIME_SHIELD_PROVIDER_BACKEND=opensandbox
OPENSANDBOX_PROVIDER_PROFILE=standard
OPENSANDBOX_PROVIDER_IMAGE=runtime-shield-provider:opensandbox
OPENSANDBOX_SERVER_URL=http://opensandbox-server:8090
OPENSANDBOX_SERVER_API_KEY=<secret>
OPENSANDBOX_PROVIDER_TIMEOUT_SECONDS=900
OPENSANDBOX_PROVIDER_USE_SERVER_PROXY=true
OPENSANDBOX_WORKSPACE_VOLUME=runtime-shield-workspace
OPENSANDBOX_DATABASE_VOLUME=runtime-shield-database
```

The local Compose stack uses the authenticated server proxy with loopback-published sandbox ports for Docker Desktop compatibility. Provider sandboxes are created with a 900-second TTL and renewed automatically while the provider runs. Repository-read sandboxes use the shorter TTL in their profile.

Set `RUNTIME_SHIELD_PROVIDER_BACKEND=legacy` only for explicit air-gapped development. It enables the old local tiers and the old filesystem container, and it is never selected automatically when OpenSandbox is unavailable.

---

## Security invariants

- The project directory is never writable by a provider.
- Writable paths are limited to the named workspace volume and provider scratch volume.
- Provider network access is default-deny. Only `keycloak-provider` gets the Keycloak endpoint.
- The gateway checks HITL before execution, not after.
- OpenSandbox is health-checked before a high-risk operation.
- Secret-bearing environment variables are rejected at the sandbox boundary.
- The repository-read script contains no credential.
- The Credential Vault injects the token only on the allowlisted outbound request.
- A missing or unavailable sandbox fails closed.
- Tracing is fail-open: a collector outage does not block enforcement.

Known limits:

- OpenSandbox 1.2.1 emits metrics, not server-side lifecycle trace spans; the gateway creates client-side sandbox spans.
- The Credential Vault is an outbound HTTP injector, not a general secret store.
- A static upstream credential already delivered cannot be revoked by deleting the vault.
- The local OpenSandbox Docker-socket control plane is not a multi-tenant boundary.
- Real gVisor/Kata/Kubernetes and Windows validation need their target environments.

See [`docs/SECURITY_VALIDATION.md`](docs/SECURITY_VALIDATION.md) for the external test plan.

---

## Tests

```bash
python -m pytest -q
cd credential-broker
docker compose --profile test run --build --rm test
```

Current local result:

- **98 root tests passed**
- **11 broker tests passed**

The tests cover provider sandbox selection, secret rejection, pipe-mode streams, risk profiles, fail-closed behaviour, OPA/HITL, credential tools and the existing sandbox security invariants.

Compose validation:

```bash
docker compose --env-file deploy/production/.env.example config --quiet
docker compose \
  -f docker-compose.yml \
  -f deploy/production/docker-compose.prod.yml \
  --env-file deploy/production/.env.example config --quiet
```

---

## Repository layout

```text
bridge.py                       gateway, auth, OPA, HITL and tool routing
jail_factory.py                 OpenSandbox-first factory + explicit legacy tiers
src/opensandbox_process.py      OpenSandbox provider sandbox + pipe-mode PTY
src/opensandbox_backend.py      repository-read sandbox + Credential Vault
src/sandbox_profiles.py         risk-based lifecycle profiles
src/observability.py            OpenLIT/OTel spans and redaction
observability/                  OpenSandbox server and collector config
deploy/production/              production Compose overlay and Caddy
tests/                          unit, security and integration tests
docs/ARCHITECTURE.md            architecture and onboarding detail
docs/DEPLOYMENT.md              local, broker, OpenSandbox and production deployment
docs/SECURITY_VALIDATION.md     external validation plan
Full_Replication_and_Running_Steps.docx  verified browser runbook
```

---

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Deployment and operations](docs/DEPLOYMENT.md)
- [Security validation](docs/SECURITY_VALIDATION.md)
- [Verified browser runbook](Full_Replication_and_Running_Steps.docx)

The old direct-Docker tier is intentionally named `LegacyDockerJailer` in the code. “OpenSandbox” in the runtime path always means a sandbox created through the OpenSandbox lifecycle API.
