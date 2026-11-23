# Deployment and Operations

This document covers the production deployment, the local full-stack deployment, the credential broker, OpenSandbox/OpenLIT tracing and the integration changelog. For architecture, see [ARCHITECTURE.md](ARCHITECTURE.md). For validation gaps, see [SECURITY_VALIDATION.md](SECURITY_VALIDATION.md).

## Current runtime: OpenSandbox is primary

The local Compose deployment starts the standard **lifecycle server** (`opensandbox-server`). The gateway does not start the lifecycle server itself; it creates **sandboxes** through that server. High and critical profiles point at additional lifecycle-server deployments, each with its own OpenSandbox runtime profile.

The current runtime creates every local MCP provider as its own OpenSandbox sandbox through the lifecycle API. `JailFactory` defaults to `RUNTIME_SHIELD_PROVIDER_BACKEND=opensandbox`; `src/opensandbox_process.py` starts the provider through execd pipe mode with separate stdin/stdout/stderr. The provider runs as UID 10001 inside the OpenSandbox boundary, uses a named workspace volume (and a database volume for `database-provider`), has default-deny egress, and is renewed automatically while it runs. OpenSandbox also supports bubblewrap-isolated sessions for one-shot command execution inside a sandbox; that inner isolation is separate from the long-lived MCP provider channel.

The old direct-Docker, bubblewrap, nsjail, Landlock and Windows tiers are available only with `RUNTIME_SHIELD_PROVIDER_BACKEND=legacy`. They are not selected automatically if OpenSandbox is unavailable. The legacy filesystem HTTP container is under the Compose profile `legacy`.

Risk profiles select the lifecycle endpoint:

| Profile | Risk | Endpoint |
|---|---:|---|
| low | 0–9 | standard |
| standard | 10–19 | standard |
| high | 20–99 | `OPENSANDBOX_HIGH_SERVER_URL` |
| critical | 100+ | `OPENSANDBOX_CRITICAL_SERVER_URL` |

High and critical requests use a dedicated endpoint when configured. If the URL is missing, they use the standard server with the labelled `high-fallback` / `critical-fallback` profile by default. The fallback keeps the elevated TTL, network/vault/HITL controls and records `strong_isolation=false`. Set `OPENSANDBOX_ALLOW_HARDENED_FALLBACK=false` to restore strict fail-closed behaviour. A configured URL with a missing key still fails closed. The local broker is never used for elevated profiles.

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

If the URL is blank, the default is the labelled hardened-standard fallback. If the URL is set but the key is missing, the request fails closed. For a local functional test you can point both at the local server, but that does **not** give you Kata/Firecracker isolation.



Provider sandbox settings:

```dotenv
RUNTIME_SHIELD_PROVIDER_BACKEND=opensandbox
OPENSANDBOX_PROVIDER_IMAGE=runtime-shield-provider:opensandbox
OPENSANDBOX_PROVIDER_TIMEOUT_SECONDS=900
OPENSANDBOX_PROVIDER_USE_SERVER_PROXY=true
OPENSANDBOX_WORKSPACE_VOLUME=runtime-shield-workspace
OPENSANDBOX_DATABASE_VOLUME=runtime-shield-database
```

The provider image is built by the `opensandbox-provider-image` Compose service. The local Compose stack uses the authenticated server proxy with loopback-published sandbox ports for Docker Desktop compatibility; production also uses the authenticated server proxy. Provider environments reject client secrets and API keys at the sandbox boundary. The gateway performs JIT exchange and gives the sandbox only public JWKS configuration and the short-lived token.

The sections below retain the detailed broker, OpenLIT and historical local-integration notes. Where they describe the old dedicated filesystem container or direct-Docker provider, treat that as the explicit legacy path, not the default.

## Production deployment

This repository ships a hardened single-host Compose baseline in `deploy/production/`. It is intended for a dedicated Linux host behind a TLS reverse proxy, not for a shared laptop or a multi-tenant cluster. For multi-tenant or high-availability deployments use Kubernetes, managed PostgreSQL/MongoDB/ClickHouse, an external Keycloak and a remote OpenSandbox lifecycle service.

### What the production profile changes

- Only the edge proxy publishes ports (80/443). Gateway, LibreChat, Keycloak, OpenLIT, ClickHouse and the OTel collector are internal.
- Keycloak uses PostgreSQL instead of the development H2 file database.
- MongoDB requires authentication.
- LibreChat registration and debug OIDC logging are disabled.
- The local OpenSandbox server and the demo vault/dummy upstreams are disabled. The gateway uses a remote OpenSandbox lifecycle server over HTTPS.
- Caddy terminates TLS for the chat, gateway/dashboard, API, Keycloak and OpenLIT hostnames.
- Resource limits, restart policies, health checks and log rotation are applied.
- Application code and policy are not changed by the profile.

### Prerequisites

- A dedicated Linux host with Docker Engine and Docker Compose v2.24+.
- DNS records for `chat`, `shield`, `api`, `auth` and `trace` under one domain, pointing at the host.
- Inbound TCP 80 and 443 only.
- A remote OpenSandbox lifecycle server with the Credential Vault/egress sidecar enabled.
- The credential-broker/OpenBao stack deployed first if the brokered GitHub tool is required.
- SPIRE server/agent TLS and SVID bootstrap material provisioned for the host. The repository's demo certificates are not production PKI.
- A writable `secure-experiment-zone/` directory for the filesystem provider, owned so UID 10001 can write it (for example `chown root:10001` + mode `775`).
- A secret manager or a root-owned `.env` with mode `0600`. Do not commit it.

### Configure

```bash
cp deploy/production/.env.example .env
chmod 600 .env
# Fill every value. Generate strong random secrets; never reuse demo values.
set -a; . ./.env; set +a
```

Set at least:

```dotenv
RUNTIME_SHIELD_DOMAIN=example.com
ACME_EMAIL=ops@example.com
KEYCLOAK_ADMIN_PASSWORD=<strong random>
KEYCLOAK_CLIENT_ID=admin-cli
KEYCLOAK_PUBLIC_URL=https://auth.example.com
KEYCLOAK_DB_PASSWORD=<strong random>
MONGO_ROOT_USERNAME=runtime_shield
MONGO_ROOT_PASSWORD=<strong random>
JWT_SECRET=<strong random>
JWT_REFRESH_SECRET=<strong random>
CREDS_KEY=<64 hex characters>
CREDS_IV=<32 hex characters>
OPENID_CLIENT_SECRET=<strong random>
OPENID_SESSION_SECRET=<strong random>
RUNTIME_SHIELD_MCP_CLIENT_SECRET=<strong random>
RUNTIME_SHIELD_GATEWAY_API_KEY=<strong random>
RUNTIME_SHIELD_FS_PROVIDER_TOKEN=<strong random>
DASHBOARD_API_KEY=<strong random>
OPENSANDBOX_SERVER_URL=https://opensandbox.example.com
OPENSANDBOX_SERVER_API_KEY=<strong random>
OPENSANDBOX_VAULT_DEMO_TOKEN=<strong random>
OPENSANDBOX_VAULT_TARGET_HOST=api.example.com
OPENSANDBOX_VAULT_TARGET_IP=<resolved IP>
OPENSANDBOX_VAULT_TARGET_PORT=443
OPENLIT_DB_PASSWORD=<strong random>
OPENLIT_BASIC_AUTH_USER=admin
OPENLIT_BASIC_AUTH_HASH=<caddy bcrypt hash>
```

Generate the Caddy password hash with:

```bash
docker run --rm caddy:2.8-alpine caddy hash-password --plaintext '<password>'
```

### Deploy

```bash
# 1. Broker/OpenBao networks and services (only if the brokered tool is used).
cd credential-broker
docker compose up -d
cd ..

# 2. Runtime Shield production stack.
docker compose \
  -f docker-compose.yml \
  -f deploy/production/docker-compose.prod.yml \
  up -d --build

# 3. Prepare the JIT exchange client, scopes and mappers once.
#    Create the LibreChat browser client manually with the production redirect
#    URI as described above; do not use --librechat-oidc-only in production.
set -a; . ./.env; set +a
KEYCLOAK_URL=https://auth.${RUNTIME_SHIELD_DOMAIN} KEYCLOAK_REALM=master \
  python configure_keycloak.py --jit-only

# 4. Reload the services that read the generated secrets.
docker compose \
  -f docker-compose.yml \
  -f deploy/production/docker-compose.prod.yml \
  up -d --force-recreate gateway chatbot
```

The included `configure_keycloak.py` helper is a local-demo tool: its LibreChat client path hardcodes `http://localhost:3080` as the redirect URI. For production, create the LibreChat OIDC client in Keycloak manually with:

```text
Client ID:                 runtime-shield-librechat
Valid redirect URI:        https://chat.<domain>/oauth/openid/callback
Web origin:                https://chat.<domain>
Client authentication:     on
```

Copy its secret into `OPENID_CLIENT_SECRET` in `.env`. Configure the Runtime Shield MCP client with redirect `https://chat.<domain>/api/mcp/runtime-shield-hitl/oauth/callback` and web origin `https://chat.<domain>`. The JIT client, scopes and mappers can still be created by the helper if its hardcoded localhost redirect is acceptable for the service-account client; otherwise create them manually with the production hostnames.

The production overlay disables the local OpenSandbox server and the demo upstreams. If `RUNTIME_SHIELD_SANDBOX_BACKEND=opensandbox` and the remote server is unreachable, the tool fails closed with HTTP 503; there is no silent local fallback.

### Verify

```bash
set -a; . ./.env; set +a
docker compose \
  -f docker-compose.yml \
  -f deploy/production/docker-compose.prod.yml \
  ps

curl -fsS https://chat.${RUNTIME_SHIELD_DOMAIN}/ >/dev/null
curl -fsS https://auth.${RUNTIME_SHIELD_DOMAIN}/realms/master/.well-known/openid-configuration >/dev/null
curl -fsS https://shield.${RUNTIME_SHIELD_DOMAIN}/api/policy/status >/dev/null
curl -fsS https://trace.${RUNTIME_SHIELD_DOMAIN}/ >/dev/null
```

Then run the browser flow in [Full_Replication_and_Running_Steps.docx](../Full_Replication_and_Running_Steps.docx) against the production hostnames.

### Windows

A Windows gateway uses OpenSandbox by default. The native `WindowsJailer` (Job Object + restricted token) is used only with `RUNTIME_SHIELD_PROVIDER_BACKEND=legacy`.

The five built-in MCP providers are Linux programs, so they run in Linux OpenSandbox sandboxes even when the user or gateway is on Windows. That is expected: the sandbox does not have to match the client OS.

OpenSandbox also has a Windows **guest** profile, but it is not a native Windows container. It runs a Windows guest inside a Linux KVM/QEMU container (`dockur/windows`) and requires:

- `/dev/kvm`
- `/dev/net/tun`
- at least 2 CPUs, 4 GB RAM and 64 GB disk
- a Linux host or Kubernetes cluster with KVM

That is a separate Windows guest tool profile, not the default provider image. The current VPS cannot run it because it has no `/dev/kvm`.

### Production boundaries

- This is a single-host Compose baseline, not an HA design. PostgreSQL, MongoDB, ClickHouse, Keycloak, OpenBao and OpenSandbox should be managed or replicated services for real production.
- OpenLIT Community has no built-in user authentication. The edge proxy adds Basic Auth; put it behind OIDC/mTLS if it is exposed beyond the operations team.
- The application writes logs and SQLite telemetry under `/app`; the gateway container is therefore not read-only. Move those writes to a dedicated volume or an external sink before multi-tenant use.
- Docker-socket access is root-equivalent. The production profile does not run a local OpenSandbox Docker-socket control plane; use a remote OpenSandbox server with Kata/Firecracker or Kubernetes for stronger isolation.
- A static upstream credential already delivered cannot be revoked by deleting the sandbox vault. Rotate upstream credentials on a schedule.
- Run the external validation checklist in [SECURITY_VALIDATION.md](SECURITY_VALIDATION.md) before calling the deployment production-ready.



## Runtime Shield + Credential Broker: Local Integration Test

This guide takes the copied Credential Broker and Runtime Shield from stopped containers to a brokered demo tool request and back. It uses only the local dummy upstream. Never provision a real GitHub credential for this test.

The broker and OpenBao have no host-published ports. The agent and gateway receive lease metadata, while only the egress service redeems the lease and uses the stored dummy value.

### Current verification status

- The broker Docker test target completed with **11 tests passed** in the current local setup.
- OpenBao KV v2 at `runtime-shield/` was enabled, and the broker, broker OPA, and OpenBao containers reported healthy.
- Runtime Shield's gateway started after the host directory `secure-experiment-zone/claude-desktop` was created.
- The complete Keycloak-authenticated LibreChat → gateway → broker → egress → dummy-upstream flow was **confirmed in this workspace**, including the LibreChat OIDC login, the `runtime-shield-hitl` MCP OAuth authorization, a real `github.read_repository` tool call, HITL approval, and the sanitized repository result.
- The Keycloak provider now uses its own dedicated service-account client, so the gateway's confidential JIT client secret is never passed to that child process.

#### Confirmed LibreChat end-to-end path

1. LibreChat `/oauth/openid` redirected to Keycloak; the `user` account completed the authorization-code login and LibreChat created the local user.
2. The first MCP request returned the `runtime-shield-hitl` OAuth URL. Completing that Keycloak authorization redirected to LibreChat's `/api/mcp/runtime-shield-hitl/oauth/callback` and stored the MCP tokens.
3. A chat prompt asking to read `runtime-shield/demo` produced a `github.read_repository_mcp_runtime-shield-hitl` tool call.
4. The gateway paused the call for HITL. Approving the pending request through the Runtime Shield dashboard allowed the broker lease → isolated egress → dummy-upstream path to run.
5. LibreChat received the tool output `{"repository": "runtime-shield/demo", "content": [{"name": "README.md", "type": "file"}]}` and rendered a final message. The dummy credential never appeared in the LibreChat stream, gateway response, or service logs.


### Remote OpenSandbox path

OpenSandbox is the primary backend. The broker/egress path in this document remains an explicit local fallback. The remote OpenSandbox backend, its Credential Vault, and the OpenLIT trace pipeline are documented in the OpenSandbox/OpenLIT section of this document. Select it with `RUNTIME_SHIELD_SANDBOX_BACKEND=opensandbox` (default); select `local` only when you intentionally need the broker/egress fallback.

### Requirements and local files

Use Docker Engine with Docker Compose, Python 3.10 or newer, and this repository checked out on the intended development branch. From the repository root, create local environment files only if they do not already exist:

```sh
[ -f .env ] || cp .env.example .env
[ -f credential-broker/.env ] || cp credential-broker/.env.example credential-broker/.env
chmod 600 .env credential-broker/.env
```

Populate the blank values with development-only values. The following identity secrets must be at least 32 characters and distinct by role:

- `BROKER_DEV_AGENT_SECRET`: same value in both `.env` files.
- `BROKER_DEV_EGRESS_SECRET`: same value in both `.env` files.
- `BROKER_DEV_ADMIN_SECRET`: only in `credential-broker/.env`.
- `RUNTIME_SHIELD_EGRESS_EXECUTOR_TOKEN`: only in Runtime Shield `.env`.

`CREDS_KEY` must be 64 hexadecimal characters; `CREDS_IV` must be 32. Set `KEYCLOAK_HTTPS_KEY_STORE_PASSWORD` to at least 16 characters. The Keycloak helper scripts will write the actual `RUNTIME_SHIELD_JIT_CLIENT_SECRET` and `OPENID_CLIENT_SECRET`; do not treat synthetic placeholders as valid client credentials. `RUNTIME_SHIELD_MCP_CLIENT_SECRET` must match the Keycloak `runtime-shield-hitl` client. Leave `OPENBAO_ROLE_ID` and `OPENBAO_SECRET_ID` blank until you provision the AppRole below.

Keep `.env` files, Keycloak credentials, OpenBao root token/recovery shares, AppRole secret ID, and generated private keys out of Git. Never paste them into logs or support messages.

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

### Prepare certificates and Docker networks

If the generated files do not already exist, install the Runtime Shield Python requirements and generate the SPIFFE and local Keycloak certificates:

```sh
python -m pip install -r requirements.txt
python generate_certs.py
python generate_keycloak_tls.py
```

The root Compose project declares `dokploy-network` as external. Create it only if it is missing:

```sh
docker network inspect dokploy-network >/dev/null 2>&1 || docker network create dokploy-network
```

On Linux, if `getent hosts host.docker.internal` returns nothing, add a host-side name so the browser can reach Keycloak at the same canonical URL used in issued tokens:

```sh
echo '127.0.0.1 host.docker.internal' | sudo tee -a /etc/hosts
```

Runtime Shield Compose maps `host.docker.internal` to Docker's host gateway for the gateway and LibreChat containers. Keep the Keycloak URL, issuer, JWKS URL, and token URL aligned with `https://host.docker.internal:8443`. The local certificate authority is `keycloak-tls/root-ca.pem`; your browser may require trusting it or accepting the local development certificate warning.

### Start and configure the Credential Broker

From the broker directory:

```sh
cd credential-broker
docker compose up --build -d openbao
docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao status
```

The Compose health check only proves OpenBao responds; it can still be sealed. For a new volume, initialize it **once** only when status says `Initialized: false`:

```sh
docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao operator init -key-shares=5 -key-threshold=3
```

Save the recovery shares and root token in a secure offline location. Do not paste them into `.env`. If status says `Sealed: true`, unseal with three different shares, one command at a time:

```sh
docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao operator unseal
```

Authenticate as operator interactively:

```sh
docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao login
```

Enter the root token at the prompt. Inspect the mounts:

```sh
docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao secrets list -format=json
```

If `runtime-shield/` already exists as KV v2, leave it as is. Only if absent, enable it:

```sh
docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao secrets enable -path=runtime-shield -version=2 kv
```

Install the broker policy and check whether AppRole is enabled:

```sh
docker compose exec -T -e BAO_ADDR=http://127.0.0.1:8200 openbao bao policy write credential-broker - < docker/credential-broker-policy.hcl
docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao auth list -format=json
```

If the auth list does not contain `approle/`, enable it:

```sh
docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao auth enable approle
```

Create or update the restricted broker role and generate its credentials:

```sh
docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao write auth/approle/role/credential-broker token_policies=credential-broker token_ttl=1h token_max_ttl=4h secret_id_ttl=0 secret_id_num_uses=0
docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao read auth/approle/role/credential-broker/role-id
docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao write -f auth/approle/role/credential-broker/secret-id
```

Put the generated role ID and secret ID in `OPENBAO_ROLE_ID` and `OPENBAO_SECRET_ID` in `credential-broker/.env`. Keep the secret ID private. Then start the broker and OPA:

```sh
docker compose up --build -d
docker compose ps
```

Wait for broker, OPA, and OpenBao to show healthy. After an OpenBao restart, check `bao status` and unseal again if needed.

### Provision and test the dummy credential

This command writes only the explicit local dummy value under `github-production`. It prints the HTTP status, not the credential:

```sh
docker compose exec broker python -c 'import asyncio,httpx,os; token="admin:local-admin:admin-cli:"+os.environ["BROKER_DEV_ADMIN_SECRET"]; r=asyncio.run(httpx.AsyncClient().put("http://127.0.0.1:8000/v1/admin/credentials/github-production",headers={"Authorization":"Bearer "+token},json={"value":{"api_key":"local-dummy-github-token"}})); print("HTTP",r.status_code); r.raise_for_status()'
```

Expected result: `HTTP 204`. A command that prints nothing does not confirm success; check the HTTP status. Run the broker lifecycle/concurrency/failure tests:

```sh
docker compose --profile test run --build --rm test
```

The currently reported result is `11 broker tests passed`. The tests use fake vault/policy adapters for lifecycle and concurrency behavior; they are not the live Runtime Shield end-to-end test.

### Configure Keycloak

From the repository root, start Keycloak:

```sh
cd ..
docker compose up -d keycloak
docker compose ps keycloak
```

Open `https://host.docker.internal:8443` and sign in with `KEYCLOAK_ADMIN_USERNAME` and `KEYCLOAK_ADMIN_PASSWORD` from the local Runtime Shield `.env`.

In the `master` realm:

1. Create or verify an OpenID Connect client named `runtime-shield-hitl`.
2. Enable client authentication and Standard flow. Set its valid redirect URI to `http://localhost:3080/api/mcp/runtime-shield-hitl/oauth/callback` and web origin to `http://localhost:3080`.
3. In the client’s Credentials page, copy its secret into `RUNTIME_SHIELD_MCP_CLIENT_SECRET` in the root `.env`. Do not share it.
4. Create the `repository:read` OpenID Connect client scope if it does not already exist.
5. Create a normal test user in Keycloak and set a non-temporary password.

Run the two setup helpers from the repository root. The first creates/configures the LibreChat login client; the second configures the JIT exchange client, scope associations, and requester audience mappers:

```sh
env KEYCLOAK_URL=https://host.docker.internal:8443 KEYCLOAK_REALM=master KEYCLOAK_CLIENT_ID=admin-cli python configure_keycloak.py --librechat-oidc-only
env KEYCLOAK_URL=https://host.docker.internal:8443 KEYCLOAK_REALM=master KEYCLOAK_CLIENT_ID=admin-cli python configure_keycloak.py --jit-only
```

These helpers update `OPENID_CLIENT_SECRET`, `RUNTIME_SHIELD_JIT_CLIENT_SECRET`, and related issuer settings in the root `.env`. Do **not** run `python configure_keycloak.py` without a mode: the current main setup path sets the `admin` user's password to the literal `admin`.

Render the LibreChat runtime file after the secrets exist:

```sh
python scripts/render_librechat_runtime.py
```

This writes a git-ignored, mode-0600 `librechat.runtime.yaml` from `librechat.yaml`, the root `.env` and `spire/certs/llm-agent.crt`. Without it, the `docker-compose.librechat-demo.yml` mount is missing or becomes a directory and LibreChat cannot start.

### Start Runtime Shield and run the end-to-end request

Ensure `secure-experiment-zone/claude-desktop` exists on the host before starting the gateway because that host directory is mounted read-only:

```sh
mkdir -p secure-experiment-zone/claude-desktop
```

Start or recreate the Runtime Shield stack so it loads the configured Keycloak values:

```sh
docker compose up --build -d
docker compose ps
```

Check that the gateway stays `Up`, LibreChat is `Up`, and the broker remains healthy (check it from `credential-broker/` with `docker compose ps`).

1. Open the dashboard at `http://localhost:9090` and authenticate as an administrator.
2. Open LibreChat at `http://localhost:3080`, sign in with the Keycloak test user, and enable the **Runtime Shield HITL** MCP server.
3. Ask the assistant to call `github.read_repository` for `runtime-shield/demo`.
4. Approve the pending request in the Runtime Shield dashboard.
5. Confirm the result contains the dummy repository listing. It must not contain `local-dummy-github-token`; that value must not appear in agent output, gateway output, or MCP responses.

Try a repository other than `runtime-shield/demo` as a negative check; it must be rejected. No real GitHub API call is made. The trusted tool mapping sends this request only to `dummy-upstream`.

To pause or resume both Compose projects, use the stop/start commands below. Do not use `docker compose down -v`; volumes contain the OpenBao file store and SQLite lease metadata.

### Stop and resume without deleting data

Stop Runtime Shield, then stop the broker stack:

```sh
# From Runtime-Shield/
docker compose stop
cd credential-broker
docker compose stop
```

To resume, start the broker stack first. OpenBao may need manual unsealing after it starts:

```sh
# From Runtime-Shield/credential-broker/
docker compose up -d
docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao status
```

If sealed, unseal it with three different saved shares. Then start Runtime Shield:

```sh
# Return to Runtime-Shield/
cd ..
docker compose up -d
```

`docker compose stop` preserves containers and named volumes. Never remove the named volumes during routine testing.

### Push changes on the current branch

The working branch for this copy is `vault-implementation`. From `Runtime-Shield/`, check the branch and review the staged file list before committing:

```sh
git branch --show-current
git status --short
git add -A
git diff --cached --check
git diff --cached --stat
```

Confirm the branch is `vault-implementation`, `.env` files and generated secrets are not staged, and the staged changes are intended. Then commit and push only that branch:

```sh
git commit -m "Integrate credential broker with Runtime Shield"
git push -u origin vault-implementation
```

These commands do not switch to or push `main`. Do not use `git push origin main`.



## Runtime Shield Credential Broker

Standalone FastAPI broker using OpenBao KV v2 for stored credentials, SQLite for lease metadata, and OPA for authorization. Agent requests receive opaque lease metadata. Secret-bearing redemption is limited to the separately authenticated egress workload.

### Local development stack

This Compose file is development-only. OpenBao runs a standard server with file-backed storage on the `openbao-data` named volume. It uses HTTP only on the private Compose network; the broker has no host-published port. The broker keeps its SQLite database in the separate `broker-data` volume. No root token, unseal key, or AppRole secret ID is stored in Compose or the image. The broker joins isolated control and redemption networks shared with Runtime Shield; only the broker and dedicated egress service are attached to the redemption network.

Production startup rejects development authentication, local policy mode, static `OPENBAO_TOKEN` authentication, and local/non-HTTPS OPA endpoints. Production requires an HTTPS OPA service, signed JWT identities, TLS, private networking, protected audit storage, and a separately managed OpenBao deployment. Configure production auto-unseal with a KMS or equivalent secure key-management system; do not use hardcoded unseal environment variables.

Production JWT validation uses `JWT_ISSUER`, `JWT_PUBLIC_KEY`, and `JWT_ALGORITHM`. Tokens must have the exact configured issuer, one of the role-specific audiences (`credential-broker-agent`, `credential-broker-admin`, or `credential-broker-egress`), and non-empty `sub`, `exp`, `iat`, `workload_id`, and `roles` claims. The role list must match the endpoint role. Issue egress audience/role only to the separately attested egress workload; never reuse an agent token for redemption. This starter accepts a configured public key rather than discovering JWKS, so production key rotation must be coordinated with the verifier or replaced with an approved JWKS integration.

Copy the environment template and start OpenBao first. `OPENBAO_ROLE_ID` and `OPENBAO_SECRET_ID` are filled after the operator configures AppRole below; keep the secret ID in the ignored `.env` file or another protected local secret store. Python packages come from the explicit `PYTHON_PACKAGE_INDEX` setting (PyPI by default); set it to an approved mirror before building if needed. Avoid embedding credentials in this URL or build arguments.

```sh
cp .env.example .env
docker compose up --build -d openbao
```

The OpenBao data volume is prepared for the image's non-root UID 100. The server is not initialized or unsealed automatically. Its health check accepts a responding sealed or unsealed server; the broker will not be able to access secrets until OpenBao is unsealed and configured. `data-init` assigns the existing SQLite volume to UID/GID 10001. Start the remaining services after setup:

```sh
docker compose up --build -d
```

OpenBao and OPA ports are not published on the host.

#### First-time OpenBao setup

Run initialization once for a new data volume. OpenBao prints the initial root token and unseal shares to this terminal. Save them in an approved password manager or other encrypted offline store outside this repository. Do not paste them into `.env`, shell scripts, tickets, or routine logs. The root token is for operator administration; the broker uses only AppRole.

```sh
docker compose exec openbao bao operator init -key-shares=5 -key-threshold=3
```

Do not run `operator init` again for an initialized volume. Check its state with `docker compose exec openbao bao status`. To unseal after each restart, run the following command three times, entering a different retained share at the prompt each time (the key is not placed in shell history):

```sh
docker compose exec openbao bao operator unseal
```

After unsealing, authenticate as an operator interactively. This keeps the root token out of the command line and shell history:

```sh
docker compose exec openbao bao login
```

Enter the retained root token at the prompt. Do not put it in Compose configuration. Root credentials should be used only for this setup and controlled administration.

#### KV v2 mount and broker AppRole

Inspect mounts before changing anything:

```sh
docker compose exec openbao bao secrets list -format=json
```

If `runtime-shield/` is absent, enable KV v2 at that path:

```sh
docker compose exec openbao bao secrets enable -path=runtime-shield -version=2 kv
```

If it already exists, verify its type is `kv` and `options.version` is `2`; leave an existing compatible mount and its contents intact. Stop if the path exists with another type or version. Never disable/recreate the mount as a repair step. Credential paths remain `runtime-shield/data/credentials/{alias}`.

Install the narrowly scoped policy. It grants only credential data create/read/update/delete operations; the broker does not need mount, policy, auth, or metadata administration:

```sh
docker compose exec -T openbao bao policy write credential-broker - < docker/credential-broker-policy.hcl
```

Enable AppRole only if it is not already enabled (`bao auth list` shows enabled methods), then create or update the broker role to use only this policy:

```sh
docker compose exec openbao bao auth enable approle
docker compose exec openbao bao write auth/approle/role/credential-broker token_policies=credential-broker token_ttl=1h token_max_ttl=4h secret_id_ttl=0 secret_id_num_uses=0
docker compose exec openbao bao read auth/approle/role/credential-broker/role-id
docker compose exec openbao bao write -f auth/approle/role/credential-broker/secret-id
```

The last two commands display a role ID and a secret ID to the operator terminal. Put them in the corresponding `OPENBAO_ROLE_ID` and `OPENBAO_SECRET_ID` entries in the ignored `.env` file, protect that file, then restart the broker so it reads the new values:

```sh
docker compose up -d --force-recreate broker
```

The role's token is limited to the credential data path. The secret ID is long-lived for this local development example so the broker can renew authentication after restarts; rotate it when needed and keep it outside source control. Production should use the organization's AppRole issuance and rotation practices.

When OpenBao is already configured and unsealed, `docker compose up --build -d` starts the broker and OPA. Startup does not initialize OpenBao, enable mounts, or create privileged credentials.

Health checks use `bao status` in the OpenBao image (accepting sealed and unsealed responses), and Python's standard-library HTTP client in the custom OPA and broker images. OPA health uses its `/health?bundles` endpoint. Broker `/health` is a liveness check.

Check services and mount:

```sh
docker compose ps
docker compose exec openbao bao secrets list -format=json
```

Expected: OpenBao, OPA, and broker show `healthy`; `runtime-shield/` appears as KV v2. `bao status` should report initialized and unsealed before testing broker operations.

#### Local identities and sample authorization

Development authentication uses separate secrets configured with `BROKER_DEV_AGENT_SECRET`, `BROKER_DEV_ADMIN_SECRET`, and `BROKER_DEV_EGRESS_SECRET`. Compose constructs role-specific bearer credentials from those secrets and fixed local subject/workload identities. The broker uses constant-time secret comparison and rejects missing or mismatched roles. Keep these values in the ignored `.env`; they are development-only and are not production JWTs.

The agent and egress workload IDs match so the egress identity can redeem only a lease scoped to that workload. OPA development data allows the demo agent only `github-production`, `github.read_repository`, `repository:read`, resource `runtime-shield`, workload `agent-runtime`, and the registered digest below. OPA continues to deny by default.

The sample manifest is [policies/dev-manifest.json](../credential-broker/policies/dev-manifest.json). Its canonical JSON digest is `sha256:ef6a79401b0d41c9773560c22bfb8d47efb591562b6a2162162c227b748999a7`; it is registered in `.env.example`, Compose broker configuration, and [policies/data.json](../credential-broker/policies/data.json). The broker compares the request against its registered digest. OPA independently checks the same digest in policy data.

Provision a clearly dummy local credential through the broker's loopback API from inside the broker container. This keeps secret redemption off the host interface:

```sh
docker compose exec broker python -c 'import asyncio,httpx,os; token="admin:local-admin:admin-cli:"+os.environ["BROKER_DEV_ADMIN_SECRET"]; asyncio.run(httpx.AsyncClient().put("http://127.0.0.1:8000/v1/admin/credentials/github-production",headers={"Authorization":"Bearer "+token},json={"value":{"api_key":"local-dummy-github-token"}}))'
```

Lease issuance is exercised by the Runtime Shield `github.read_repository` flow documented in the Runtime Shield README. The gateway derives alias, operation, resource, digest, duration, and use count from its server-side registry. The broker returns lease metadata only. Only the broker and egress container are attached to the redemption network, and egress never returns the credential. There is no host-published broker or redemption port.

### Tests

The dedicated Docker test target includes the app, tests, pytest config, and pinned pytest while the runtime target excludes pytest and test files. The test container uses UID/GID 10001 and a writable cache under `/tmp`.

Run the full test suite with:

```sh
docker compose --profile test run --build --rm test
```

The tests use fake vault and policy adapters with real SQLite. They cover single-use and concurrent redemption, max-use exhaustion, vault failure recovery, revocation/expiry races, and lease response secrecy. A local OpenBao persistence check can verify mount/version metadata before and after a broker restart; do not expose the broker port or call redemption manually.

### Stop and cleanup

Stop containers while preserving the SQLite volume:

```sh
docker compose down
```

`docker compose down` preserves both named volumes. Do not remove volumes during routine development: the OpenBao file-backed store and SQLite lease metadata are persistent. Remove `.env` separately when no longer needed.

### API and security limits

- `GET /health`: liveness only; returns no dependency details.
- `PUT /v1/admin/credentials/{alias}` and `DELETE /v1/admin/credentials/{alias}`: admin identity required; secret values are not returned.
- `POST /v1/leases`: authenticated agent identity, OPA approval, registered manifest, and valid delegation where supplied.
- `DELETE /v1/leases/{lease_id}`: owner revocation.
- `POST /internal/v1/leases/{lease_id}/redeem`: egress identity only, workload-bound, expiry-checked, one-time by default, and secret-bearing.

An internal lease expiration/revocation does not revoke a static upstream API key. OpenBao KV v2 `DELETE` soft-deletes the current version; earlier versions can remain recoverable until version destruction or metadata deletion is performed by an operator. KV v2 static credentials do not have dynamic-secret lease semantics. Delegated leases are denied until a trusted signed parent chain is implemented. Manifest hashing verifies equality with the server-registered digest but does not attest tool code. This starter has not had a production security assessment; configure TLS, private redemption networking, restricted vault access, managed OPA bundles/data, durable audit collection, monitoring, database backup, and deployment-level quotas before production use.



## OpenSandbox + OpenLIT Integration

This document records the research, implementation, deployment and verification of the remote-agent-sandbox and OpenTelemetry work. It is intentionally explicit about what was proven and what is still bounded by upstream behavior.

For the simplified, screenshot-by-screenshot browser runbook, see [`Full_Replication_and_Running_Steps.docx`](../Full_Replication_and_Running_Steps.docx) (Word document with embedded screenshots). For paths that require a different kernel/host, gVisor, Kubernetes, Windows, real providers or real credentials, see [`SECURITY_VALIDATION.md`](SECURITY_VALIDATION.md).

### 1. Phase 0: What the project looked like before this change

Runtime Shield is a Python **FastAPI gateway** (`bridge.py`, ~10k lines) plus a Node/TypeScript MCP provider image. It mediates OpenAI-compatible LLM traffic and MCP tool calls for LibreChat and direct agents.

Key existing pieces:

- **Agent/LLM path**: `POST /v1/chat/completions` proxies to OpenAI, NVIDIA NIM or Hugging Face through `httpx`, with a deterministic local mock fallback. LibreChat uses the OpenAI-compatible endpoint and a dedicated MCP OAuth server (`/mcp/runtime-shield`).
- **Tool path**: `POST /v1/tool/execute` normalizes tool names, verifies Keycloak JWTs and SPIFFE SVIDs, evaluates OPA, runs the fraud/risk engine, pauses high-risk calls for HITL, verifies a sandbox, then dispatches.
- **Local sandbox tiers**: `jail_factory.py` selects bubblewrap+seccomp, Docker/gVisor, nsjail, Landlock, Windows Job Object, or the in-container `CONTAINER + Landlock + seccomp` fallback. It is fail-closed and behaviorally self-tested.
- **Credential broker**: OpenBao KV v2 + FastAPI broker + OPA + a separate credential-egress service. The agent gets lease metadata; only the egress service redeems the secret and calls the fixed dummy upstream.
- **Telemetry**: SQLite `telemetry_events` plus a hand-written Superloglabs JSON export. There was **no real OTel SDK, no trace context, no OpenLIT and no trace backend**.
- **Compose**: Keycloak, SPIRE, OPA/OPA proxy, gateway, filesystem provider, MongoDB, LibreChat, credential egress, dummy upstream, and external broker networks.
- **Tests**: 72 root tests (55 sandbox-specific) and 11 broker tests before this work.

The implementation below builds on those pieces rather than replacing them.

### 2. Phase 1: Findings and sources

#### OpenSandbox

Verified repository: [`opensandbox-group/OpenSandbox`](https://github.com/opensandbox-group/OpenSandbox) (Apache-2.0, Go server plus Python/JS/Java/C#/Go SDKs). The old `alibaba/OpenSandbox` URL redirects to the same repository.

Sources read directly:

- [`README.md`](https://github.com/opensandbox-group/OpenSandbox/blob/main/README.md) — Docker/Kubernetes lifecycle API, SDKs, CLI, MCP server.
- [`docs/guides/credential-vault.md`](https://github.com/opensandbox-group/OpenSandbox/blob/main/docs/guides/credential-vault.md) — egress-sidecar credential broker, bindings, auth types, substitutions, exchange credentials.
- [`docs/architecture/network/egress.md`](https://github.com/opensandbox-group/OpenSandbox/blob/main/docs/architecture/network/egress.md) and [`docs/guides/network-security.md`](https://github.com/opensandbox-group/OpenSandbox/blob/main/docs/guides/network-security.md) — default-deny egress, `dns+nft` requirement, netns sidecar, fail-closed policy reloads.
- [`docs/guides/telemetry.md`](https://github.com/opensandbox-group/OpenSandbox/blob/main/docs/guides/telemetry.md) — OTel **metrics** for server/execd/egress/ingress/node-agent; HTTP/protobuf only.
- [`docs/sdks/observability.md`](https://github.com/opensandbox-group/OpenSandbox/blob/main/docs/sdks/observability.md) — SDK creation metrics and opt-in **pool warmup** spans only.
- [`server/docker-compose.example.yaml`](https://github.com/opensandbox-group/OpenSandbox/blob/main/server/docker-compose.example.yaml), `server/configuration.md`, `server/opensandbox_server/examples/example.config.toml` — Docker socket, `host_ip`, `publish_host`, egress image/mode, `[otel]`.
- [`sdks/sandbox/python/src/opensandbox/sync/sandbox.py`](https://github.com/opensandbox-group/OpenSandbox/blob/main/sdks/sandbox/python/src/opensandbox/sync/sandbox.py) and `models/sandboxes.py` — `SandboxSync.create`, `network_policy`, `credential_proxy`, `credential_vault`, file/command services.
- [`tests/python/tests/test_credential_vault_e2e.py`](https://github.com/opensandbox-group/OpenSandbox/blob/main/tests/python/tests/test_credential_vault_e2e.py) — HTTP binding shape, FQDN requirement, `curl --resolve` pattern.

Relevant open issues checked:

- [#1766](https://github.com/opensandbox-group/OpenSandbox/issues/1766) — core server metrics/traces are not systematically integrated yet.
- [#2721](https://github.com/opensandbox-group/OpenSandbox/issues/2721) — ingress request ID is not propagated into command execution for tracing/audit.
- [#1366](https://github.com/opensandbox-group/OpenSandbox/issues/1366) — egress vault is in-memory and is lost on pause/resume for sidecar-profile sandboxes.
- [#2866](https://github.com/opensandbox-group/OpenSandbox/issues/2866) — sandbox DELETE does not yet revoke already-delivered credentials.
- [#2707](https://github.com/opensandbox-group/OpenSandbox/issues/2707) — exchange-credential resolver caller authentication is still being hardened.

**Architecture / isolation reality**

- Lifecycle server creates Docker containers (or Kubernetes workloads); each sandbox gets an `execd` data plane copied from the execd image. Commands/files go through execd, not through the gateway's host.
- Docker `network_mode="bridge"` is required for egress sidecars. The sidecar shares the sandbox network namespace, holds `NET_ADMIN`, and the main sandbox drops `NET_ADMIN`.
- Network policy is default-deny, first-match-wins; the sidecar is the only enforcement holder. Credential Vault requires `[egress].mode = "dns+nft"` and `credentialProxy.enabled`.
- Credential Vault is an **outbound HTTP credential injector**, not a general secret store. It supports `bearer`, `basic`, `apiKey`, `customHeaders`, `passthrough` substitutions, and typeless exchange references. Binding hosts must be FQDNs; match ports are effectively 80/443. Real values live in the egress sidecar, not in sandbox env/files/logs.
- Local Docker requires `/var/run/docker.sock` (root-equivalent control-plane access); the server itself is a trusted control plane. Kubernetes is the stronger production deployment.

**Doc/reality mismatch:** OpenSandbox's docs advertise "agent working environments" and telemetry, but the lifecycle server/execd **do not emit OTel trace spans**. They emit OTLP metrics. The SDK emits pool warmup spans only. There is no generic server-side span for `sandbox.create/exec/file`. #1766 and #2721 are the relevant open gaps. We therefore emit the sandbox lifecycle spans in the gateway at the SDK call sites, and propagate W3C Trace Context to the lifecycle server for future support.

#### OpenLIT

Verified repository: [`openlit/openlit`](https://github.com/openlit/openlit) (Apache-2.0). Python SDK version tested: **1.45.0**; self-hosted image UI version **2.1.1**.

Sources read directly:

- [`sdk/python/README.md`](https://github.com/openlit/openlit/blob/main/sdk/python/README.md) — `openlit.init()`, OTLP endpoint, application/environment, capture options, cost/tokens.
- [`sdk/python/src/openlit/__init__.py`](https://github.com/openlit/openlit/blob/main/sdk/python/src/openlit/__init__.py) — init, instrumentors, `start_trace`, `@openlit.trace`, agent context, score logging.
- [`sdk/python/src/openlit/semcov/__init__.py`](https://github.com/openlit/openlit/blob/main/sdk/python/src/openlit/semcov/__init__.py) — GenAI semantic conventions, `gen_ai.usage.cost`, MCP attributes.
- [`sdk/python/src/openlit/instrumentation/openai`](https://github.com/openlit/openlit/blob/main/sdk/python/src/openlit/instrumentation/openai) and `.../mcp` — auto-instrumentation behavior and content capture.
- [`docs/latest/openlit/installation.mdx`](https://github.com/openlit/openlit/blob/main/docs/latest/openlit/installation.mdx), [`docs/latest/openlit/otlp-receiver.mdx`](https://github.com/openlit/openlit/blob/main/docs/latest/openlit/otlp-receiver.mdx) — self-hosted UI + built-in OTLP receiver (`4317` gRPC, `4318` HTTP), ClickHouse `otel_*` tables, optional Collector.
- [`docker-compose.yml`](https://github.com/openlit/openlit/blob/main/docker-compose.yml) — tested service topology.
- [`docs/latest/sdk/features/tracing.mdx`](https://github.com/openlit/openlit/blob/main/docs/latest/sdk/features/tracing.mdx) — manual tracing and content capture.

**Architecture / behavior**

- OpenLIT is OpenTelemetry-native: it sets up a tracer/meter provider, exports OTLP/HTTP, and provides GenAI semantic conventions, pricing, cost attributes, MCP attributes, and a UI backed by ClickHouse.
- The OpenLIT image includes the OTLP receiver and UI; a separate `otel-collector` is optional. We added one for fan-out/queuing/batching and for receiving OpenSandbox metrics from the Docker bridge.
- Auto-instrumentation is useful for apps that call provider SDKs (OpenAI, Anthropic, etc.). Runtime Shield uses raw `httpx` for its LLM proxy, so auto-instrumentation would not produce GenAI spans with token/cost semantics. We disable HTTP/MCP auto-instrumentors to avoid duplicate or uncontrolled capture and create explicit spans with OpenLIT's semantic-convention constants.
- OpenLIT UI is **unauthenticated by default**; it must be bound to localhost or protected by a reverse proxy. Our Compose publishes `127.0.0.1:3000`.
- OpenLIT's OTLP receiver creates the `otel_*` tables on first ingest. The UI requires an organisation/project/ClickHouse connector and signal routing before the Telemetry page works.

**Doc/reality mismatch / edge case:** OpenLIT 2.1.1's migration runner uses `getFirstDBConfig()` (the oldest DB config globally), not necessarily the current project's config. In a database with a stale organisation/config, this can cause `Cannot read properties of null (reading 'projectId')` and a "ClickHouse connector unavailable" telemetry page. This happened in our deployment because an earlier "Default Organisation" row existed. Removing the stale org/user/config rows fixed it; a fresh OpenLIT volume avoids it. This is an upstream edge case, not a Runtime Shield bug.

### 3. Integration architecture

```text
LibreChat / direct caller / /v1/agent/demo
        │  Authorization: gateway key + X-Shield-Token (Keycloak) + X-SPIFFE-ID/CERT
        ▼
┌──────────────────────────────── Runtime Shield gateway ───────────────────────────────┐
│ FastAPI instrumentation + agent.request span                                          │
│                                                                                       │
│  /v1/chat/completions                                                                 │
│    └─ chat <model> span  (OpenLIT gen_ai.*, prompt/response redacted, tokens, cost)   │
│                                                                                       │
│  /v1/agent/demo                                                                       │
│    └─ agent repository-read-demo                                                     │
│         ├─ chat runtime-shield-agent (deterministic planner; tool call)              │
│         └─ internal /v1/tool/execute with W3C traceparent                             │
│              └─ mcp.tool_request sandbox.read_repository                              │
│                   ├─ hitl.wait                                                       │
│                   └─ execute_tool sandbox.read_repository                             │
│                        ├─ sandbox.create                                             │
│                        ├─ sandbox.credential_vault.create                            │
│                        ├─ sandbox.file.write                                         │
│                        ├─ sandbox.exec                                               │
│                        └─ sandbox.destroy                                            │
└───────────────────────────────────────────────────────────────────────────────────────┘
        │ OTLP/HTTP
        ▼
OTel Collector (:4318) ──► OpenLIT OTLP receiver (:4318) ──► ClickHouse (otel_*) ──► OpenLIT UI (:3000)
        ▲
        │ OTLP metrics (server/egress)
OpenSandbox server + egress sidecar

OpenSandbox lifecycle server (Docker socket)
   └─ sandbox container (python:3.12-slim, no secret)
        └─ egress sidecar (dns+nft, Credential Vault, NET_ADMIN)
             └─ allowlisted HTTP request to vault-upstream.test
                  └─ Authorization injected from the vault
```

#### Why the demo endpoint exists

LibreChat's MCP transport starts a **new** HTTP request for a tool call; it does not forward W3C context from the chat request. Therefore a LibreChat chat and its subsequent MCP tool call are separate traces unless the client propagates context. `POST /v1/agent/demo` is the single-request orchestration path that proves the full chain in one trace. It does **not** bypass policy or HITL: it dispatches through the same internal `/v1/tool/execute` endpoint and propagates `traceparent`, so the internal request and sandbox spans join the agent trace.

### 4. Files added/changed

Added:

- `src/observability.py` — OpenLIT/OTel init, GenAI spans, agent/tool/sandbox spans, W3C propagation, redaction, cost/token helpers.
- `src/opensandbox_backend.py` — OpenSandbox SDK wrapper, fixed in-sandbox repository read, Credential Vault binding, fail-closed errors, local broker fallback.
- `tests/test_observability.py` — redaction, GenAI attributes, cost, tool calls, error spans, nested traces.
- `tests/test_opensandbox_backend.py` — backend selection, binding constraints, no-secret script, content sanitizer.
- `observability/opensandbox-server.toml` — Docker lifecycle server config, `dns+nft`, host bridge ports, OTel endpoints.
- `observability/otel-collector-config.yaml` — OTLP receiver → OpenLIT exporter.
- `observability/pricing.json` — local OpenLIT pricing table (avoids a network fetch at startup).
- `docs/DEPLOYMENT.md` — this document.

Changed:

- `bridge.py` — imports/lifecycle for observability; `/v1/agent/demo`; `sandbox.read_repository` MCP tool; HITL/sandbox branches; trace propagation into the internal tool request; redacted outbound header logs; fixed non-streaming LLM post-processing indentation.
- `src/credential_tools.py` — trace header propagation and no response-body logging.
- `rules/runtime_shield_data.json` — `allow-opensandbox-repository-read`.
- `librechat.yaml` — MCP instructions for both repository tools.
- `docker-compose.yml` — OpenSandbox server, vault upstream, ClickHouse, OpenLIT, OTel Collector; gateway env/deps; published image digest.
- `.env.example` — new OpenSandbox/OTel/OpenLIT variables.
- `requirements.txt` — OpenSandbox 1.2.1, OpenLIT 1.45.0, OTel 1.45.2, urllib3 2.8.0.
- `Dockerfile` — copies `observability/`.
- `README.md` and `docs/` — overview, test counts, deployment and validation.
- `pytest.ini` — root suite excludes the broker test package (unchanged from prior work).

### 5. Configuration

| Variable | Purpose | Default |
|---|---|---|
| `RUNTIME_SHIELD_SANDBOX_BACKEND` | `opensandbox` (primary remote sandbox) or `local` (explicit broker/egress fallback) | `opensandbox` |
| `OPENSANDBOX_SERVER_API_KEY` | Lifecycle API key (`OPEN-SANDBOX-API-KEY`) | required in Compose |
| `OPENSANDBOX_SERVER_URL` | Gateway → lifecycle API | `http://opensandbox-server:8090` |
| `OPENSANDBOX_SANDBOX_IMAGE` | Sandbox image | `python:3.12-slim` |
| `OPENSANDBOX_TIMEOUT_SECONDS` | Sandbox lifetime | 180 |
| `OPENSANDBOX_READY_TIMEOUT_SECONDS` | Create/readiness budget | 60 |
| `OPENSANDBOX_COMMAND_TIMEOUT_SECONDS` | Fixed command timeout | 30 |
| `OPENSANDBOX_RESOURCE_CPU` / `_MEMORY` | Sandbox limits | `1` / `512Mi` |
| `OPENSANDBOX_VAULT_DEMO_TOKEN` | Real value written to egress vault; never in sandbox | required in Compose |
| `OPENSANDBOX_VAULT_TARGET_HOST` | FQDN binding host | `vault-upstream.test` |
| `OPENSANDBOX_VAULT_TARGET_IP` | Host bridge IP the sandbox connects to | `172.17.0.1` |
| `OPENSANDBOX_VAULT_TARGET_PORT` | 80 or 443 (vault constraint) | 80 |
| `OPENSANDBOX_VAULT_TARGET_BIND_IP` | Host bind address for `vault-upstream` | `172.17.0.1` |
| `OPENSANDBOX_DEMO_REPOSITORY` | Fixed allowlisted repository | `runtime-shield/demo` |
| `RUNTIME_SHIELD_OTEL_ENABLED` | Enable tracing | true |
| `RUNTIME_SHIELD_OTEL_SERVICE_NAME` | `service.name` | `runtime-shield-gateway` |
| `RUNTIME_SHIELD_OTEL_ENVIRONMENT` | deployment environment | `development` |
| `RUNTIME_SHIELD_OTEL_CAPTURE_CONTENT` | Capture redacted prompts/responses | true |
| `RUNTIME_SHIELD_TRACE_MAX_CHARS` | Max attribute length | 4000 |
| `RUNTIME_SHIELD_LLM_INPUT_COST_PER_1K` / `_OUTPUT_` | Fallback cost rates | 0 |
| `OPENLIT_DB_NAME` / `_USER` / `_PASSWORD` | ClickHouse database credentials | `openlit` / `default` / required |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Gateway OTLP exporter | `http://otel-collector:4318` |

No secret is hardcoded. `.env` is ignored; `.env.example` contains blanks and comments. The existing broker, Keycloak, SPIRE, JWT and gateway-key secrets remain unchanged.

### 6. Security invariants

- **No credential in the sandbox**: `OPENSANDBOX_VAULT_DEMO_TOKEN` is read only by the gateway (trusted control plane) and `vault-upstream` (the validating target). It is written to the OpenSandbox egress vault. The sandbox command, script, env and files contain only `vault-upstream.test`, the fixed path and the repository name.
- **No credential in traces/logs**: the observability layer replaces known secret values, bearer headers, JWTs, API-key/token/secret/password assignments and secret-shaped keys before setting attributes. Sandbox spans record `sandbox.secret_absent=true`; the credential-vault span records only the alias/revision/binding metadata. The actual value was absent from ClickHouse and all gateway/OpenSandbox/vault-upstream logs during verification.
- **HITL before execution**: `sandbox.read_repository` is always high-risk; the HITL wait is a span. Only after approval does the sandbox health gate run.
- **Fail-closed remote path**: if `opensandbox` is selected and the lifecycle server is unavailable or misconfigured, the tool returns HTTP 503. There is no silent fallback. `local` is an explicit configuration choice.
- **Existing local path preserved**: `github.read_repository` still uses the broker/egress path. `sandbox.read_repository` with `RUNTIME_SHIELD_SANDBOX_BACKEND=local` calls the same broker/egress path.
- **Network policy**: default-deny, only the FQDN and target IP are allowed. Credential Vault requires `dns+nft` and `credentialProxy.enabled`.
- **Docker socket is control-plane root**: the OpenSandbox server container has Docker socket access. It is a trusted control plane; do not expose it or run it with untrusted tenants without a stronger runtime/Kubernetes isolation boundary.
- **UI boundary**: OpenLIT UI is published on `127.0.0.1:3000`, not a public interface. It has no built-in auth in this community setup.

### 7. Verification performed

Environment: Linux Docker Engine 29.1.3, Compose v2, 1 CPU / ~1.9 GB RAM + swap. Images: OpenSandbox server `release-1.2.1`, execd `v1.1.0`, egress `v1.1.7`; OpenLIT `ghcr.io/openlit/openlit@sha256:259a...`; ClickHouse `24.4.1`; Collector `0.115.1`.

#### Automated

```text
$ python -m pytest -q
98 passed, 1 warning

$ (cd credential-broker && docker compose --profile test run --build --rm test)
11 passed

$ python jail_factory.py --self-test
operational: true

$ python scripts/generate_gateway_seccomp.py --check --output gateway-seccomp.json
gateway-seccomp.json matches the generator.
```

#### Single-trace end-to-end (success)

`POST /v1/agent/demo` with a real Keycloak user token (`repository:read`), gateway API key, and SPIFFE SVID. HITL was approved in the dashboard.

Result:

```json
{
  "trace_id": "62632373b932811e9da71c95d0ab7b8f",
  "agent": "repository-read-demo",
  "llm": {"model": "runtime-shield-agent", "tool": "sandbox.read_repository", "finish_reason": "tool_calls"},
  "tool": {
    "content": [{"type": "text", "text": "{\"repository\": \"runtime-shield/demo\", \"content\": [{\"name\": \"README.md\", \"type\": \"file\"}], \"backend\": \"opensandbox\", \"duration_ms\": 16528}"}]
  }
}
```

ClickHouse trace `62632373b932811e9da71c95d0ab7b8f` contains exactly one of each:

```text
POST /v1/agent/demo
agent.request POST /v1/agent/demo
agent repository-read-demo
chat runtime-shield-agent
POST /v1/tool/execute
mcp.tool_request sandbox.read_repository
hitl.wait
execute_tool sandbox.read_repository
sandbox.create
sandbox.credential_vault.create
sandbox.file.write
sandbox.exec
sandbox.destroy
```

The browser (Playwright/Chromium) opened the OpenLIT UI at `/telemetry`, selected the trace, expanded the waterfall and the `sandbox.exec` Span Attributes. The UI showed `sandbox.secret_absent=true`, `sandbox.exit_code=0`, the command, and the stdout preview; it did not show the vault value. A ClickHouse map-value scan returned `0` rows containing the secret, and gateway/OpenSandbox/vault-upstream logs contained `0` occurrences.

The OpenLIT screenshots (home, telemetry list, full-chain waterfall and `sandbox.exec` attributes) are embedded in [`Full_Replication_and_Running_Steps.docx`](../Full_Replication_and_Running_Steps.docx), Figures 7–10.

#### LibreChat UI/MCP path (success)

After adding the third MCP tool, LibreChat was restarted and its MCP client loaded `write_file`, `github.read_repository` and `sandbox.read_repository`. A chat request explicitly naming `sandbox.read_repository` selected the new tool, the HITL request was approved, and the final streamed message was:

```text
Successfully read repository `runtime-shield/demo` via OpenSandbox + Credential Vault:

**Repository Content:**
- `README.md`
```

The tool output was `{"repository": "runtime-shield/demo", "content": [{"name": "README.md", "type": "file"}], "backend": "opensandbox", "duration_ms": 16014}`. Trace `0f2be38d65261d99a573ca0b9117619d` starts at `POST /mcp/runtime-shield`, includes `mcp.tool_request`, `hitl.wait`, `execute_tool`, `sandbox.create`, `sandbox.credential_vault.create`, `sandbox.file.write`, `sandbox.exec` and `sandbox.destroy`; the secret was absent from the trace and the UI.

**Integration fix:** LibreChat's MCP client defaults to a 60-second tool timeout, which is shorter than the gateway's 180-second HITL timeout. The first UI attempt timed out at the MCP layer even though the gateway later executed the tool. `librechat.yaml` now sets `timeout: 240000` (and `initTimeout: 60000`) on the `runtime-shield-hitl` server, so the UI waits through HITL + sandbox creation. This is an important deployment setting, not a gateway workaround.

#### Failure paths

- **OpenSandbox unavailable**: stopped `opensandbox-server`, repeated the demo with HITL approval. Result was HTTP **503** with trace `401e98f1a8aee00ed748774d2ad653b2`; the HTTP and `mcp.tool_request`/`execute_tool` spans had `STATUS_CODE_ERROR` and no sandbox spans were emitted. The server was restarted and health returned 200.
- **HITL timeout**: temporarily set `HITL_TIMEOUT_SECONDS=5`, recreated the gateway, sent the demo without approving. Result was HTTP **403** after ~6.8s with trace `ac5f1050a499d4fe48b9392b28a4b07e`; the `hitl.wait` span had `hitl.decision=timeout`. The timeout was restored to 180s.
- **LLM upstream error**: set a deliberately invalid OpenAI key and called `/v1/chat/completions` for `gpt-4o`. The gateway attempted `api.openai.com`, received 401, and fell back to the deterministic mock. The `chat gpt-4o` span had `gen_ai.provider.name=openai`, `runtime_shield.llm.fallback=true`, estimated token/cost attributes and the fallback response. (A true terminal LLM error is covered by `test_llm_error_span_marks_error`, which asserts `STATUS_CODE_ERROR` and `error.type`.)
- **Local fallback**: set `RUNTIME_SHIELD_SANDBOX_BACKEND=local`, recreated the gateway, and ran the same demo with HITL approval. Result was HTTP 200 with `backend: local-broker` and duration 984 ms; the local broker/egress path still works. The deployment was restored to `opensandbox` afterward.
- **Secret negative test**: `test_known_vault_secret_is_removed_everywhere`, `test_safe_json_redacts_nested_secret_and_secret_keys`, `test_content_sanitizer_drops_unexpected_fields_and_rejects_secret`, plus the live ClickHouse/log scans above.

#### OpenSandbox metrics in the same OTel stack

The OpenSandbox egress sidecar exported OTLP metrics to the collector; ClickHouse showed service `opensandbox-egress-docker/egress/v1.1.7`. The lifecycle server `[otel]` section also points at the collector. This confirms OpenSandbox and OpenLIT share one OTel pipeline, even though OpenSandbox does not emit trace spans.

### 8. Reproduce the deployment

```bash
# From the project root
cp .env.example .env                 # if not already present
# Fill the strong secrets, including:
# OPENSANDBOX_SERVER_API_KEY, OPENSANDBOX_VAULT_DEMO_TOKEN, OPENLIT_DB_PASSWORD
# Set RUNTIME_SHIELD_SANDBOX_BACKEND=opensandbox for the remote path.

docker compose up -d --build
docker compose ps
```

Local endpoints:

- Gateway: `http://127.0.0.1:5001`
- Dashboard/HITL: `http://127.0.0.1:9090`
- LibreChat: `http://127.0.0.1:3080`
- OpenSandbox API: `http://127.0.0.1:8091/health` (published loopback; Compose-internal URL is `http://opensandbox-server:8090`)
- OTel Collector health: `http://127.0.0.1:13133/health`
- OpenLIT UI: `http://127.0.0.1:3000`

#### OpenLIT first-boot onboarding

The OpenLIT community UI has no default account. On a fresh volume:

1. Open `http://127.0.0.1:3000/register` and create a local account.
2. Create an organisation (for example `Runtime Shield`).
3. Create/confirm the default project.
4. Add a ClickHouse connector:
   - Host `clickhouse`
   - Port `8123`
   - Database `openlit`
   - Username `default`
   - Password = `OPENLIT_DB_PASSWORD`
5. On the project Connectors page, route **Traces, Logs, Metrics and Intelligence** to `runtime-shield-clickhouse`.
6. Finish setup, then open **Telemetry**.

If the Telemetry page reports `ClickHouse connector unavailable` with `Cannot read properties of null (reading 'projectId')`, the OpenLIT database contains a stale organisation/config row. Use a fresh OpenLIT data volume or remove the stale rows (as done during this verification) before migrating. This is an upstream edge case in OpenLIT 2.1.1.

#### Browser workflow

1. Open `http://127.0.0.1:3080` and sign in with Keycloak (`user` / `KEYCLOAK_USER_PASSWORD`).
2. Ask: `Use sandbox.read_repository to read runtime-shield/demo inside OpenSandbox.`
3. Approve the HITL request in `http://127.0.0.1:9090`.
4. LibreChat returns the README listing. OpenLIT `http://127.0.0.1:3000/telemetry` shows the request trace; the single-request `POST /v1/agent/demo` trace is the cleanest full-chain view.

### 9. Known limits / open questions

- **OpenSandbox server-side spans do not exist yet.** Our sandbox spans are client-side at the gateway SDK boundary. The lifecycle server receives `traceparent` but currently ignores it; #1766/#2721 track the upstream work. If server-side spans are required, the honest answer is: OpenSandbox 1.2.1 does not provide them; we would need to contribute/consume an upstream tracing feature.
- **Credential Vault is not a general-purpose vault.** It is an outbound HTTP injector. The gateway still holds the real value long enough to write it into the egress sidecar. In production, source it from OpenBao/secret manager with a dedicated control-plane identity rather than `.env`. The existing broker/egress path remains the local alternative.
- **Vault lifetime**: sidecar-profile vault state is in memory and is lost on pause/resume (#1366). We use `destroy()` after each demo, so the vault lifetime is bounded to the sandbox. Deleting the sandbox does not revoke credentials already delivered upstream (#2866).
- **Egress constraints**: `dns+nft`, `credentialProxy`, FQDN binding, port 80/443, no transparent service-mesh sidecar in the same netns. It is not supported alongside Istio/Envoy injection.
- **Docker socket**: the OpenSandbox lifecycle server has root-equivalent Docker access. This is acceptable for a local demo, not for multi-tenant production. Kubernetes/stronger runtime isolation is the production direction.
- **Mock planner**: `POST /v1/agent/demo` uses a deterministic planner to guarantee a tool call and make the trace reproducible. Its token counts and cost are estimated and marked `runtime_shield.tokens.estimated=true`. Real provider calls are traced in `/v1/chat/completions`; the invalid-key test confirmed the `openai` provider span and fallback flag.
- **OpenLIT UI auth**: community UI has no built-in auth; published only on loopback. Put it behind an authenticated reverse proxy before exposing it.
- **OpenLIT stale-org migration edge case**: documented above; fresh volume avoids it.
- **Not executed on this host**: gVisor/runsc, nsjail, native Landlock-only tier, Kubernetes OpenSandbox runtime, Windows Docker Desktop path. The existing local sandbox tests cover their fail-closed selection logic, but the live paths were not run here.
- **`sandbox.read_repository` is intentionally fixed** to `runtime-shield/demo`; it is not arbitrary remote code execution. Extending it to arbitrary commands would require a separate policy/approval design.

### 10. Sources

- OpenSandbox: <https://github.com/opensandbox-group/OpenSandbox>
- Credential Vault: <https://github.com/opensandbox-group/OpenSandbox/blob/main/docs/guides/credential-vault.md>
- Egress: <https://github.com/opensandbox-group/OpenSandbox/blob/main/docs/architecture/network/egress.md>
- Telemetry: <https://github.com/opensandbox-group/OpenSandbox/blob/main/docs/guides/telemetry.md>
- SDK observability: <https://github.com/opensandbox-group/OpenSandbox/blob/main/docs/sdks/observability.md>
- Server compose/config: <https://github.com/opensandbox-group/OpenSandbox/blob/main/server/docker-compose.example.yaml>, <https://github.com/opensandbox-group/OpenSandbox/blob/main/server/configuration.md>
- OpenLIT: <https://github.com/openlit/openlit>
- OpenLIT OTLP receiver: <https://github.com/openlit/openlit/blob/main/docs/latest/openlit/otlp-receiver.mdx>
- OpenLIT installation: <https://github.com/openlit/openlit/blob/main/docs/latest/openlit/installation.mdx>
- OpenLIT manual tracing: <https://github.com/openlit/openlit/blob/main/docs/latest/sdk/features/tracing.mdx>



## Runtime Shield + Credential Broker Integration: Changes & Fixes

This document records all modifications and fixes applied to complete the integration testing between **Runtime Shield** and **Credential Broker** according to the broker integration procedure in this document.

---

### 1. Keycloak Token Lifespan Details

* **Previous Lifespan**: **300 seconds (5 minutes)**.  
  This was Keycloak's default setting for `accessTokenLifespan`.
* **Issue Encountered**: During multi-step end-to-end testing, if more than 5 minutes elapsed between logging in or authorizing the MCP server and executing the tool call, Keycloak access tokens expired. When LibreChat subsequently sent the expired bearer token to Gateway, the gateway rejected it with `401 {"error":"Invalid or expired Keycloak authentication token"}`.
* **Updated Lifespan**: Set to **3600 seconds (1 hour)** in `configure_keycloak.py` (both at the realm level and specifically on the `runtime-shield-hitl` client). 1 hour provides ample time for testing without leaving tokens open indefinitely.

---

### 2. Summary of Changes Made Across the Project

#### A. Keycloak Configuration (`configure_keycloak.py`)
1. **Automated `runtime-shield-hitl` Client Provisioning**:
   - Automatically checks for and provisions the `runtime-shield-hitl` OAuth client if missing.
   - Sets standard authorization code flow, redirect URI `http://localhost:3080/api/mcp/runtime-shield-hitl/oauth/callback`, and web origin `http://localhost:3080`.
   - Retrieves the client secret and writes `RUNTIME_SHIELD_MCP_CLIENT_SECRET` into `.env`.
   - Configures realm roles scope and group mappers.
2. **Client Scopes Provisioning in `--jit-only`**:
   - Ensures `repository:read` and `tool:*` client scopes are configured even when `--jit-only` or `--librechat-oidc-only` flags are passed.
3. **Protocol Mapper 500 Fix**:
   - Fixed payload format for PUT protocol mappers by including the mapper ID and comparing config dictionaries properly.
4. **Token Lifespan Management**:
   - Configured `accessTokenLifespan = 3600` (1 hour) on the realm and `access.token.lifespan = 3600` on the `runtime-shield-hitl` client.

#### B. Gateway & Mock LLM Dispatching (`bridge.py`)
1. **SPIFFE SVID Header Parsing**:
   - Detected unexpanded placeholder `${SPIFFE_LLM_CERT}` from `librechat.yaml`.
   - Added automatic fallback to load `/app/spire/certs/llm-agent.crt` from disk so cryptographic SVID signature and SAN verification against SPIRE CA succeeds.
2. **Prompt-Level Heuristic Exclusion**:
   - In `chat_completions_proxy`, excluded repository/GitHub keywords (`repository`, `github`, `read_repository`, `repo`) from the prompt-level regex that maps `read` to filesystem `read_file`.
3. **Mock LLM Tool Call Generation for `github.read_repository`**:
   - Added native handling in `handle_mock_llm_response` for `is_repo_request`.
   - When asked to read a repository, the mock agent responds with an assistant `tool_calls` message targeting `github.read_repository` with argument `{"repository": "runtime-shield/demo"}`.
   - When the tool completes, parses the tool result and formats the repository file listing (`README.md`).
4. **Deterministic & Semantic Intent Routing Exclusions**:
   - Excluded repository queries from `det_file` and semantic `ReadFile` routing, preventing false-positive OPA `read_file` blocks.
5. **Secret Redaction**:
   - Enforced defensive scrubbing ensuring `local-dummy-github-token` is never echoed in responses.
6. **Presidio Redaction Helper (`presidio_redact`)**:
   - Defined missing `presidio_redact(text, is_admin)` helper in `bridge.py`, resolving the `NameError: name 'presidio_redact' is not defined` crash that was interrupting the return of sanitized repository content after egress execution.
7. **Credential Execution Error Diagnostics**:
   - Added explicit logging of exception details in `bridge.py` and `src/credential_tools.py` when calls to the broker or egress service fail.

#### C. LibreChat Configuration (`librechat.yaml`)
1. **Auto-Attach MCP to Model Specification**:
   - Added `mcpServers: ["runtime-shield-hitl"]` to `modelSpecs.list[name=runtime-shield-agent]`. Every new chat using Runtime Shield Agent now automatically binds the MCP server and its tools without requiring manual per-chat activation.
2. **Offline Access Scope**:
   - Added `offline_access` to `mcpServers.runtime-shield-hitl.oauth.scope` (`openid offline_access repository:read`) so LibreChat can receive and maintain refresh tokens.
3. **Allowed Origins**:
   - Ensured `http://gateway:5001`, `https://host.docker.internal:8443`, and `http://keycloak:8080` are allowed MCP domains.

#### D. Docker Compose (`docker-compose.yml`)
1. **Local SSL Trust in LibreChat**:
   - Added `NODE_TLS_REJECT_UNAUTHORIZED=0` to `chatbot` container so Node.js native `fetch` (Undici) trusts Keycloak's local self-signed CA certificate.
2. **Direct Container Networking (`host.docker.internal`)**:
   - Configured `host.docker.internal` as a network alias directly on the `keycloak` container in the `default` network.
   - Removed broken `extra_hosts: "host.docker.internal:host-gateway"` from Linux containers to prevent dropped packets on the host `docker0` bridge.
3. **Gateway Volume Mounts**:
   - Mounted `./bridge.py:/app/bridge.py:ro` and `./src:/app/src:ro` into `gateway` so code changes take effect on container restart without a full image rebuild.

#### E. Credential Egress & Broker Networking
1. **Network Alias on Cross-Compose Networks**:
   - `credential-broker/docker-compose.yml`: Added explicit `broker` network alias on `credential-broker-control` (`runtime-shield-broker-control`) and `credential-broker-redemption` (`runtime-shield-broker-redemption`) so containers in the root Compose stack (`gateway` and `credential-egress`) can resolve `http://broker:8000` across project boundaries.
2. **DNS Fallback in Python Services**:
   - In `src/credential_tools.py` and `credential_egress/app.py`, added automatic candidate URL fallback (`http://broker:8000` $\rightarrow$ `http://credential-broker-broker-1:8000`) and surfaced detailed HTTP error status logging.
3. **Hot-Reload Volume Mount**:
   - Mounted `./credential_egress/app.py:/app/app.py:ro` in `docker-compose.yml` so executor fixes reload immediately upon container restart.

---

### 3. Verifying the Credential Broker Flow

When `{"error":"Credential-backed operation failed."}` occurs after admin approval:
1. Verify the broker stack is running from `credential-broker/`:
   ```bash
   cd credential-broker
   docker compose ps
   ```
   Ensure `openbao`, `broker`, and `opa` are all healthy.
2. Ensure OpenBao is unsealed:
   ```bash
   docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao status
   ```
   If `Sealed: true`, unseal with 3 unseal keys:
   ```bash
   docker compose exec -e BAO_ADDR=http://127.0.0.1:8200 openbao bao operator unseal
   ```
3. Ensure the dummy credential was written to OpenBao:
   ```bash
   docker compose exec broker python -c 'import asyncio,httpx,os; token="admin:local-admin:admin-cli:"+os.environ["BROKER_DEV_ADMIN_SECRET"]; r=asyncio.run(httpx.AsyncClient().put("http://127.0.0.1:8000/v1/admin/credentials/github-production",headers={"Authorization":"Bearer "+token},json={"value":{"api_key":"local-dummy-github-token"}})); print("HTTP",r.status_code); r.raise_for_status()'
   ```
   *(Must return `HTTP 204`)*.
4. Check the gateway log for the exact error:
   ```bash
   docker compose logs gateway --tail 30
   ```
