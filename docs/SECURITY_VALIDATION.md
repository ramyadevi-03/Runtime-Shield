# Security Validation

This document lists what was verified, what could not be tested on the local 1-CPU host, and the external environments and pass criteria required before production use.

## OpenSandbox primary runtime: verified locally

The current default provider runtime was exercised on the local Docker host:

- Five MCP providers (`filesystem-provider`, `keycloak-provider`, `database-provider`, `scanner-provider`, `system-monitor-provider`) each started in its own lifecycle-created OpenSandbox sandbox.
- The Node filesystem provider completed an MCP `initialize` and `tools/list` handshake over execd pipe mode.
- The Python database provider completed a `tools/list` handshake over the same channel.
- A user-scoped `list_directory` call returned the sandbox workspace contents; the response was PII-redacted.
- A `write_file` call paused for HITL, was approved through the dashboard API, wrote to the named workspace volume, and returned exactly the written content through `read_file`.
- `sandbox.read_repository` created a short-lived OpenSandbox sandbox, used the Credential Vault, returned `backend=opensandbox` and `sandbox_profile=standard`, and destroyed the sandbox.
- The `keycloak-provider` sandbox reached `http://172.17.0.1:8083` and was blocked from reaching an arbitrary external IP.
- Provider sandbox environments reject client secrets and upstream API keys. The gateway performs JIT exchange and sends only public JWKS configuration plus the per-call token.
- Provider sandboxes are created with a renewable TTL; the local server caps creation expiry at 900 seconds, so a renewal thread extends the sandbox while the provider runs.
- A killed filesystem-provider sandbox caused the next provider tool call to return HTTP 503.
- The local provider control channel is direct to execd; a lifecycle-server restart did not break an already-running provider, and the next call still succeeded. Production intentionally uses the authenticated server proxy.

Unit coverage includes OpenSandbox-first factory selection, explicit legacy fallback, profile thresholds, dedicated high/critical endpoint enforcement, local-broker downgrade rejection, secret-bearing environment rejection, line-stream handling and lifecycle health checks.

The gap table below applies to the **explicit legacy local tiers**, or to features that still require a different host. It is not the default OpenSandbox provider path.

## Testing Gaps and External Validation

This document answers one question:

> The VPS cannot exercise some paths. How do I test those paths properly?

The rule is simple: **do not pretend a path works because it looks correct in code.** Test it on a host/VM/cluster that has the required kernel, runtime, provider, or credential. Use disposable infrastructure and test credentials only.

---

### 1. What could not be tested on the 1-CPU VPS

| Gap | Why the VPS could not test it | Where to test it | Pass condition |
|---|---|---|---|
| Nested bubblewrap inside Docker | Docker's mount namespace is owned by the initial user namespace; `bwrap` fails with `Failed to make / slave: Permission denied` | Native Linux host (not inside Docker), or a Docker daemon with the required privileges and seccomp settings | `python jail_factory.py --self-test` reports `operational: true`; live sandbox tests pass |
| Native bubblewrap + seccomp tier | Same nested-namespace limitation | Ubuntu/Debian/Fedora VM with unprivileged user namespaces | Live provider runs in `bwrap_seccomp`; writes outside allowed roots fail |
| gVisor (`runsc`) | `runsc` is not installed and not configured as a Docker runtime | Linux host with Docker + `runsc` installed | `docker inspect` shows runtime `runsc`; gVisor-required mode does not fall back |
| nsjail | Docker/bubblewrap win the tier ordering, or nsjail is absent | Minimal Linux VM with Docker and bwrap unavailable, nsjail installed | `JailFactory` selects `NSJailer`; missing nsjail fails closed |
| Native Landlock tier | Docker/bubblewrap win the tier ordering; Landlock is available but not selected alone | Linux kernel 5.13+ VM with Docker/bwrap/nsjail unavailable | `LandlockJailer` denies project writes and allows the workspace |
| Windows Job Object / restricted token | Host is Linux; this is now only the explicit legacy path (`RUNTIME_SHIELD_PROVIDER_BACKEND=legacy`) | Windows 10/11 Pro/Enterprise with Python 3.11 + `pywin32` | `WindowsJailer` starts a provider; job/token limits are enforced; fail-closed on unsupported paths |
| Windows OpenSandbox guest | `platform.os=windows` requires KVM/QEMU (`/dev/kvm`, `/dev/net/tun`), 2 CPU, 4 GB RAM, 64 GB disk; this VPS has no `/dev/kvm` | Linux host or Kubernetes with KVM | Windows guest sandbox reaches `Running`; execd/RDP endpoints work; delete succeeds |
| Windows Docker Desktop path | Host is Linux | Windows with Docker Desktop Linux containers | Compose stack starts; Windows-specific jailer behavior matches the guide |
| WSL1 rejection | Host is Linux | WSL1 environment | Startup fails closed with the WSL1 warning; no host execution |
| Kubernetes OpenSandbox runtime | The deployed OpenSandbox server uses Docker; no Kubernetes cluster here | Staging Kubernetes cluster (EKS/AKS/GKE/k3s) | Sandbox pod/CRD created; egress/vault works; gateway demo succeeds |
| OpenSandbox gVisor + egress vault | OpenSandbox docs say gVisor is not compatible with egress sidecars; use Kata/Firecracker/K8s | Kubernetes with Kata or Firecracker | Egress and vault injection work; no silent downgrade |
| Real LLM provider calls | No production API keys on the VPS; tests used mocks and a deliberately invalid key | Staging project with small-budget provider keys | Real `chat` span has provider/model/tokens/cost; no key in trace |
| Real GitHub/provider credentials | The demo uses a local dummy upstream and a dummy token | Disposable staging GitHub fine-grained token + test repo | Vault-injected call succeeds; token never appears in sandbox or traces |
| OpenSandbox exchange credentials | Static credentials were tested; exchange requires a header resolver | Staging host with a local resolver (`unix://` or HTTPS) | Fresh headers injected per request; resolver down fails closed with 407 |
| Vault pause/resume and deletion semantics | We destroy sandboxes after each run | Dedicated OpenSandbox host/VM | Docker pause preserves vault; K8s resume starts empty and requires re-injection; deletion stops new injection |
| Service-mesh coexistence | No Istio/Envoy on the VPS | Kubernetes with a mesh | Credential Vault is used only with mesh injection disabled, or the documented alternative is used |
| OpenLIT production auth/TLS | Community UI is loopback-only, no built-in auth | Staging reverse proxy with OIDC/mTLS | Unauthenticated UI/OTLP is rejected; authorized traces still ingest |
| OpenLIT multi-org migration edge case | We hit and removed one stale-org case | Fresh OpenLIT volume with two orgs/projects | Onboarding and Telemetry work with the documented workaround; no null `projectId` |
| Load, concurrency and failure injection | 1 CPU / ~1.9 GB RAM cannot represent production; SQLite broker is single-instance | 4+ CPU / 8+ GB staging host or Kubernetes | p95 latency/error budgets pass; queueing and backpressure behave; no cross-tenant leaks |
| Chaos: sandbox crash, network partition, disk full, OTel down | Not safe/meaningful to fully exercise on the shared VPS | Disposable staging cluster | Security fails closed; tracing fails open without changing enforcement |
| Multi-instance broker | SQLite lease store is single-instance | Future PostgreSQL-backed broker or one replica only | Exactly-once lease semantics hold; no split-brain |

---

### 2. Test the real Linux sandbox tiers

Do this on a **disposable Linux VM**, not on the production VPS.

#### 2.1 Prepare the host

```bash
sudo apt-get update
sudo apt-get install -y bubblewrap libseccomp2 python3-venv git
# Debian/Ubuntu may expose this knob:
sudo sysctl -w kernel.unprivileged_userns_clone=1 || true
sudo sysctl -w user.max_user_namespaces=28633
# Ubuntu 24.04 AppArmor restriction can block unprivileged user namespaces.
# Only change this on a dedicated test VM:
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 || true
```

Check:

```bash
bwrap --version
unshare --user --map-root-user true && echo userns-ok
```

#### 2.2 Run the sandbox suite natively

```bash
git clone <your-runtime-shield-repo> Runtime-Shield
cd Runtime-Shield
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt

python jail_factory.py --self-test
python -m pytest tests/test_sandbox_security.py -q
```

Pass criteria:

- `operational: true`
- `open_bridge_py`, `create_in_rules_dir`, `create_env_file`, `write_etc`, `inet_socket`, `read_denied_secret` are denied
- `ptrace_syscall`, `process_vm_readv_syscall`, `io_uring_setup_syscall` return `eperm`
- the live end-to-end test `test_bridge_launch_path_enforces_sandbox_end_to_end` passes

#### 2.3 Test the container fallback's Landlock path

The `ContainerSeccompJailer` uses Landlock when the container boundary is the fallback. On a Landlock-capable kernel:

```bash
python - <<'PY'
import jail_factory
print("landlock ABI:", jail_factory.landlock_abi_version())
PY
python -m pytest -q tests/test_sandbox_security.py -k landlock
```

Pass: the project directory is not writable, the workspace is writable, and the test reports denied with a real `EPERM`/`EACCES` rather than a generic exception.

#### 2.4 Test nsjail and Landlock-only selection

The factory prefers Docker, then bubblewrap, then nsjail, then Landlock. To test the lower tiers, use a VM with the higher tiers unavailable:

```bash
# In a dedicated VM, after installing nsjail:
python - <<'PY'
import os
from jail_factory import JailFactory
j = JailFactory.get_jailer("scanner-provider", os.getcwd(), {}, [])
print(type(j).__name__)
PY
```

Expected:

- Docker absent + bubblewrap absent + nsjail present → `NSJailer`
- Docker/bwrap/nsjail absent + Landlock available → `LandlockJailer`
- none available → fail-closed `RuntimeError`, never a bare host process

Do not uninstall Docker from a shared host. Use a snapshot/VM.

---

### 3. Test gVisor

Use a Linux x86_64 VM with Docker. Follow the official gVisor install guide: <https://gvisor.dev/docs/user_guide/install/>

Typical setup:

```bash
curl -fsSL https://gvisor.dev/archive.key | sudo gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" | sudo tee /etc/apt/sources.list.d/gvisor.list
sudo apt-get update && sudo apt-get install -y runsc
sudo runsc install
sudo systemctl restart docker
docker info | grep -i runsc
```

Then:

```bash
OPENSANDBOX_USE_GVISOR=true OPENSANDBOX_REQUIRE_GVISOR=true \
  python -m pytest tests/test_sandbox_security.py -q
```

In a deployed stack, set:

```dotenv
OPENSANDBOX_USE_GVISOR=true
OPENSANDBOX_REQUIRE_GVISOR=true
```

Check the provider container:

```bash
docker inspect <provider-container> --format '{{.HostConfig.Runtime}}'
```

Expected: `runsc`.

Fail-closed test:

1. On a host without `runsc`, set `OPENSANDBOX_REQUIRE_GVISOR=true`.
2. Restart the gateway.
3. Call a high-risk tool after HITL approval.
4. Expected: HTTP 503 with a gVisor-unavailable message. No fallback to `runc`.

**Important:** OpenSandbox's docs say gVisor is not compatible with the egress sidecar and Credential Vault. Use Kubernetes with Kata/Firecracker for the remote vault path. Test gVisor for the local provider jailer, not as a replacement for the OpenSandbox vault.

---

### 4. Test Windows and WSL

#### Windows 10/11

Use a Windows VM with:

- Python 3.11+
- `pip install pywin32`
- Docker Desktop with Linux containers if you also want the Compose stack

Test the Windows wrapper directly:

```powershell
python .\windows_sandbox.py --provider scanner-provider -- cmd /c "echo windows-sandbox-ok"
```

Pass criteria:

- the child process starts
- it runs under a restricted token with the Administrators SID disabled
- Job Object process/memory limits are applied
- a second process cannot escape the job
- a missing/invalid command fails closed

Then start the Compose stack and verify the provider logs show `WindowsJailer`; the Windows Docker Desktop path cannot bind-mount arbitrary Windows paths for stdio providers, which is why the fallback exists.

#### WSL

- Use WSL2, not WSL1.
- Repeat the native Linux bwrap tests inside WSL2.
- On WSL1, startup must fail closed with the WSL1 warning. It must not run unsandboxed.

---

### 5. Test Kubernetes OpenSandbox

Use a disposable staging cluster (EKS/AKS/GKE/k3s). For a local cluster, use k3s on a Linux VM; `kind` can work but nested egress/nftables behavior is not equivalent to a real cluster.

Follow the upstream guide: <https://github.com/opensandbox-group/OpenSandbox/blob/main/docs/deployment/index.md>

High-level steps:

```bash
git clone https://github.com/opensandbox-group/OpenSandbox.git
cd OpenSandbox

# Follow the upstream Helm install order:
#   base/CRDs/RBAC -> controller -> ingress gateway -> lifecycle server
# The exact chart paths and values are version-specific; use the docs for your release.
kubectl create namespace opensandbox-system
kubectl create namespace opensandbox
```

Configure the server with the Kubernetes runtime (see `server/opensandbox_server/examples/example.config.k8s.toml`):

```toml
[runtime]
type = "kubernetes"
execd_image = "opensandbox/execd:v1.1.0"

[kubernetes]
namespace = "opensandbox"
workload_provider = "batchsandbox"
batchsandbox_template_file = "/path/to/batchsandbox-template.yaml"

[egress]
image = "opensandbox/egress:v1.1.7"
mode = "dns+nft"
```

Then point Runtime Shield at the Kubernetes lifecycle server:

```dotenv
OPENSANDBOX_SERVER_URL=https://<opensandbox-server-endpoint>
OPENSANDBOX_SERVER_API_KEY=<key>
RUNTIME_SHIELD_SANDBOX_BACKEND=opensandbox
```

Run the demo:

```bash
curl ... http://127.0.0.1:5001/v1/agent/demo
```

Pass criteria:

- a sandbox Pod/BatchSandbox CRD appears in `kubectl get pods -n opensandbox`
- the egress sidecar is present and `dns+nft` is active
- Credential Vault injection works
- the trace has `sandbox.create`/file/vault/exec/destroy spans
- no credential appears in the pod env/files/logs/trace

Also test the documented limitation: pause/resume deletes the pod and the vault is empty after resume. Re-create the vault and confirm the first request fails without it and succeeds after re-creation.

---

### 6. Test real LLM providers

Use a **staging** project and a small budget. Never commit keys.

```dotenv
OPENAI_API_KEY=<staging key>
# or
NVIDIA_API_KEY=<staging key>
NIM_BASE_URL=https://integrate.api.nvidia.com/v1
# or
HF_TOKEN=<staging token>
```

Restart the gateway and call the real path:

```bash
curl -s http://127.0.0.1:5001/v1/chat/completions \
  -H "Authorization: Bearer $RUNTIME_SHIELD_GATEWAY_API_KEY" \
  -H "X-SPIFFE-ID: spiffe://runtime-shield/llm-agent" \
  -H "X-SPIFFE-CERT: $SPIFFE_CERT" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"Say hello"}],"stream":false}'
```

Pass criteria in OpenLIT:

- `chat` span has `gen_ai.provider.name=openai`
- actual `gen_ai.usage.input_tokens`/`output_tokens` and a non-zero cost
- prompt/response content is redacted but present
- no API key in span attributes or logs

Test failures:

- invalid key → upstream error and fallback flag (`runtime_shield.llm.fallback=true`)
- provider timeout → error span or fallback, no hang
- streaming → final span is emitted after `[DONE]`

**Current limitation:** `/v1/agent/demo` uses a deterministic mock planner so the full agent → LLM → sandbox trace is reproducible. Real provider calls are traced in `/v1/chat/completions`; the demo planner is not a real LLM. If you need a real LLM + sandbox in one trace, add a real-provider branch to the demo endpoint or use LibreChat with explicit trace-context propagation.

---

### 7. Test real credentials with OpenSandbox Vault

Use a disposable GitHub fine-grained token with read-only access to a test repo. Do **not** use a production token.

Because Runtime Shield's demo backend is fixed to `runtime-shield/demo` and `vault-upstream.test`, use a standalone OpenSandbox SDK harness for a real upstream:

```python
import os
from datetime import timedelta
from opensandbox import SandboxSync
from opensandbox.config import ConnectionConfigSync
from opensandbox.models.sandboxes import (
    Credential, CredentialBinding, CredentialProxyConfig,
    NetworkPolicy, NetworkRule, SandboxImageSpec,
)

REAL_TOKEN = os.environ["GITHUB_TEST_TOKEN"]  # never print it
sandbox = SandboxSync.create(
    SandboxImageSpec("curlimages/curl:8.10.1"),
    connection_config=ConnectionConfigSync(domain="<opensandbox-host>:8090"),
    timeout=timedelta(minutes=5),
    network_policy=NetworkPolicy(
        defaultAction="deny",
        egress=[NetworkRule(action="allow", target="api.github.com")],
    ),
    credential_proxy=CredentialProxyConfig(enabled=True),
)
try:
    sandbox.credential_vault.create(
        credentials=[Credential(name="github", source={"value": REAL_TOKEN})],
        bindings=[CredentialBinding(
            name="github-read",
            match={"schemes": ["https"], "hosts": ["api.github.com"],
                   "methods": ["GET"], "paths": ["/repos/<owner>/<repo>"]},
            auth={"type": "bearer", "credential": "github"},
        )],
    )
    result = sandbox.commands.run(
        "curl -fsS https://api.github.com/repos/<owner>/<repo>"
    )
    print("".join(p.text for p in result.logs.stdout)[:200])
finally:
    sandbox.destroy()
```

Pass criteria:

- GitHub returns the repo JSON
- the sandbox command contains no token
- the sandbox env/files contain no token
- OpenSandbox logs and your application traces contain no token
- deleting the vault stops new injection

Also test the negative cases: wrong path, wrong method, wrong host, expired/revoked token, vault deletion, and a resolver down for exchange credentials.

---

### 8. Test OpenSandbox exchange credentials

Requires server/egress/SDK 1.2.1+ and a header resolver.

1. Start a local resolver:
   - `unix:///run/spi/spi.sock`, or
   - `https://header-resolver.internal` with a test CA.
2. Create a vault credential with `source={"type": "exchange", "endpoint": ...}`.
3. Create a typeless binding `auth={"credential": "..."}` with host/method/path.
4. Run a request from the sandbox.
5. Verify a fresh header was injected per request.
6. Stop the resolver.
7. Verify the request fails closed with **407**, not an unauthenticated request.

Test static and exchange credentials on the same host with disjoint paths; verify cross-references are rejected with 400.

---

### 9. Test OpenLIT at production quality

#### Auth/TLS

Put OpenLIT behind an OIDC/mTLS reverse proxy. Verify:

- unauthenticated UI access is rejected
- OTLP ingestion with `Authorization: Bearer <openlit-api-key>` works
- ingestion without the key is rejected when `OTLP_REQUIRE_API_KEY=true`
- trace UI data is scoped to the intended organisation/project

#### Persistence and retention

- Restart ClickHouse and OpenLIT; confirm existing traces remain.
- Confirm the `otel_*` TTL policy is what you expect.
- Fill the disk deliberately in a disposable environment; confirm ingest errors are visible and the collector does not silently drop security telemetry.
- Stop the collector; the gateway must keep enforcing security (tracing is fail-open).

#### Load

Use k6 or Locust on a larger staging host:

```bash
# Example: generate OTLP spans directly with an OTel SDK load generator,
# or drive /v1/chat/completions at a controlled rate.
```

Measure:

- gateway p50/p95 latency
- trace export failures/queue depth
- ClickHouse insert latency
- OpenLIT UI query latency
- memory/CPU headroom

The 1-CPU VPS cannot produce meaningful production numbers.

#### Multi-org edge case

Use a fresh OpenLIT volume and create two organisations/projects. OpenLIT 2.1.1's migration runner picks the oldest DB config; if the Telemetry page reports `Cannot read properties of null (reading 'projectId')`, use a fresh volume or remove the stale org/config. Record whether the newer OpenLIT release fixes it.

---

### 10. Test scale, concurrency and failure injection

#### Load/concurrency

- 4+ CPU, 8+ GB RAM staging host.
- Run concurrent `/v1/agent/demo` requests (with HITL auto-approved in the test harness).
- Run many broker leases and redemptions concurrently.
- Verify SQLite lease store behavior; do not run multiple broker replicas against the same SQLite file.
- Verify OpenSandbox create/destroy rate and port allocation.
- Verify OpenLIT/ClickHouse ingestion under load.

#### Chaos

Use disposable infrastructure:

```bash
# Sandbox crash / kill
docker kill <sandbox-container>
# Network partition / latency
sudo tc qdisc add dev eth0 root netem delay 200ms loss 5%
# Memory pressure (in a dedicated VM)
stress-ng --vm 2 --vm-bytes 80% --timeout 60s
# OTel collector down
docker compose stop otel-collector
# Keycloak/OPA/OpenBao down
docker compose stop keycloak opa openbao
```

Expected:

- **Security fails closed** when identity/policy/sandbox/vault is unavailable.
- **Tracing fails open**; a collector outage must not block enforcement.
- A sandbox crash returns 502/503 and records an error span.
- A network policy bypass attempt is denied by `dns+nft`, not just DNS.
- A vault deletion stops new injection; in-flight requests finish or fail per the documented drain window.

#### Security testing

Run in CI/staging:

```bash
bandit -r .
semgrep --config auto .
pip-audit
npm audit --production
trivy fs .
trivy image <gateway-image>
gitleaks detect
```

Add manual checks for:

- JWT algorithm confusion / expired / wrong audience
- SPIFFE header spoofing with a bad certificate
- OPA default-deny and rule shadowing
- path traversal and symlink escape
- SSRF and DNS rebinding
- prompt injection into tool arguments
- secret exfiltration through logs/traces/errors
- HITL race/denial/timeouts
- lease replay, wrong workload, wrong alias, wrong resource
- cross-tenant access with two users/orgs

Some of these can run on the VPS; full assurance needs an independent staging environment and preferably a reviewer.

---

### 11. Browser/UI testing beyond headless Chromium

The runbook used headless Chromium via Playwright. On a desktop test machine:

- Run Chromium, Firefox, WebKit/Edge (Playwright projects or BrowserStack).
- Test the real LibreChat login, MCP OAuth consent, HITL dashboard, and OpenLIT UI at desktop and mobile widths.
- Test accessibility with axe-core.
- Test file upload/download and long-running streams.
- Test the OpenLIT UI with an authenticated reverse proxy.

The embedded screenshots in `Full_Replication_and_Running_Steps.docx` are evidence of the headless browser path; they are not a substitute for cross-browser testing.

---

### 12. Minimum acceptance gates

Before calling a deployment production-ready, require:

- [ ] Native bwrap self-test and live escape tests pass on the target Linux host.
- [ ] gVisor mode either passes or is explicitly not used.
- [ ] Landlock/Container fallback is behaviorally tested on the target kernel.
- [ ] Windows tier is tested on the target Windows build if Windows is supported.
- [ ] OpenSandbox Kubernetes mode is tested on the target cluster if used.
- [ ] OpenSandbox provider sandboxes are created for every configured provider and survive beyond the TTL renewal window.
- [ ] High and critical profiles use dedicated lifecycle endpoints or explicitly labelled `*-fallback` profiles with `strong_isolation=false` recorded in audit/trace. `OPENSANDBOX_ALLOW_HARDENED_FALLBACK=false` must restore fail-closed behaviour.
- [ ] Provider environments contain no client secrets or upstream API keys.
- [ ] Real provider keys are tested in staging with cost/token traces.
- [ ] Real credentials are tested with a disposable account; secret scans are clean.
- [ ] Vault exchange/pause/resume/delete behavior matches the documented semantics.
- [ ] OpenLIT auth/TLS/retention/backpressure are tested.
- [ ] Load, failover and chaos tests pass on production-sized infrastructure.
- [ ] SAST/DAST/dependency/image/secret scans are clean or accepted.
- [ ] OpenSandbox server-side span support is tracked upstream; do not claim it exists today.

---

### 13. What cannot be “tested” because it does not exist yet

- OpenSandbox 1.2.1 server-side lifecycle **trace spans**. It emits metrics only. Runtime Shield creates client-side spans around SDK calls. Track OpenSandbox issues #1766 and #2721; do not claim a server-side span tree until the upstream feature exists.
- True OpenSandbox gVisor + egress Credential Vault compatibility. The upstream docs state gVisor is not compatible with the egress sidecar; use Kata/Firecracker/Kubernetes for that combination.
- Production multi-tenant isolation with a single Docker socket. The Docker-socket control plane is root-equivalent; use Kubernetes or separate hosts for real tenants.

If you want, I can turn this into executable scripts/CI jobs for a specific target: native Linux, gVisor, Kubernetes, Windows, or a chaos/load lab.
