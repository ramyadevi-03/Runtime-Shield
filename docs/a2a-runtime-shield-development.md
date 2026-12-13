# A2A and Runtime Shield development flow

This flow is development-only. It uses synthetic A2A identities and SOC data,
the checked-in Runtime Shield Rego policy, and a synthetic policy-data overlay.
No live Gateway, MCP provider, credential, host, or case system is contacted.

## Run

From PowerShell:

```powershell
Set-Location C:\Users\Lenovo\Desktop\runtime-shield-a2a-dev
$env:OPA_BINARY = 'C:\path\to\verified\opa.exe'
python -m src.a2a.interagent_demo
python -m src.a2a.runtime_shield_development_demo
python -m src.a2a.gateway_integration_demo
python -m pytest tests/a2a -q -ra
```

Use an OPA 1.23.0, Rego v1 local executable whose release checksum has been
verified. When `OPA_BINARY` is set, both the A2A and Gateway policies are
evaluated with that local CLI against the checked-in Rego. The Gateway evaluator
adds its synthetic-data overlay in a temporary location. This path does not
depend on Docker. If `OPA_BINARY` is unset, A2A uses the existing isolated OPA
container and Gateway uses its disposable, no-network OPA container path.

`interagent_demo` launches separate loopback Agent A and Agent B services and
verifies allow, deny, independent HITL approvals, reauthorization, and approval
replay. Agent B stores approval, replay, and synthetic execution state in
SQLite, defaulting to `%LOCALAPPDATA%\RuntimeShieldA2A\phase4h.sqlite3`. Set
`A2A_DEV_STATE_DB` to an absolute path outside this repository to select another
development database; tests use temporary directories. The database retains
operation fingerprints and bounded authorization metadata, not tool argument
mappings, bearer credentials, or private keys. All identities, approval
actions, and tool execution remain synthetic.

The Phase 4H persistence and restart tests are included in:

```powershell
python -m pytest tests/a2a/test_persistent_development.py -q -ra
```

For a disposable demo database, set `A2A_DEV_STATE_DB` to a temporary path
before running `interagent_demo`.

`gateway_integration_demo` opts into `A2A_DEV_INTEGRATION_ENABLED=true` only
for its own process. It sends synthetic requests through an in-process FastAPI
handler; it does not bind a port or start the deployed Gateway.

## Shared Gateway request path

The development A2A handler enters `GatewayPolicyRiskPath`, the same
dependency-injected policy/risk/HITL path used by `bridge.py`'s tool request
handler. It reuses `evaluate_tool_policy_with_engines`,
`FraudDetectionEngine.analyze`, and `requires_hitl`. The extracted
`FraudDetectionEngine` retains the Gateway's scoring thresholds, deduplication,
quarantine, learning-mode, honeypot, and decay behavior; its decay thread is
disabled in the isolated tests.

The A2A handler is disabled unless `A2A_DEV_INTEGRATION_ENABLED=true`.
Integration tests do not import `bridge.py`: the policy adapter uses disposable
offline OPA evaluation, identity and HITL use synthetic fixtures, and execution
continues only through the constrained synthetic mock boundary. No live
Gateway, provider, credential, or host action is involved.

## Optional loopback Gateway HTTP executor

`GatewayHttpToolExecutor` is an explicit, non-synthetic executor that can be
injected into `build_development_flow` with fixed `sandbox.read_repository`
mappings. It sends the existing JSON-RPC contract to `/v1/tool/execute` on a
numeric loopback HTTP address only. The default development flow still uses
`SyntheticSocExecutor`; mixing synthetic mappings with the HTTP executor is
rejected.

The evaluator must explicitly allow `sandbox.read_repository`, and the A2A
delegation must map to the Gateway-authorized target. Gateway policy evaluates
the target agent identity; the A2A policy continues to evaluate the delegated
source identity. The checked-in Gateway rule is bound to the `llm-agent`
identity, `repository:read`, and the fixed `runtime-shield/demo` repository;
its risk score requires an independent Gateway HITL approval.

No Keycloak/SPIFFE credential provider is supplied by this development flow.
The adapter requires an injected provider that verifies the Keycloak token,
issuer, audience, expiry, user subject, and target-bound SVID. Missing or
mismatched credentials fail closed, and the Gateway verifies the credentials
again. The isolated HTTP tests use fixture credentials and a local test server;
they do not verify Keycloak authentication or OpenSandbox execution. Live
sandbox execution remains unverified until the legitimate provider and
OpenSandbox configuration are available.

## Integration boundary

- `rules/runtime_shield.rego` and `rules/runtime_shield_data.json` supply the
  actual Gateway Rego policy. Four explicitly synthetic SOC rules are appended
  only to a temporary data file for the case-summary, CTI-deny, DFIR-HITL, and
  Gateway-deny scenarios.
- The standalone Phase 4D demo retains `RuntimeShieldRiskLedger`; the
  feature-gated Gateway handler instead invokes the extracted
  `FraudDetectionEngine` used by `bridge.py`.
- Tool registration, identity authentication, and approvals remain synthetic
  boundaries. HITL, replay, and final synthetic execution claims are persisted
  by SQLite in the Agent B service. Execution records only the operation ID,
  synthetic tool name, and action; it cannot invoke a real tool.
- A2A and Gateway HITL are separate approval tickets and each approval is
  revalidated before the constrained synthetic execution. The approval service
  itself is a fixture, not a Gateway HITL admin session.
- Reauthorization blocks policy/permission changes and risk escalation. A
  lower-risk result can proceed only with the same policy and permissions and
  without adding quarantine.

This does not certify production Gateway identity, distributed risk state,
Gateway-native HITL, or live provider execution.
