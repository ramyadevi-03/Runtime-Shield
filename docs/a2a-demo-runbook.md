# Isolated Runtime Shield A2A Demo Runbook

## Purpose and scope

This standalone proof of concept demonstrates authorization for delegated
agent-to-agent SOC requests. It exercises the A2A enforcement adapter against
the checked-in `rules/a2a_security.rego` policy, then independently checks
allowed operations at a synthetic tool boundary.

It does not integrate with, import, or change the protected Runtime Shield
Gateway. The demo uses a dedicated OPA container and synthetic scenario data;
it does not contact the existing Gateway, Keycloak, Credential Broker,
OpenBao, OpenSandbox, OpenLIT, or workshop services.

## How it relates to Runtime Shield

The A2A module is designed to authenticate an initiating agent, validate its
delegation, and authorize the requested target/action/resource before a tool
handoff. In a future production integration, an allowed request must still
pass through Runtime Shield's existing enforcement boundary, which must
independently reauthorize and execute atomically. An approval must not bypass
that boundary.

This demo proves the A2A policy and adapter contract only. It does not call
the existing `bridge.execute_tool_proxy` route: that route combines
authentication, policy, HITL, and execution and is not an authorization-only
API. Production Gateway integration still requires a reviewed shared
enforcement seam, real agent/workload authentication, and a durable approval
handoff.

## What is real and what is synthetic

- **Real policy evaluation:** the demo calls the isolated OPA service over the
  project network. OPA loads `rules/a2a_security.rego`; the UI displays the
  decision and policy ID from the resulting authorization audit event.
- **Independent tool check:** allowed operations pass through a separate
  mock boundary that verifies the fixed identity, action, resource, scope,
  and arguments. It does not invoke a real tool.
- **Synthetic identity and approval:** identities, credentials, and the
  simulated reviewer are fixtures defined server-side. They are not
  production authentication or human identity.
- **Synthetic data and outcomes:** the SOC case and host-isolation result are
  mock data/results. No live case is read and no host is isolated.
- **In-memory evidence:** approval state, audit events, and correlated
  telemetry are process-local and are lost when the demo process restarts.
  This is not a durable audit store or an OpenLIT/OTel integration.

## Agents and scenarios

| Scenario | Initiating agent → target | Request | Expected result |
| --- | --- | --- | --- |
| Investigation | Investigation Agent -> Case Summarizer | `soc.case.summary.read` on the synthetic case summary | OPA `ALLOW`, independent mock-boundary `ALLOW`, synthetic summary outcome |
| CTI | CTI Agent -> Containment Agent | `soc.host.isolate` on the synthetic host | OPA `DENY`; tool boundary is not invoked |
| DFIR | DFIR Agent -> Containment Agent | `soc.host.isolate` on the synthetic host | OPA `HITL_REQUIRED`; no operation runs while pending |

The CTI and DFIR requests use the same action and delegated scope. The
different authenticated agent identities lead to different policy results.
This illustrates why a caller-provided scope alone is not authorization.

## Browser walkthrough

Open [http://127.0.0.1:8765](http://127.0.0.1:8765). The interface labels the
environment as an isolated test demo.

### 1. Investigation ALLOW

1. In the Investigation Agent card, select **Evaluate delegation**.
2. Show the A2A policy decision and policy ID, then the separate
   **Independent tool boundary** result.
3. The final outcome should say that a synthetic case-summary operation
   succeeded and that no live case data was accessed.

### 2. CTI DENY

1. In the CTI Agent card, select **Evaluate delegation**.
2. Show the OPA `DENY` decision and the denial in the correlated event list.
3. The tool boundary should say **Not invoked**; no operation executes.

### 3. DFIR HITL and simulated approval

1. In the DFIR Agent card, select **Evaluate delegation**.
2. Show `HITL_REQUIRED`, `PENDING`, and the note that no operation has run.
   The simulated approval controls appear only for this pending request.
3. Select **Simulate human approval**.
4. Show the approved HITL state, the fresh A2A policy evaluation, and the
   independent tool-boundary `ALLOW`.
5. The final outcome is explicitly a synthetic isolation simulation; no host
   was isolated.

### 4. DFIR simulated denial

1. Run the DFIR scenario again to create a new pending request.
2. Select **Simulate human denial**.
3. Show the denied approval state and confirm the tool boundary was not
   invoked and no operation executed.

### 5. Expiry and replay evidence

The UI does not provide an expiry timer or replay button. Show these
properties using the focused tests instead (with the OPA CLI available):

```powershell
$env:OPA_BINARY = 'C:\path\to\opa.exe'
python -m pytest -q tests/a2a/test_hitl_telemetry.py -k "expired_approval_cannot_resume or consumed_approval_cannot_be_replayed or a2a_hitl_expiry_stops_without_execution or a2a_hitl_approval_reuse_is_rejected"
```

These tests verify that expired or consumed approval cannot resume execution.
The complete suite is:

```powershell
$env:OPA_BINARY = 'C:\path\to\opa.exe'
python -m pytest -q tests/a2a
```

## Audit and telemetry evidence

Use the **Audit and telemetry** panel and **Refresh** control. Keep the
displayed request and trace IDs together when presenting a flow. The timeline
shows correlated authorization and security stages, including policy,
mapping, HITL, and tool-boundary evidence where applicable.

The panel is redacted and in-memory. Do not present raw credentials, approval
tokens, case contents, or unrestricted tool arguments. A process restart
clears these demo events; they are not sent to OpenLIT or another telemetry
backend.

## Likely technical questions and limitations

- **Is this the actual OPA policy decision?** Yes. The application evaluates
  the mounted A2A Rego policy through the dedicated OPA service; policy
  decisions are not hardcoded in the browser.
- **Is this integrated with the current Gateway?** No. The production Gateway
  remains unchanged; integration is a separate, unstarted phase.
- **Are the agent identities or approver real?** No. They are server-side
  fixtures for this demo.
- **Does approval itself execute the request?** No. Approval resumes the
  request through fresh A2A policy evaluation and then the independent mock
  tool boundary.
- **Does the host-isolation action isolate a host?** No. It returns only a
  synthetic mock result.
- **Is this production HITL or audit storage?** No. Approval, audit, and
  telemetry are in-memory test components; expiry/replay behavior is covered
  by tests.
- **What is the network exposure?** The API is bound to
  `127.0.0.1:8765`, and OPA has no host-published port. OPA is exclusively
  on the internal A2A network. The demo also joins a dedicated non-internal
  `browser-access` bridge so Docker can publish the loopback API port; that
  bridge can provide outbound NAT. The demo has no live-service endpoints or
  production secrets configured. Do not add them.

## Safe project-scoped inspection

Run these commands from the A2A development worktree. Keep both the explicit
Compose file and project name; these commands inspect only the standalone A2A
project.

```powershell
$env:COMPOSE_DISABLE_ENV_FILE = '1'
docker compose -f deploy/a2a-demo/compose.yaml -p runtime-shield-a2a-dev config --quiet
docker compose -f deploy/a2a-demo/compose.yaml -p runtime-shield-a2a-dev ps
docker compose -f deploy/a2a-demo/compose.yaml -p runtime-shield-a2a-dev logs --tail=80 demo opa
docker port runtime-shield-a2a-dev-demo-1
docker port runtime-shield-a2a-dev-opa-1
curl.exe --fail http://127.0.0.1:8765/healthz
```

Expected port output is `8000/tcp -> 127.0.0.1:8765` for the demo and no
published port for OPA.

## Restore the standalone demo

From the A2A development worktree, start or restore only the named A2A
services. `--no-build` and `--pull never` avoid rebuilding or downloading
images; the explicit file and project name scope Compose to this demo.

```powershell
$env:COMPOSE_DISABLE_ENV_FILE = '1'
docker compose -f deploy/a2a-demo/compose.yaml -p runtime-shield-a2a-dev up -d --no-build --pull never opa demo
docker compose -f deploy/a2a-demo/compose.yaml -p runtime-shield-a2a-dev ps
```

Do not omit the explicit project name or Compose file, and do not run global
Docker cleanup. This runbook intentionally does not use a `down` command.
