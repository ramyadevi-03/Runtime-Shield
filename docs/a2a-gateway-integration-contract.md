# A2A Gateway Integration Contract (Phase 2D)

This document records a source-only inspection of the original
`Runtime-shield-1` checkout and the test-only contract implemented in the
isolated `runtime-shield-a2a-dev` worktree. No Gateway module was imported or
executed, and no active service registry or approval request was queried.

## Existing enforcement boundary

The production entry point is `bridge.execute_tool_proxy(request: Request) ->
JSONResponse`, registered at `POST /v1/tool/execute`. It accepts a
JSON-RPC-style body (`id`, `params.name`, `params.arguments`) and HTTP
authentication headers. In one route it normalizes the tool name, checks the
configured tool map, validates Keycloak identity and (when enabled) SPIFFE/SVID
identity, builds a `PolicyInput`, evaluates policy and fraud risk, intercepts
HITL, then routes to the applicable sandbox, credential-backed tool, or MCP
provider. The route also updates dashboard/audit state and tracing spans.
Importing `bridge.py` is unsafe for this phase because initialization and
module-level state are coupled to live integrations.

| Function / source | Inputs and outputs | Side effects / constraints |
|---|---|---|
| `bridge.execute_tool_proxy` | FastAPI `Request` with JSON-RPC body and auth headers; returns `JSONResponse` | Combined authentication, policy, risk, HITL, and execution flow. May contact OPA, MCP providers, broker/egress, or OpenSandbox; mutates dashboard and fraud state. It is not an authorization-only callable. |
| `OpaPolicyEngine.evaluate_policy(policy_input: PolicyInput) -> PolicyDecision` in `src/policy_engine.py` | Policy input with `user`, `workload`, `agent`, `mcp`, `resource`, and `request`; returns allow/reason/risk/redaction/quarantine/rule/backend fields | Sends an HTTP request to OPA (3-second timeout); errors fail closed. Do not construct a production adapter that substitutes another Python policy algorithm. |
| `FraudDetectionEngine.analyze(agent, decision, tool_name, tool_args, user_id, risk_delta_override) -> tuple[bool, str, str, str]` in `bridge.py` | Workload/agent ID, policy-like decision, tool metadata, user, optional policy risk delta | Mutates in-memory agent/user risk scores and deduplication state. Its constructor also starts a background decay thread. It must not be instantiated for this isolated contract. |
| `requires_hitl(tool_name, risk_delta, quarantine, credential_requires_hitl, sandbox_tool) -> bool` in `src/librechat_intent.py` | Existing tool and risk facts; returns a boolean | Classifier only. It marks sandbox/credential tools, selected high-risk tools, risk delta >= 10, or quarantine for HITL. |
| `hitl_approval_allows_execution(status) -> bool` in `src/librechat_intent.py` | Approval status string; returns a boolean | Pure status check. It is not proof of a scope-bound approval. |
| Gateway HITL block and `/api/approvals/{req_id}/action` | Tool request is placed in the in-memory `pending_approvals` map; administrator action is `approve`, `deny`, or `block` | The request coroutine waits on an `asyncio.Event`; timeout/deny returns before tool routing. Existing pending state includes Gateway-specific request data and is not an A2A approval API. No request was submitted. |
| `registered_tool(tool)` / `execute_registered_tool(tool, arguments, request_id)` in `src/credential_tools.py` | Registry lookup; execution accepts a configured tool, fixed repository arguments, request ID | Execution requests a broker lease and calls credential egress. Never called by this work. |
| `execute_repository_read(repository, request_id, parent_span, risk_delta, profile_name)` in `src/opensandbox_backend.py` | Repository and sandbox/profile context; returns `SandboxResult` | May check health, create/execute/destroy a remote sandbox, or use the configured local broker path. Never called by this work. |
| `telemetry.get_registered_tools()` / `bridge.reload_tool_mappings()` | DB-backed tool registry rows | Registry lookup reads the telemetry database; reload mutates the in-memory `tool_map` and `scope_map`. Neither was called. The active runtime catalog is therefore unverified. |
| `init_observability(app)`, `current_trace_id()`, `trace_headers()`, `begin_tool_span(...)`, `finish_tool_span(...)` in `src/observability.py` | App/trace context and tool span arguments/results | Initialization can configure OpenLIT/OTel and instrument FastAPI; span helpers can emit tool metadata. None was initialized or called. Trace propagation must not include credentials. |

`mcp-firewall.yaml` declares filesystem, Keycloak, database, scanner, and
system-monitor tools. The source also has `github.read_repository` in the
credential-tool registry and a special `sandbox.read_repository` path. None is
a registered SOC case-summary or host-isolation tool. A generic `read_file`
mapping would expose path selection and is not an acceptable substitute.
Host isolation remains unmapped.

## A2A-to-tool mapping

`src/a2a/tool_mapping.py` is a strict, injected allowlist:

- A mapping matches an exact `(action, resource)` pair and exact target agent.
- It requires configured scopes, selects a fixed tool name, and supplies only
  constant string arguments. Request JSON cannot choose a tool or arguments.
- The injected registry must confirm the exact tool is available; registry
  errors and missing tools deny.
- The mapper defaults to no entries. Synthetic entries require explicit
  `allow_synthetic=True`; the only test entry maps the synthetic SOC summary
  action to `a2a.test.case_summary` with a fixed synthetic case ID.
- No production mapping is currently configured. `soc.host.isolate` and
  `soc.case.export` are explicitly unmapped.

## Tool-boundary contract

`A2AEnforcementAdapter` uses this order:

1. Authenticate from the injected trusted interface. The source agent,
   initiating user, and workload identity are not accepted from request JSON.
2. Validate delegation schema, caller/source/user agreement, scope,
   audience, expiry, uniqueness/replay, and the actual A2A Rego decision.
3. Stop on DENY. For HITL, return only a pending context with the original
   user, source agent, workload, target, action, resource, scopes, grant,
   expiry, trace, and policy reason. It is not executable.
4. On ALLOW, create an exact mapped `ConstrainedToolRequest` and write a
   redacted preflight audit event.
5. Call `ExistingToolEnforcement.enforce(request)` exactly once. This is an
   atomic boundary contract: the production implementation must independently
   revalidate the verified user/workload, request and grant IDs, expiry,
   audience, target, action, resource, and original scope; evaluate existing
   Runtime Shield policy/risk/HITL; and dispatch only inside that same
   enforcement operation. There must be no detached `execute` method or
   unchecked path between authorization and execution.
6. Require the boundary result to echo the exact request/trace context and
   explicit effective permissions. Effective permissions must be a subset of
   the original delegation. Tool DENY and HITL stop with no execution. A
   timeout/error fails closed and reports execution state as unknown if the
   boundary may have started work.

`ToolBoundaryDecision` carries the second decision, policy ID/reason,
effective permissions, risk delta/classification, quarantine and HITL state.
`ToolBoundaryResult` reports whether execution was attempted and succeeded,
without returning tool output or case content.
The adapter and boundary types are interfaces for isolated tests only; there
is no production Gateway adapter in this phase.

## Isolated HITL lifecycle and approval-aware policy (Phases 2E-2F)

`src/a2a/approval.py` adds an injected, in-memory workflow for tests only.
Tickets bind the original request/grant IDs, verified user, source agent and
workload, target, audience, action/resource, scopes, issue/expiry times,
effective permissions, and the exact proposed operation. Only an injected
simulated approver with `a2a:approve` permission can approve or deny; the
initiating user cannot approve their own request. Agent request JSON has no
approval field.

The lifecycle is `PENDING -> APPROVED|DENIED|EXPIRED` and
`APPROVED -> CONSUMED|DENIED|EXPIRED`. State changes and consumption are
serialized by an in-process lock. Expired, denied, consumed, mismatched, or
unapproved tickets cannot resume. The store is neither durable nor
distributed and must not be used in production.

`A2AEnforcementAdapter.resume()` accepts only an approved ticket and the
original delegation. It reauthenticates the caller, validates the delegation,
and reevaluates the actual A2A Rego policy. The trusted approval workflow
provides a typed approval context containing the verified approver and exact
user/workload/agent/target/action/resource/scope/request binding; request JSON
cannot provide this context. `A2AAuthorizer` verifies that context against the
fresh authenticated request, and only the explicit host-isolation Rego rule
can transition that otherwise-HITL action to ALLOW after approval. Unknown or
unmapped actions remain denied.

The approval ticket ID provides a deterministic, distinct replay-guard claim
for this resumption attempt. After policy evaluation, the adapter compares the
exact fixed tool mapping to the approved operation, narrows permissions, and
atomically consumes the ticket before calling the same injected atomic tool
boundary. Concurrent resumption or subsequent use cannot consume the ticket
again. A changed A2A decision invalidates the approval. If the independent
tool boundary still returns HITL, a distinct tool-boundary approval is
created; the first approval cannot satisfy it. The original, trusted A2A
approval assertion remains attached to that second ticket only to support
fresh A2A policy reevaluation; it is not an execution credential. No real
action is performed by this workflow.

The simulated approver authenticator, approval store, and resumption flow are
test-only. Production requires replacing fixture authentication with the
Gateway's authenticated approver/role validation, the process-local store and
lock with a durable transactional single-use approval service, and the
in-process trusted context with authenticated service-to-service provenance.
The production verifier must supply the same exact scope binding to the A2A
policy evaluator. It also requires an independently reauthorized atomic tool
boundary; approval must not bypass existing risk, sandbox, or policy checks.

## Phase 2F demo readiness

The planned isolated walkthrough uses only the local OPA CLI, synthetic
delegations and the in-process mock boundary:

1. Submit an investigation-agent case-summary delegation and show the actual
   A2A Rego ALLOW plus the separately authorized synthetic summary mock.
2. Submit an out-of-scope CTI delegation and show Rego DENY before tool
   enforcement.
3. Submit the sensitive DFIR host-isolation delegation and show
   `HITL_REQUIRED`, a bound pending ticket, and no tool invocation.
4. Approve with the injected simulated approver; resume with the original
   delegation; show fresh authentication, policy evaluation against trusted
   approval context, atomic ticket consumption, and an independent mock tool
   ALLOW.
5. Show the fixed `a2a.test.host_isolation_simulation` result and redacted
   audit/telemetry events correlated by trace and request identifiers.

OPA evaluation of the checked-in A2A Rego policy, request validation, replay
protection, and the approval state machine are exercised as security logic in
this isolated test setup. Agent/approver identities are fixtures; approval
storage is in-memory; the tool boundary and both the SOC summary and host
isolation operations are synthetic mocks. No real isolation, Gateway, Keycloak,
OPA service, broker, sandbox, or OpenLIT integration is part of the demo.

## Audit and tracing contract

The test audit event correlates trace/request/grant IDs, action, mapped tool,
A2A and tool decisions/reasons, outcome, and counts of delegated/effective
permissions. User, agent, workload, and resource values are keyed-hashed;
raw scopes, credentials, tool arguments, case summaries, and tool results are
not recorded. `src/a2a/telemetry.py` adds an injected, in-memory test sink with
separate stages for delegation validation, A2A policy, mapping, tool-boundary,
HITL state transitions, and final mock outcome. It correlates resumption
attempts to the original request/grant and preserves the original trace ID;
identities and resources are keyed references. Neither the telemetry adapter
nor sink initializes or contacts OpenLIT, OTel, ClickHouse, or any running
service.

A future OpenLIT/OTel adapter should propagate the existing trace ID and emit
only the safe contract fields above. It must not pass raw `tool_args`,
prompts, case content, tokens, or secrets to spans. This implementation uses
an injected trace ID and in-memory audit sink only.

## Integration blockers and safe boundary

- The A2A `FixtureAuthenticator` is test-only. Production Keycloak/SPIFFE
  verification and a trusted source-agent-to-workload binding are not
  implemented.
- `execute_tool_proxy` combines the enforcement stages and cannot be called
  as a safe second-authorization interface. A future change must extract a
  shared, atomic policy-and-execution service inside the Gateway; it must not
  add an alternate unchecked tool path.
- No real SOC case-summary tool or host-isolation tool was found in the
  inspected source declarations. The live DB-backed registry was deliberately
  not queried, so active registration cannot be asserted.
- The existing HITL state is in-memory and route-specific; an A2A integration
  needs an approved context handoff and reauthorization contract before it can
  be used.
- OpenLIT/OTel initialization, credentials, external policy services, broker,
  sandbox, and MCP providers remain outside this test-only implementation.
