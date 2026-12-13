# Agentic Identity Implementation Changelog

This document records the changes implemented for **Target-Bound Agent Tokens (RFC 8707 & RFC 9396)** and **Per-Agent Workload IDs (SPIFFE & RFC 5280)**.

---

## 1. Target-Bound Agent Tokens (RFC 8707 & RFC 9396)

### Purpose
Prevent cross-provider token replay by binding each JIT token to the exact target MCP server/agent (`resource` indicator per **RFC 8707**) and optional structured tool/resource permissions (`authorization_details` per **RFC 9396**).

### Files Modified

| File | Changes |
|---|---|
| [mcp-firewall.yaml](../mcp-firewall.yaml) | Added canonical `resource` URIs (`https://mcp.runtime-shield.internal/<provider>`) to `filesystem-provider`, `keycloak-provider`, `database-provider`, `scanner-provider`, and `system-monitor-provider`. |
| [src/jit_validation.py](../src/jit_validation.py) | Added `is_valid_resource_indicator()` (RFC 8707 §2 URI check), `build_tool_authorization_detail()`, and `validate_authorization_details()` (`type: "runtime_shield_tool"`). Extended `validate_jit_claims()` with `expected_resource`, `expected_tool`, `expected_action`, and `require_authorization_details`. |
| [bridge.py](../bridge.py) | Added `provider_resource_map` / `get_provider_resource()`. Updated `build_provider_launch_spec()` to pass `RUNTIME_SHIELD_RESOURCE_URI` to providers. Updated `JITTokenManager.exchange_token()` (and its call sites) to send `resource` and optional `authorization_details`, and validate the returned claims. |
| [src/tools/rbac.ts](../src/tools/rbac.ts) | Added `expectedResource` and `expectedTool` to `AuthContext`, `verifyAuthContext()`, and `verifyJitToken()`. Added `validateAuthorizationDetails()`. Disabled `azp`-as-`aud` fallback when `expectedResource` is set. |
| [src/index.ts](../src/index.ts) | Wired `RUNTIME_SHIELD_RESOURCE_URI` as `expectedResource` / `expectedAudience` and passed `expectedTool: toolName` in `authContext`. |
| [tests/test_jit_validation.py](../tests/test_jit_validation.py) | Added unit tests `test_rfc8707_resource_indicator_validation`, `test_rfc8707_jit_claims_bind_target_resource_audience`, and `test_rfc9396_authorization_details_binding`. |

### Configuration Flags (Environment Variables)
- `RUNTIME_SHIELD_RESOURCE_URI`: Automatically injected per provider by `bridge.py` (`build_provider_launch_spec`).
- `RUNTIME_SHIELD_STRICT_RESOURCE_AUD=true`: Enforces that the exchanged JWT's `aud` claim contains the exact provider `resource` URI (requires Keycloak audience mapper for `resource`).
- `RUNTIME_SHIELD_ENABLE_RAR=true`: Sends RFC 9396 `authorization_details` on `JITTokenManager.exchange_token()`.
- `RUNTIME_SHIELD_REQUIRE_RAR=true`: Requires valid `authorization_details` in `bridge.py` and `src/tools/rbac.ts`.

---

## 2. Per-Agent Workload IDs (SPIFFE & RFC 5280)

### Purpose
Move from a single shared `spiffe://runtime-shield/bridge` identity to distinct per-provider / per-agent SPIFFE workload IDs, and replace the non-cryptographic trust-bundle check in TypeScript with real X.509 certificate chain, validity, and SAN URI verification.

### Files Created & Modified

| File | Changes |
|---|---|
| [src/spiffe_identity.py](../src/spiffe_identity.py) *(new)* | Added `is_valid_spiffe_id()`, `resolve_workload_spiffe_id()`, and `resolve_agent_identity_for_request()` for validating and resolving distinct `spiffe://runtime-shield/workload/<name>` identities. |
| [mcp-firewall.yaml](../mcp-firewall.yaml) | Added `spiffe_id` (`spiffe://runtime-shield/workload/<provider>`) to all five `mcp_servers` entries. |
| [bridge.py](../bridge.py) | Added `provider_spiffe_map`, `_load_provider_metadata_maps()`, and `get_provider_spiffe_id()`. Updated `build_provider_launch_spec()` to inject `SPIFFE_EXPECTED_ID` and `SPIFFE_WORKLOAD_ID` per provider. Added optional `target_spiffe_id` to `get_spiffe_headers()`. Updated `JITTokenManager.exchange_token()` to resolve per-agent `expected_workload` when `RUNTIME_SHIELD_PER_AGENT_SPIFFE=true`. |
| [src/tools/spiffeAuth.ts](../src/tools/spiffeAuth.ts) | Added `resolveExpectedSpiffeId()` (reads `SPIFFE_EXPECTED_ID` / `SPIFFE_WORKLOAD_ID` / `PROVIDER_NAME`). Replaced regex SAN extraction and string-only bundle check with `node:crypto` `X509Certificate` signature verification (`leaf.checkIssued(caCert)` + `leaf.verify(caCert.publicKey)`), `validFrom`/`validTo` window checks, and exact `URI:spiffe://...` SAN matching. |
| [tests/test_spiffe_identity.py](../tests/test_spiffe_identity.py) *(new)* | Added unit tests `test_is_valid_spiffe_id`, `test_resolve_workload_spiffe_id_uses_configured_or_derived`, and `test_resolve_agent_identity_for_request_prefers_valid_explicit_id`. |

### Configuration Flags (Environment Variables)
- `SPIFFE_EXPECTED_ID` / `SPIFFE_WORKLOAD_ID`: Injected per provider by `bridge.py` (`build_provider_launch_spec`).
- `RUNTIME_SHIELD_PER_AGENT_SPIFFE=true`: Switches `JITTokenManager.exchange_token()` to validate `workload_id` against the target provider's SPIFFE ID instead of the shared bridge ID.

---

## 3. Verification Summary

- **Python Unit Tests (`tests/test_jit_validation.py`, `tests/test_spiffe_identity.py`):** 8/8 tests passed via `python3`.
- **Python Bytecode Compile (`python3 -m py_compile`):** `bridge.py`, `src/jit_validation.py`, `src/spiffe_identity.py`, `tests/test_jit_validation.py`, and `tests/test_spiffe_identity.py` compiled cleanly.
- **TypeScript Build (`npm run build`):** Not executed in this environment (`npm` not installed); run `npm run build` in an environment with Node/npm before deploying `src/index.ts`, `src/tools/rbac.ts`, and `src/tools/spiffeAuth.ts`.

