# Isolated A2A visual demo

This is a test-only Compose project. It is intentionally separate from the
Runtime Shield demo and must not be used as a production service.

- The API evaluates the checked-in `rules/a2a_security.rego` through the local
  `opa` service and reuses the A2A authorization, approval, mapping, audit, and
  telemetry modules.
- The browser can select only three server-defined synthetic scenarios; it
  cannot submit an identity, credential, policy result, action, or resource.
- The approval service and audit/telemetry sinks are process-local memory.
  Approval state is lost on API restart and is not suitable for distributed
  production use.
- The tool boundary uses a fixed synthetic allowlist and reports mock outcomes.
  The host-isolation mapping does not isolate a host or call any real tool.
- Only the UI/API is published, on `127.0.0.1:8765`. OPA is not published.
- The containers share only the new internal network
  `runtime-shield-a2a-dev-isolated`; no named volumes, Docker socket,
  production configuration, or demo credentials are mounted.

Static validation only (does not build or start services):

```powershell
$env:COMPOSE_DISABLE_ENV_FILE = "1"
docker compose -f deploy/a2a-demo/compose.yaml -p runtime-shield-a2a-dev config --quiet
```

Starting this demo is intentionally outside the current preparation phase.
