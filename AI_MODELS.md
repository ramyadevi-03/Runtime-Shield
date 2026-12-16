# Runtime Shield — AI Model Registry

## 1. Conversational AI Model

| Property | Details |
|---|---|
| Provider | NVIDIA NIM |
| Model | `nvidia/nemotron-3.5-super-vl-120b-a12b` |
| Purpose | Natural-language understanding and MCP tool calling |
| API | `https://integrate.api.nvidia.com/v1/chat/completions` |
| Integration | LibreChat → Runtime Shield Gateway → NVIDIA NIM |
| Status | Working — verified December 16, 2026 |

**Example:** "Show me all files in secure-experiment-zone" automatically invokes `list_directory`.

## 2. Embedding Model

| Property | Details |
|---|---|
| Provider | NVIDIA NIM |
| Model | `nvidia/nemotron-3.5-embed-8b` |
| Purpose | Semantic intent matching and tool discovery |
| API | `https://integrate.api.nvidia.com/v1/embeddings` |
| Expected dimensions | 4096 |
| Status | Previously tested; intermittent dimension mismatch requires investigation |

## 3. Security Integration

- Keycloak — Authentication
- SPIFFE — Workload identity verification
- OPA — Tool authorization
- HITL — Human approval for sensitive actions
- OpenSandbox — Isolated tool execution
- Runtime Shield — Gateway enforcement and audit logging

## 4. Implementation Notes

- NVIDIA conversational models must support structured `tool_calls`.
- MCP tool names may require reversible sanitization for NVIDIA API compatibility.
- Streaming SSE responses must contain correctly formatted assistant roles and tool-call chunks, with a single terminating `[DONE]`.
- API credentials are configured through environment variables. Never store actual API keys in documentation.
- Existing smart mock fallback should not be mistaken for successful conversational model inference.

## 5. Known Issues

- Legacy `meta-llama/Llama-3-8b-instruct` conversational model returned HTTP 404.
- LibreChat automatic conversation-title generation still references the legacy model and needs updating.
- Embedding dimension mismatch (4095 versus expected 4096) needs separate investigation.