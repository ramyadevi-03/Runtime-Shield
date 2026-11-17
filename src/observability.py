"""OpenTelemetry/OpenLIT tracing for Runtime Shield.

The gateway is not an OpenAI-SDK application: it proxies LLM calls through
``httpx`` and executes tools through MCP.  OpenLIT is therefore used for its
OpenTelemetry setup, GenAI semantic conventions, pricing helpers and UI, while
this module creates explicit GenAI/agent/tool/sandbox spans around the real
call sites.

Security invariants:
  * known secret values are replaced before an attribute is set;
  * prompts/responses are redacted and length-bounded;
  * tool arguments/results and sandbox output are redacted;
  * trace headers never contain credentials (W3C traceparent only);
  * tracing is fail-open (a broken exporter must not break enforcement).
"""

from __future__ import annotations

import atexit
import contextvars
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass, field
from contextlib import contextmanager
from typing import Any, Dict, Iterable, Iterator, List, Optional
from urllib.parse import urlsplit

logger = logging.getLogger("runtime_shield.observability")

try:  # OpenTelemetry is installed in the gateway image.
    from opentelemetry import context as otel_context
    from opentelemetry import propagate as otel_propagate
    from opentelemetry import trace as otel_trace
    from opentelemetry.trace import Span, SpanKind, Status, StatusCode

    _OTEL_AVAILABLE = True
except Exception:  # pragma: no cover - only for minimal local test installs
    otel_context = None
    otel_propagate = None
    otel_trace = None
    Span = Any  # type: ignore
    SpanKind = Any  # type: ignore
    Status = Any  # type: ignore
    StatusCode = Any  # type: ignore
    _OTEL_AVAILABLE = False

try:
    from openlit.semcov import SemanticConvention as SC
except Exception:  # pragma: no cover - OpenLIT is optional outside the image
    class _FallbackSC:
        GEN_AI_OPERATION = "gen_ai.operation.name"
        GEN_AI_PROVIDER_NAME = "gen_ai.provider.name"
        GEN_AI_REQUEST_MODEL = "gen_ai.request.model"
        GEN_AI_RESPONSE_MODEL = "gen_ai.response.model"
        GEN_AI_REQUEST_IS_STREAM = "gen_ai.request.is_stream"
        GEN_AI_USAGE_INPUT_TOKENS = "gen_ai.usage.input_tokens"
        GEN_AI_USAGE_OUTPUT_TOKENS = "gen_ai.usage.output_tokens"
        GEN_AI_USAGE_COST = "gen_ai.usage.cost"
        GEN_AI_INPUT_MESSAGES = "gen_ai.input.messages"
        GEN_AI_OUTPUT_MESSAGES = "gen_ai.output.messages"
        GEN_AI_RESPONSE_FINISH_REASONS = "gen_ai.response.finish_reasons"
        GEN_AI_CONVERSATION_ID = "gen_ai.conversation.id"
        GEN_AI_AGENT_NAME = "gen_ai.agent.name"
        GEN_AI_AGENT_ID = "gen_ai.agent.id"
        GEN_AI_OPERATION_TYPE_CHAT = "chat"
        GEN_AI_OPERATION_TYPE_TOOLS = "execute_tool"
        GEN_AI_TOOL_NAME = "gen_ai.tool.name"
        GEN_AI_TOOL_CALL_ARGUMENTS = "gen_ai.tool.call.arguments"
        GEN_AI_TOOL_CALL_RESULT = "gen_ai.tool.call.result"
        MCP_TOOL_NAME = "mcp.tool.name"
        MCP_TOOL_ARGUMENTS = "mcp.tool.arguments"
        MCP_TOOL_RESULT = "mcp.tool.result"
        GEN_AI_SYSTEM_OPENAI = "openai"
        SERVER_ADDRESS = "server.address"
        SERVER_PORT = "server.port"
        ERROR_TYPE = "error.type"

    SC = _FallbackSC()  # type: ignore


# OpenLIT's SemanticConvention class evolves between releases.  The gateway
# must keep working when a constant is renamed or not yet present, so fill in
# standard GenAI names for any missing symbol.
_SC_DEFAULTS = {
    "GEN_AI_OPERATION": "gen_ai.operation.name",
    "GEN_AI_PROVIDER_NAME": "gen_ai.provider.name",
    "GEN_AI_REQUEST_MODEL": "gen_ai.request.model",
    "GEN_AI_RESPONSE_MODEL": "gen_ai.response.model",
    "GEN_AI_REQUEST_IS_STREAM": "gen_ai.request.is_stream",
    "GEN_AI_USAGE_INPUT_TOKENS": "gen_ai.usage.input_tokens",
    "GEN_AI_USAGE_OUTPUT_TOKENS": "gen_ai.usage.output_tokens",
    "GEN_AI_USAGE_COST": "gen_ai.usage.cost",
    "GEN_AI_INPUT_MESSAGES": "gen_ai.input.messages",
    "GEN_AI_OUTPUT_MESSAGES": "gen_ai.output.messages",
    "GEN_AI_RESPONSE_FINISH_REASONS": "gen_ai.response.finish_reasons",
    "GEN_AI_CONVERSATION_ID": "gen_ai.conversation.id",
    "GEN_AI_AGENT_NAME": "gen_ai.agent.name",
    "GEN_AI_AGENT_ID": "gen_ai.agent.id",
    "GEN_AI_OPERATION_TYPE_CHAT": "chat",
    "GEN_AI_OPERATION_TYPE_TOOLS": "execute_tool",
    "GEN_AI_TOOL_NAME": "gen_ai.tool.name",
    "GEN_AI_TOOL_CALL_ARGUMENTS": "gen_ai.tool.call.arguments",
    "GEN_AI_TOOL_CALL_RESULT": "gen_ai.tool.call.result",
    "MCP_TOOL_NAME": "mcp.tool.name",
    "MCP_TOOL_ARGUMENTS": "mcp.tool.arguments",
    "MCP_TOOL_RESULT": "mcp.tool.result",
    "SERVER_ADDRESS": "server.address",
    "SERVER_PORT": "server.port",
    "ERROR_TYPE": "error.type",
    "GEN_AI_SYSTEM_OPENAI": "openai",
}
for _sc_name, _sc_default in _SC_DEFAULTS.items():
    if not hasattr(SC, _sc_name):
        setattr(SC, _sc_name, _sc_default)


_TRACER = None
_INITIALIZED = False
_INIT_LOCK = threading.Lock()
_SECRET_CACHE: tuple[float, tuple[str, ...]] = (0.0, ())


@dataclass
class TraceContext:
    """Request-scoped trace state shared with sync/async child helpers."""

    span: Any
    trace_id: str
    path: str
    agent_name: str = "runtime-shield"
    conversation_id: str = ""
    attributes: Dict[str, Any] = field(default_factory=dict)


_CURRENT: contextvars.ContextVar[Optional[TraceContext]] = contextvars.ContextVar(
    "runtime_shield_trace_context", default=None
)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


def _max_chars() -> int:
    return max(256, _env_int("RUNTIME_SHIELD_TRACE_MAX_CHARS", 4000))


def _capture_content() -> bool:
    return _env_bool("RUNTIME_SHIELD_OTEL_CAPTURE_CONTENT", True)


def _known_secret_values() -> tuple[str, ...]:
    """Return current secret-shaped environment values, longest first.

    Only values that are long enough to be credentials are considered.  This
    deliberately does not redact ordinary words such as a username or a model
    name.
    """
    global _SECRET_CACHE
    now = time.monotonic()
    cached_at, cached = _SECRET_CACHE
    if now - cached_at < 5.0:
        return cached

    exact_names = {
        "NVIDIA_API_KEY",
        "NVIDIA_NIM_API_KEY",
        "NIM_API_KEY",
        "OPENAI_API_KEY",
        "HF_TOKEN",
        "HUGGINGFACE_TOKEN",
        "JWT_SECRET",
        "JWT_REFRESH_SECRET",
        "CREDS_KEY",
        "CREDS_IV",
        "DASHBOARD_API_KEY",
        "RUNTIME_SHIELD_GATEWAY_API_KEY",
        "RUNTIME_SHIELD_JIT_CLIENT_SECRET",
        "RUNTIME_SHIELD_MCP_CLIENT_SECRET",
        "RUNTIME_SHIELD_KEYCLOAK_PROVIDER_CLIENT_SECRET",
        "RUNTIME_SHIELD_FS_PROVIDER_TOKEN",
        "RUNTIME_SHIELD_EGRESS_EXECUTOR_TOKEN",
        "RUNTIME_SHIELD_DEV_JIT_TOKEN",
        "KEYCLOAK_ADMIN_PASSWORD",
        "KEYCLOAK_USER_PASSWORD",
        "OPENID_CLIENT_SECRET",
        "OPENID_SESSION_SECRET",
        "OPENSANDBOX_SERVER_API_KEY",
        "OPENSANDBOX_VAULT_DEMO_TOKEN",
        "OPENBAO_ROOT_TOKEN",
        "OPENBAO_SECRET_ID",
        "OPENBAO_ROLE_ID",
        "BROKER_DEV_AGENT_SECRET",
        "BROKER_DEV_EGRESS_SECRET",
        "BROKER_DEV_ADMIN_SECRET",
        "OPENLIT_DB_PASSWORD",
        "KEYCLOAK_HTTPS_KEY_STORE_PASSWORD",
    }
    suffixes = (
        "_SECRET",
        "_TOKEN",
        "_PASSWORD",
        "_API_KEY",
        "_PRIVATE_KEY",
        "_CLIENT_SECRET",
        "_EXECUTOR_TOKEN",
        "_AGENT_SECRET",
        "_EGRESS_SECRET",
        "_ADMIN_SECRET",
        "_SESSION_SECRET",
    )
    values: list[str] = []
    for name, value in os.environ.items():
        if not value or len(value) < 8:
            continue
        upper = name.upper()
        if upper in exact_names or upper.endswith(suffixes):
            values.append(value)
    # Longest first so a token containing another token is fully removed.
    unique = tuple(sorted(set(values), key=len, reverse=True))
    _SECRET_CACHE = (now, unique)
    return unique


_SECRET_PATTERNS = (
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"(?i)\b(api[_-]?key|token|secret|password|authorization)\s*[:=]\s*[^\s,;]+"),
)


def redact_text(value: Any) -> str:
    """Redact known secrets and credential-shaped strings, then truncate."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    for secret in _known_secret_values():
        if secret and secret in text:
            text = text.replace(secret, "[REDACTED]")
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(
            lambda m: (
                f"{m.group(1)}=[REDACTED]"
                if m.lastindex and m.group(1)
                else "[REDACTED]"
            ),
            text,
        )
    limit = _max_chars()
    if len(text) > limit:
        text = text[:limit] + "…[truncated]"
    return text


def redact_obj(value: Any) -> Any:
    """Recursively redact a JSON-like object without stringifying it."""
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for key, item in value.items():
            key_s = str(key)
            if re.search(r"(?i)(authorization|api[_-]?key|token|secret|password)", key_s):
                out[key_s] = "[REDACTED]"
            else:
                out[key_s] = redact_obj(item)
        return out
    if isinstance(value, (list, tuple, set)):
        return [redact_obj(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def safe_json(value: Any) -> str:
    try:
        return redact_text(json.dumps(redact_obj(value), ensure_ascii=False, default=str))
    except Exception:
        return redact_text(str(value))


def safe_headers(headers: Optional[Dict[str, Any]]) -> Dict[str, str]:
    """Return headers safe for logs/traces (values redacted)."""
    if not headers:
        return {}
    secret_keys = re.compile(r"(?i)(authorization|cookie|token|secret|api[_-]?key|password)")
    return {
        str(k): ("[REDACTED]" if secret_keys.search(str(k)) else redact_text(str(v)))
        for k, v in headers.items()
    }


def _normalize_messages(messages: Any) -> List[Dict[str, Any]]:
    if not _capture_content():
        return []
    if not isinstance(messages, list):
        return [{"role": "user", "parts": [{"type": "text", "content": redact_text(messages)}]}]
    out: List[Dict[str, Any]] = []
    for message in messages:
        if not isinstance(message, dict):
            out.append({"role": "unknown", "parts": [{"type": "text", "content": redact_text(message)}]})
            continue
        role = str(message.get("role") or "unknown")
        content = message.get("content")
        parts: List[Dict[str, Any]] = []
        if isinstance(content, str):
            parts.append({"type": "text", "content": redact_text(content)})
        elif isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    parts.append({"type": "text", "content": redact_text(item["text"])})
                else:
                    parts.append({"type": "text", "content": redact_text(item)})
        tool_calls = message.get("tool_calls")
        if isinstance(tool_calls, list):
            for call in tool_calls:
                if not isinstance(call, dict):
                    continue
                fn = call.get("function") if isinstance(call.get("function"), dict) else {}
                parts.append(
                    {
                        "type": "tool_call",
                        "name": redact_text(fn.get("name", "")),
                        "arguments": redact_text(fn.get("arguments", "")),
                        "id": redact_text(call.get("id", "")),
                    }
                )
        out.append({"role": role, "parts": parts})
    return out


def _normalize_completion(text: Any, tool_calls: Any = None) -> List[Dict[str, Any]]:
    if not _capture_content():
        return []
    parts: List[Dict[str, Any]] = []
    if isinstance(text, str) and text:
        parts.append({"type": "text", "content": redact_text(text)})
    if isinstance(tool_calls, list):
        for call in tool_calls:
            if not isinstance(call, dict):
                continue
            fn = call.get("function") if isinstance(call.get("function"), dict) else {}
            parts.append(
                {
                    "type": "tool_call",
                    "name": redact_text(fn.get("name", "")),
                    "arguments": redact_text(fn.get("arguments", "")),
                    "id": redact_text(call.get("id", "")),
                }
            )
    return [{"role": "assistant", "parts": parts}]


def current_trace() -> Optional[TraceContext]:
    return _CURRENT.get()


def current_span() -> Any:
    ctx = current_trace()
    if ctx is not None:
        return ctx.span
    if _OTEL_AVAILABLE:
        return otel_trace.get_current_span()
    return None


def current_trace_id() -> str:
    ctx = current_trace()
    if ctx is not None:
        return ctx.trace_id
    if _OTEL_AVAILABLE:
        span = otel_trace.get_current_span()
        if span and span.get_span_context().is_valid:
            return format(span.get_span_context().trace_id, "032x")
    return ""


def trace_headers() -> Dict[str, str]:
    """W3C trace context plus a readable trace id for service logs."""
    headers: Dict[str, str] = {}
    if _OTEL_AVAILABLE:
        try:
            otel_propagate.inject(headers)
        except Exception:
            pass
    trace_id = current_trace_id()
    if trace_id:
        headers["X-Runtime-Trace-Id"] = trace_id
    return headers


def _set_attributes(span: Any, attributes: Optional[Dict[str, Any]]) -> None:
    if not span or not attributes:
        return
    for key, value in attributes.items():
        if value is None:
            continue
        try:
            if isinstance(value, (list, tuple, set)):
                items = list(value)
                if all(isinstance(item, (str, bool, int, float)) for item in items):
                    span.set_attribute(
                        str(key),
                        tuple(
                            redact_text(item) if isinstance(item, str) else item
                            for item in items
                        ),
                    )
                else:
                    span.set_attribute(str(key), safe_json(items))
            elif isinstance(value, dict):
                span.set_attribute(str(key), safe_json(value))
            elif isinstance(value, (bool, int, float)):
                span.set_attribute(str(key), value)
            else:
                span.set_attribute(str(key), redact_text(value))
        except Exception:
            # A malformed attribute must never break enforcement.
            continue


def _record_error(span: Any, error: BaseException) -> None:
    if not span:
        return
    message = redact_text(f"{type(error).__name__}: {error}")
    try:
        span.set_attribute(SC.ERROR_TYPE, type(error).__name__)
        span.set_attribute("error.message", message)
        span.set_status(Status(StatusCode.ERROR, message))
    except Exception:
        pass


def _provider_for_model(model: str) -> str:
    lower = (model or "").lower()
    if "llama" in lower or "nvidia" in lower or "nim" in lower:
        return "nvidia_nim"
    if "huggingface" in lower:
        return "huggingface"
    if lower.startswith("claude"):
        return "anthropic"
    return "openai"


def _parse_url(url: str) -> tuple[str, int]:
    try:
        parsed = urlsplit(url)
        return parsed.hostname or "", parsed.port or (443 if parsed.scheme == "https" else 80)
    except Exception:
        return "", 0


@dataclass
class LLMSpan:
    """Open span plus the metadata needed when a streaming response ends."""

    span: Any
    model: str
    provider: str
    prompt_messages: Any
    stream: bool
    started: float = field(default_factory=time.time)
    finished: bool = False
    attributes: Dict[str, Any] = field(default_factory=dict)

    def set_attribute(self, key: str, value: Any) -> None:
        _set_attributes(self.span, {key: value})


def init_observability(app: Any = None) -> bool:
    """Initialise OpenLIT/OTel once and instrument the FastAPI app."""
    global _TRACER, _INITIALIZED
    with _INIT_LOCK:
        if _INITIALIZED:
            return _TRACER is not None
        _INITIALIZED = True
        if not _env_bool("RUNTIME_SHIELD_OTEL_ENABLED", True):
            logger.info("Observability disabled by RUNTIME_SHIELD_OTEL_ENABLED")
            return False
        if not _OTEL_AVAILABLE:
            logger.warning("OpenTelemetry SDK is unavailable; tracing is disabled")
            return False

        endpoint = (
            os.getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
            or os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
            or ""
        ).strip()
        service_name = os.getenv(
            "RUNTIME_SHIELD_OTEL_SERVICE_NAME", "runtime-shield-gateway"
        )
        environment = os.getenv("RUNTIME_SHIELD_OTEL_ENVIRONMENT", "development")
        pricing_path = os.getenv(
            "RUNTIME_SHIELD_OTEL_PRICING_FILE",
            os.path.join(os.path.dirname(os.path.dirname(__file__)), "observability", "pricing.json"),
        )

        try:
            import openlit

            kwargs: Dict[str, Any] = {
                "application_name": service_name,
                "environment": environment,
                "otlp_endpoint": endpoint or None,
                "disable_batch": _env_bool("RUNTIME_SHIELD_OTEL_DISABLE_BATCH", False),
                "capture_message_content": False,
                "disable_metrics": True,
                "disabled_instrumentors": [
                    # We create explicit GenAI/agent/tool/sandbox spans.  Avoid
                    # duplicate or uncontrolled content capture from generic
                    # HTTP and MCP instrumentors.
                    "fastapi",
                    "starlette",
                    "httpx",
                    "requests",
                    "urllib",
                    "urllib3",
                    "aiohttp-client",
                    "mcp",
                    "openai",
                    "anthropic",
                ],
                "max_content_length": _max_chars(),
            }
            if os.path.isfile(pricing_path):
                kwargs["pricing_json"] = pricing_path
            openlit.init(**kwargs)
        except Exception as exc:
            logger.warning(
                "OpenLIT initialization failed (%s); continuing with plain OTel/no tracing",
                type(exc).__name__,
            )

        if app is not None:
            try:
                from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

                FastAPIInstrumentor.instrument_app(
                    app,
                    excluded_urls="health,healthz,metrics,api/health",
                )
            except Exception as exc:
                logger.warning("FastAPI instrumentation unavailable: %s", type(exc).__name__)

            _TRACER = otel_trace.get_tracer("runtime-shield")
            install_http_tracing(app)

        _TRACER = _TRACER or otel_trace.get_tracer("runtime-shield")
        atexit.register(shutdown_observability)
        logger.info(
            "OpenTelemetry tracing initialised (service=%s endpoint=%s)",
            service_name,
            endpoint or "console/noop",
        )
        return True


def shutdown_observability() -> None:
    """Flush/stop the tracer provider at process exit."""
    if not _OTEL_AVAILABLE:
        return
    try:
        provider = otel_trace.get_tracer_provider()
        if hasattr(provider, "force_flush"):
            provider.force_flush(timeout_millis=2000)
        if hasattr(provider, "shutdown"):
            provider.shutdown()
    except Exception:
        pass


def install_http_tracing(app: Any) -> None:
    """Install a lightweight agent-request span around every HTTP request."""
    if not _OTEL_AVAILABLE or _TRACER is None:
        return

    @app.middleware("http")
    async def _runtime_shield_trace_middleware(request, call_next):
        path = request.url.path
        parent = otel_trace.get_current_span()
        parent_ctx = (
            otel_trace.set_span_in_context(parent)
            if parent and parent.get_span_context().is_valid
            else None
        )
        span = _TRACER.start_span(
            f"agent.request {request.method} {path}",
            context=parent_ctx,
            kind=SpanKind.SERVER,
        )
        trace_id = format(span.get_span_context().trace_id, "032x")
        ctx = TraceContext(
            span=span,
            trace_id=trace_id,
            path=path,
            agent_name=os.getenv("RUNTIME_SHIELD_AGENT_NAME", "runtime-shield"),
        )
        token = _CURRENT.set(ctx)
        _set_attributes(
            span,
            {
                "http.request.method": request.method,
                "url.path": path,
                "user_agent.original": request.headers.get("user-agent", ""),
                "runtime_shield.trace_id": trace_id,
                "gen_ai.agent.name": ctx.agent_name,
            },
        )
        try:
            response = await call_next(request)
            _set_attributes(
                span,
                {
                    "http.response.status_code": response.status_code,
                    "runtime_shield.trace_id": trace_id,
                },
            )
            try:
                response.headers["X-Runtime-Trace-Id"] = trace_id
            except Exception:
                pass
            if response.status_code >= 500:
                span.set_status(Status(StatusCode.ERROR, f"HTTP {response.status_code}"))
            else:
                span.set_status(Status(StatusCode.OK))
            return response
        except Exception as exc:
            _record_error(span, exc)
            raise
        finally:
            _CURRENT.reset(token)
            try:
                span.end()
            except Exception:
                pass


def update_request_span(name: str, attributes: Optional[Dict[str, Any]] = None) -> None:
    ctx = current_trace()
    if ctx is None:
        return
    try:
        ctx.span.update_name(redact_text(name))
    except Exception:
        pass
    _set_attributes(ctx.span, attributes)


def begin_llm_span(
    *,
    model: str,
    messages: Any,
    stream: bool,
    provider: Optional[str] = None,
    server_url: str = "",
    conversation_id: str = "",
    parent: Any = None,
) -> LLMSpan:
    """Open a GenAI chat span.  Always returns an object, even when tracing is off."""
    parent = parent or current_span()
    if not _OTEL_AVAILABLE or _TRACER is None:
        return LLMSpan(None, model, provider or _provider_for_model(model), messages, stream)
    parent_ctx = (
        otel_trace.set_span_in_context(parent)
        if parent and getattr(parent, "get_span_context", lambda: None)()
        else None
    )
    span = _TRACER.start_span(
        f"chat {model or 'unknown'}",
        context=parent_ctx,
        kind=SpanKind.CLIENT,
    )
    host, port = _parse_url(server_url)
    attrs = {
        SC.GEN_AI_OPERATION: SC.GEN_AI_OPERATION_TYPE_CHAT,
        SC.GEN_AI_PROVIDER_NAME: provider or _provider_for_model(model),
        SC.GEN_AI_REQUEST_MODEL: model,
        SC.GEN_AI_REQUEST_IS_STREAM: bool(stream),
        SC.SERVER_ADDRESS: host,
        SC.SERVER_PORT: port,
        SC.GEN_AI_CONVERSATION_ID: conversation_id,
        SC.GEN_AI_AGENT_NAME: os.getenv("RUNTIME_SHIELD_AGENT_NAME", "runtime-shield"),
        "runtime_shield.trace_id": current_trace_id(),
    }
    if _capture_content():
        attrs[SC.GEN_AI_INPUT_MESSAGES] = safe_json(_normalize_messages(messages))
    _set_attributes(span, attrs)
    return LLMSpan(span, model, provider or _provider_for_model(model), messages, stream)


def _estimate_tokens(text: Any) -> int:
    if not isinstance(text, str) or not text:
        return 0
    # Deliberately conservative approximation for mock/local responses.  Real
    # upstream usage values always take precedence.
    return max(1, len(text) // 4)


def compute_cost(model: str, input_tokens: int, output_tokens: int) -> float:
    """Use OpenLIT pricing when available; otherwise configured fallback rates."""
    try:
        from openlit._config import OpenlitConfig
        from openlit.__helpers import get_chat_model_cost

        pricing = getattr(OpenlitConfig, "pricing_info", {}) or {}
        cost = get_chat_model_cost(model, pricing, int(input_tokens), int(output_tokens))
        if cost:
            return float(cost)
    except Exception:
        pass
    try:
        input_rate = float(os.getenv("RUNTIME_SHIELD_LLM_INPUT_COST_PER_1K", "0") or 0)
        output_rate = float(os.getenv("RUNTIME_SHIELD_LLM_OUTPUT_COST_PER_1K", "0") or 0)
        return (input_tokens / 1000.0) * input_rate + (output_tokens / 1000.0) * output_rate
    except Exception:
        return 0.0


def finish_llm_span(
    llm: LLMSpan,
    *,
    output: Any = "",
    usage: Optional[Dict[str, Any]] = None,
    tool_calls: Any = None,
    finish_reason: str = "",
    error: Optional[BaseException] = None,
    estimated_tokens: Optional[bool] = None,
) -> None:
    if llm is None or llm.finished:
        return
    llm.finished = True
    span = llm.span
    if span is None:
        return
    usage = usage or {}
    try:
        input_tokens = int(usage.get("prompt_tokens") or usage.get("input_tokens") or 0)
        output_tokens = int(usage.get("completion_tokens") or usage.get("output_tokens") or 0)
        if not input_tokens and not output_tokens:
            prompt_text = json.dumps(_normalize_messages(llm.prompt_messages), ensure_ascii=False)
            output_text = output if isinstance(output, str) else safe_json(output)
            input_tokens = _estimate_tokens(prompt_text)
            output_tokens = _estimate_tokens(output_text)
            estimated_tokens = True if estimated_tokens is None else estimated_tokens
        attrs: Dict[str, Any] = {
            SC.GEN_AI_USAGE_INPUT_TOKENS: input_tokens,
            SC.GEN_AI_USAGE_OUTPUT_TOKENS: output_tokens,
            SC.GEN_AI_USAGE_COST: compute_cost(llm.model, input_tokens, output_tokens),
            SC.GEN_AI_RESPONSE_MODEL: llm.model,
            "runtime_shield.llm.latency_ms": int((time.time() - llm.started) * 1000),
        }
        if _capture_content():
            attrs[SC.GEN_AI_OUTPUT_MESSAGES] = safe_json(
                _normalize_completion(output, tool_calls)
            )
        if finish_reason:
            attrs[SC.GEN_AI_RESPONSE_FINISH_REASONS] = [redact_text(finish_reason)]
        if estimated_tokens:
            attrs["runtime_shield.tokens.estimated"] = True
        if error is not None:
            attrs[SC.ERROR_TYPE] = type(error).__name__
            attrs["error.message"] = redact_text(f"{type(error).__name__}: {error}")
        _set_attributes(span, attrs)
        if error is not None:
            span.set_status(Status(StatusCode.ERROR, redact_text(str(error))))
        else:
            span.set_status(Status(StatusCode.OK))
    finally:
        try:
            span.end()
        except Exception:
            pass


def _parse_sse_line(line: str, state: Dict[str, Any]) -> None:
    if not line.startswith("data:"):
        return
    payload = line[5:].strip()
    if not payload or payload == "[DONE]":
        return
    try:
        chunk = json.loads(payload)
    except Exception:
        return
    if not isinstance(chunk, dict):
        return
    if chunk.get("usage") and isinstance(chunk["usage"], dict):
        state["usage"] = chunk["usage"]
    for choice in chunk.get("choices", []) or []:
        if not isinstance(choice, dict):
            continue
        delta = choice.get("delta") or choice.get("message") or {}
        if isinstance(delta, dict):
            content = delta.get("content")
            if isinstance(content, str):
                state["content"].append(content)
            tool_calls = delta.get("tool_calls")
            if isinstance(tool_calls, list):
                for call in tool_calls:
                    fn = call.get("function") if isinstance(call.get("function"), dict) else {}
                    if fn.get("name") or fn.get("arguments"):
                        state["tool_calls"].append(call)
        if choice.get("finish_reason"):
            state["finish_reason"] = choice["finish_reason"]


def instrument_llm_response(llm: LLMSpan, response: Any) -> Any:
    """Attach completion/token attributes to a FastAPI response.

    For streaming responses the span is kept open until the body iterator ends;
    for JSON responses it is finalised immediately.
    """
    if llm is None or llm.span is None:
        return response

    body_iterator = getattr(response, "body_iterator", None)
    if body_iterator is not None:
        async def _traced():
            state: Dict[str, Any] = {"content": [], "tool_calls": [], "usage": {}, "finish_reason": ""}
            try:
                async for raw in body_iterator:
                    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
                    for line in text.splitlines():
                        _parse_sse_line(line, state)
                    yield raw
            except Exception as exc:
                finish_llm_span(
                    llm,
                    output="".join(state["content"]),
                    usage=state["usage"],
                    tool_calls=state["tool_calls"],
                    finish_reason=state["finish_reason"],
                    error=exc,
                )
                raise
            finally:
                if not llm.finished:
                    finish_llm_span(
                        llm,
                        output="".join(state["content"]),
                        usage=state["usage"],
                        tool_calls=state["tool_calls"],
                        finish_reason=state["finish_reason"],
                    )

        response.body_iterator = _traced()
        return response

    body = getattr(response, "body", b"")
    if isinstance(body, bytes):
        text = body.decode("utf-8", "replace")
    else:
        text = str(body)
    output = text
    usage: Dict[str, Any] = {}
    finish_reason = ""
    tool_calls: Any = None
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            usage = data.get("usage", {}) if isinstance(data.get("usage"), dict) else {}
            choices = data.get("choices") or []
            if choices and isinstance(choices[0], dict):
                choice = choices[0]
                message = choice.get("message") or {}
                output = message.get("content") or ""
                tool_calls = message.get("tool_calls")
                finish_reason = choice.get("finish_reason") or ""
    except Exception:
        pass
    finish_llm_span(
        llm,
        output=output,
        usage=usage,
        tool_calls=tool_calls,
        finish_reason=finish_reason,
    )
    return response


def begin_operation_span(
    name: str,
    *,
    attributes: Optional[Dict[str, Any]] = None,
    parent: Any = None,
    kind: Any = None,
) -> Any:
    """Start a child span that the caller will finish explicitly."""
    parent = parent or current_span()
    if not _OTEL_AVAILABLE or _TRACER is None:
        return None
    parent_ctx = (
        otel_trace.set_span_in_context(parent)
        if parent and getattr(parent, "get_span_context", lambda: None)()
        else None
    )
    span = _TRACER.start_span(
        redact_text(name),
        context=parent_ctx,
        kind=kind if kind is not None else SpanKind.INTERNAL,
    )
    _set_attributes(span, {"runtime_shield.trace_id": current_trace_id(), **(attributes or {})})
    return span


def finish_operation_span(
    span: Any,
    *,
    attributes: Optional[Dict[str, Any]] = None,
    error: Optional[BaseException] = None,
) -> None:
    if span is None:
        return
    try:
        _set_attributes(span, attributes)
        if error is not None:
            _record_error(span, error)
        else:
            span.set_status(Status(StatusCode.OK))
    finally:
        try:
            span.end()
        except Exception:
            pass


@contextmanager
def operation_span(
    name: str,
    *,
    kind: Any = None,
    attributes: Optional[Dict[str, Any]] = None,
    parent: Any = None,
) -> Iterator[Any]:
    """Create a child span (or a null span if tracing is disabled)."""
    parent = parent or current_span()
    if not _OTEL_AVAILABLE or _TRACER is None:
        yield None
        return
    parent_ctx = (
        otel_trace.set_span_in_context(parent)
        if parent and getattr(parent, "get_span_context", lambda: None)()
        else None
    )
    span = _TRACER.start_span(
        redact_text(name),
        context=parent_ctx,
        kind=kind if kind is not None else SpanKind.INTERNAL,
    )
    _set_attributes(span, {"runtime_shield.trace_id": current_trace_id(), **(attributes or {})})
    token = None
    try:
        if otel_context is not None:
            token = otel_context.attach(otel_trace.set_span_in_context(span))
        yield span
    except Exception as exc:
        _record_error(span, exc)
        raise
    else:
        try:
            span.set_status(Status(StatusCode.OK))
        except Exception:
            pass
    finally:
        if token is not None:
            try:
                otel_context.detach(token)
            except Exception:
                pass
        try:
            span.end()
        except Exception:
            pass


def sandbox_span(operation: str, **attributes: Any):
    """Convenience span for every sandbox lifecycle/exec/file operation."""
    attrs = {
        "sandbox.operation": operation,
        "sandbox.backend": os.getenv("RUNTIME_SHIELD_SANDBOX_BACKEND", "opensandbox"),
        **attributes,
    }
    return operation_span(f"sandbox.{operation}", attributes=attrs)


def begin_tool_span(tool_name: str, arguments: Any, *, parent: Any = None) -> Any:
    parent = parent or current_span()
    if not _OTEL_AVAILABLE or _TRACER is None:
        return None
    parent_ctx = (
        otel_trace.set_span_in_context(parent)
        if parent and getattr(parent, "get_span_context", lambda: None)()
        else None
    )
    span = _TRACER.start_span(
        f"execute_tool {tool_name}",
        context=parent_ctx,
        kind=SpanKind.INTERNAL,
    )
    _set_attributes(
        span,
        {
            SC.GEN_AI_OPERATION: SC.GEN_AI_OPERATION_TYPE_TOOLS,
            SC.GEN_AI_TOOL_NAME: tool_name,
            SC.GEN_AI_TOOL_CALL_ARGUMENTS: safe_json(arguments),
            SC.MCP_TOOL_NAME: tool_name,
            SC.MCP_TOOL_ARGUMENTS: safe_json(arguments),
            "runtime_shield.trace_id": current_trace_id(),
        },
    )
    return span


def finish_tool_span(
    span: Any,
    *,
    result: Any = None,
    error: Optional[BaseException] = None,
) -> None:
    if span is None:
        return
    try:
        if result is not None:
            _set_attributes(
                span,
                {
                    SC.GEN_AI_TOOL_CALL_RESULT: safe_json(result),
                    SC.MCP_TOOL_RESULT: safe_json(result),
                },
            )
        if error is not None:
            _record_error(span, error)
        else:
            span.set_status(Status(StatusCode.OK))
    finally:
        try:
            span.end()
        except Exception:
            pass


@contextmanager
def agent_span(
    name: str,
    *,
    attributes: Optional[Dict[str, Any]] = None,
    parent: Any = None,
) -> Iterator[Any]:
    attrs = {
        "gen_ai.operation.name": "invoke_agent",
        "gen_ai.agent.name": os.getenv("RUNTIME_SHIELD_AGENT_NAME", "runtime-shield"),
        **(attributes or {}),
    }
    with operation_span(f"agent {name}", kind=SpanKind.INTERNAL, attributes=attrs, parent=parent) as span:
        yield span


def record_event(name: str, attributes: Optional[Dict[str, Any]] = None) -> None:
    span = current_span()
    if span is None:
        return
    try:
        span.add_event(
            redact_text(name),
            attributes={
                str(k): redact_text(v) if not isinstance(v, (bool, int, float)) else v
                for k, v in (attributes or {}).items()
            },
        )
    except Exception:
        pass


__all__ = [
    "TraceContext",
    "LLMSpan",
    "init_observability",
    "shutdown_observability",
    "install_http_tracing",
    "current_trace",
    "current_span",
    "current_trace_id",
    "trace_headers",
    "update_request_span",
    "begin_llm_span",
    "finish_llm_span",
    "instrument_llm_response",
    "begin_operation_span",
    "finish_operation_span",
    "operation_span",
    "sandbox_span",
    "begin_tool_span",
    "finish_tool_span",
    "agent_span",
    "record_event",
    "redact_text",
    "redact_obj",
    "safe_json",
    "safe_headers",
    "compute_cost",
]
