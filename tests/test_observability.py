import json

import pytest
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from starlette.responses import JSONResponse

import src.observability as obs


@pytest.fixture
def tracing(monkeypatch):
    provider = TracerProvider()
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(obs, "_OTEL_AVAILABLE", True)
    monkeypatch.setattr(obs, "_TRACER", provider.get_tracer("test"))
    yield exporter
    provider.shutdown()


def _reset_secret_cache(monkeypatch):
    monkeypatch.setattr(obs, "_SECRET_CACHE", (0.0, ()))


def test_known_vault_secret_is_removed_everywhere(monkeypatch):
    secret = "vault-secret-value-1234567890"
    monkeypatch.setenv("OPENSANDBOX_VAULT_DEMO_TOKEN", secret)
    _reset_secret_cache(monkeypatch)
    text = f"header=Bearer {secret} token={secret} jwt=eyJabcdefgh.abcdefgh.abcdefgh"
    redacted = obs.redact_text(text)
    assert secret not in redacted
    assert "Bearer [REDACTED]" in redacted
    assert "[REDACTED]" in redacted


def test_safe_json_redacts_nested_secret_and_secret_keys(monkeypatch):
    secret = "nested-secret-value-123456"
    monkeypatch.setenv("OPENSANDBOX_VAULT_DEMO_TOKEN", secret)
    _reset_secret_cache(monkeypatch)
    encoded = obs.safe_json(
        {
            "authorization": f"Bearer {secret}",
            "nested": {"token": secret, "safe": "runtime-shield/demo"},
            "content": [{"name": "README.md", "type": "file"}],
        }
    )
    assert secret not in encoded
    assert "runtime-shield/demo" in encoded
    assert "README.md" in encoded


def test_llm_span_has_genai_tokens_cost_and_no_secret(monkeypatch, tracing):
    secret = "llm-secret-value-123456"
    monkeypatch.setenv("OPENSANDBOX_VAULT_DEMO_TOKEN", secret)
    monkeypatch.setenv("RUNTIME_SHIELD_LLM_INPUT_COST_PER_1K", "1.0")
    monkeypatch.setenv("RUNTIME_SHIELD_LLM_OUTPUT_COST_PER_1K", "2.0")
    _reset_secret_cache(monkeypatch)

    llm = obs.begin_llm_span(
        model="runtime-shield-agent",
        messages=[{"role": "user", "content": f"read with {secret}"}],
        stream=False,
        provider="runtime_shield_mock",
        server_url="http://runtime-shield.mock/v1/chat/completions",
    )
    obs.finish_llm_span(
        llm,
        output="repository runtime-shield/demo",
        usage={"prompt_tokens": 1000, "completion_tokens": 1000},
        finish_reason="stop",
    )
    spans = tracing.get_finished_spans()
    assert len(spans) == 1
    span = spans[0]
    assert span.name == "chat runtime-shield-agent"
    attrs = span.attributes
    assert attrs["gen_ai.operation.name"] == "chat"
    assert attrs["gen_ai.provider.name"] == "runtime_shield_mock"
    assert attrs["gen_ai.usage.input_tokens"] == 1000
    assert attrs["gen_ai.usage.output_tokens"] == 1000
    assert attrs["gen_ai.usage.cost"] == 3.0
    assert secret not in json.dumps(dict(attrs))
    assert "repository runtime-shield/demo" in attrs["gen_ai.output.messages"]


def test_json_response_span_captures_tool_call(monkeypatch, tracing):
    monkeypatch.setenv("OPENSANDBOX_VAULT_DEMO_TOKEN", "response-secret-123456")
    _reset_secret_cache(monkeypatch)
    payload = {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "sandbox.read_repository",
                                "arguments": '{"repository":"runtime-shield/demo"}',
                            },
                        }
                    ],
                },
                "finish_reason": "tool_calls",
            }
        ],
        "usage": {"prompt_tokens": 12, "completion_tokens": 8},
    }
    llm = obs.begin_llm_span(
        model="runtime-shield-agent",
        messages=[{"role": "user", "content": "read repo"}],
        stream=False,
    )
    obs.instrument_llm_response(llm, JSONResponse(content=payload))
    span = tracing.get_finished_spans()[0]
    assert list(span.attributes["gen_ai.response.finish_reasons"]) == ["tool_calls"]
    assert "sandbox.read_repository" in span.attributes["gen_ai.output.messages"]


def test_nested_operation_spans_keep_one_trace(tracing):
    with obs.operation_span("agent.run") as root:
        with obs.sandbox_span("exec", **{"sandbox.id": "sandbox-1"}):
            headers = obs.trace_headers()
            assert headers["traceparent"].startswith("00-")
        trace_id = obs.current_trace_id()
    spans = tracing.get_finished_spans()
    assert len(spans) == 2
    by_name = {s.name: s for s in spans}
    assert by_name["agent.run"].context.trace_id == by_name["sandbox.exec"].context.trace_id
    assert by_name["sandbox.exec"].parent.span_id == by_name["agent.run"].context.span_id
    assert by_name["sandbox.exec"].attributes["sandbox.id"] == "sandbox-1"
    assert trace_id


def test_llm_error_span_marks_error(tracing):
    from opentelemetry.trace import StatusCode

    llm = obs.begin_llm_span(
        model="runtime-shield-agent",
        messages=[{"role": "user", "content": "hello"}],
        stream=False,
    )
    obs.finish_llm_span(llm, error=RuntimeError("upstream timeout"))
    span = tracing.get_finished_spans()[0]
    assert span.status.status_code == StatusCode.ERROR
    assert span.attributes["error.type"] == "RuntimeError"


def test_sandbox_error_span_marks_error(tracing):
    from opentelemetry.trace import StatusCode

    with pytest.raises(RuntimeError):
        with obs.sandbox_span("exec", **{"sandbox.id": "sandbox-error"}):
            raise RuntimeError("sandbox crashed")
    span = tracing.get_finished_spans()[0]
    assert span.name == "sandbox.exec"
    assert span.status.status_code == StatusCode.ERROR
    assert span.attributes["sandbox.id"] == "sandbox-error"
