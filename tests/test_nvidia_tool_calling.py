import json
import re


def sanitize_nvidia_tools(tools, messages=None):
    """Mirror of bridge.py NVIDIA NIM tool-name sanitization."""
    nvidia_tool_name_map = {}
    for tool in tools or []:
        if isinstance(tool, dict) and tool.get("type") == "function" and isinstance(tool.get("function"), dict):
            orig_name = tool["function"].get("name", "")
            sanitized_name = re.sub(r"[^a-zA-Z0-9_-]", "__", orig_name)
            if sanitized_name != orig_name:
                nvidia_tool_name_map[sanitized_name] = orig_name
                tool["function"]["name"] = sanitized_name
    if nvidia_tool_name_map and messages:
        reverse_map = {v: k for k, v in nvidia_tool_name_map.items()}
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            if msg.get("role") == "tool" and msg.get("name") in reverse_map:
                msg["name"] = reverse_map[msg["name"]]
            for tc in msg.get("tool_calls") or []:
                if isinstance(tc, dict) and isinstance(tc.get("function"), dict):
                    fn_name = tc["function"].get("name", "")
                    if fn_name in reverse_map:
                        tc["function"]["name"] = reverse_map[fn_name]
    return nvidia_tool_name_map


def restore_tool_calls(tool_calls, nvidia_tool_name_map):
    """Mirror of bridge.py tool-name restoration."""
    for tc in tool_calls or []:
        if isinstance(tc, dict) and isinstance(tc.get("function"), dict):
            fn_name = tc["function"].get("name", "")
            if fn_name in nvidia_tool_name_map:
                tc["function"]["name"] = nvidia_tool_name_map[fn_name]


def test_dotted_mcp_tool_names_sanitized_and_restored():
    tools = [
        {"type": "function", "function": {"name": "sandbox.read_repository_mcp_runtime-shield-hitl"}},
        {"type": "function", "function": {"name": "list_directory_mcp_runtime-shield-hitl"}},
    ]
    messages = [
        {
            "role": "assistant",
            "tool_calls": [{"id": "1", "type": "function", "function": {"name": "sandbox.read_repository_mcp_runtime-shield-hitl"}}],
        },
        {"role": "tool", "name": "sandbox.read_repository_mcp_runtime-shield-hitl", "content": "{}"},
    ]

    name_map = sanitize_nvidia_tools(tools, messages)

    assert tools[0]["function"]["name"] == "sandbox__read_repository_mcp_runtime-shield-hitl"
    assert tools[1]["function"]["name"] == "list_directory_mcp_runtime-shield-hitl"
    assert messages[0]["tool_calls"][0]["function"]["name"] == "sandbox__read_repository_mcp_runtime-shield-hitl"
    assert messages[1]["name"] == "sandbox__read_repository_mcp_runtime-shield-hitl"

    response_tool_calls = [
        {"id": "call_1", "type": "function", "function": {"name": "sandbox__read_repository_mcp_runtime-shield-hitl", "arguments": "{}"}}
    ]
    restore_tool_calls(response_tool_calls, name_map)
    assert response_tool_calls[0]["function"]["name"] == "sandbox.read_repository_mcp_runtime-shield-hitl"


def test_sse_tool_call_stream_emits_role_and_stops_at_done():
    raw_lines = [
        'data: {"id":"chatcmpl-1","created":1,"model":"nvidia/nemotron-3.5-super-vl-120b-a12b","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"thinking"},"finish_reason":null}]}',
        'data: {"id":"chatcmpl-1","created":1,"model":"nvidia/nemotron-3.5-super-vl-120b-a12b","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"list_directory_mcp_runtime-shield-hitl","arguments":"{\\"path\\":\\"secure-experiment-zone\\"}"}}]},"finish_reason":"tool_calls"}]}',
        "data: [DONE]",
    ]
    emitted = []
    is_tool_call_stream = False
    sent_tool_call_role = False

    for line in raw_lines:
        data_content = line[6:].strip()
        if data_content == "[DONE]":
            if is_tool_call_stream:
                emitted.append("data: [DONE]\n\n")
                break
        chunk = json.loads(data_content)
        delta = chunk["choices"][0]["delta"]
        if "tool_calls" in delta:
            if not is_tool_call_stream:
                is_tool_call_stream = True
                if not sent_tool_call_role and delta.get("role") != "assistant":
                    emitted.append(
                        f'data: {json.dumps({"id": chunk["id"], "object": "chat.completion.chunk", "created": chunk["created"], "model": chunk["model"], "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}]})}\n\n'
                    )
                    sent_tool_call_role = True
        if is_tool_call_stream:
            emitted.append(f"data: {data_content}\n\n")

    assert len(emitted) == 3
    first = json.loads(emitted[0][6:])
    assert first["choices"][0]["delta"] == {"role": "assistant"}
    second = json.loads(emitted[1][6:])
    assert second["choices"][0]["delta"]["tool_calls"][0]["function"]["name"] == "list_directory_mcp_runtime-shield-hitl"
    assert emitted[2] == "data: [DONE]\n\n"
