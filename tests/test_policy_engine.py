from src.policy_engine import SemanticCachePolicyEngine
from src.librechat_intent import (
    classify_explicit_tool_intent,
    extract_quoted_write_file_content,
)
from src.librechat_intent import (
    has_verified_policy_context,
    hitl_approval_allows_execution,
    requires_hitl,
)


def test_explicit_write_file_is_classified_before_list_directory():
    body = {
        "tools": [
            {"function": {"name": "write_file_mcp_runtime-shield-hitl"}},
        ]
    }
    prompt = (
        "Use write_file to write \"Runtime Shield approved demo marker\" "
        "to secure-experiment-zone/runtime-shield-demo-approved.txt."
    )
    tool, path = classify_explicit_tool_intent(prompt, body)
    assert tool == "write_file"
    assert path == "secure-experiment-zone/runtime-shield-demo-approved.txt"


def test_natural_language_create_in_secure_zone_is_write_file():
    body = {
        "tools": [
            {"function": {"name": "write_file_mcp_runtime-shield-hitl"}},
        ]
    }
    prompt = (
        "Create secure-experiment-zone/hitl-demo-11.txt with the following "
        "content: HITL approval test requested by me on 2026-10-28."
    )
    tool, path = classify_explicit_tool_intent(prompt, body)
    assert tool == "write_file"
    assert path == "secure-experiment-zone/hitl-demo-11.txt"


def test_write_file_extracts_exact_quoted_text_from_tool_request():
    prompt = (
        'Use the write_file MCP tool to write the text "Runtime Shield HITL test" '
        "into secure-experiment-zone/hitl-test.txt."
    )
    assert extract_quoted_write_file_content(prompt) == "Runtime Shield HITL test"


def test_write_file_does_not_infer_missing_quoted_text():
    prompt = "Use write_file to write the text into secure-experiment-zone/hitl-test.txt."
    assert extract_quoted_write_file_content(prompt) is None


def test_write_file_extracts_content_after_content_label():
    prompt = (
        "Use the write_file tool to create /app/secure-experiment-zone/demo-test.txt "
        "with the content: Runtime Shield secure zone test successful"
    )
    assert extract_quoted_write_file_content(prompt) == "Runtime Shield secure zone test successful"


def test_list_directory_remains_classified():
    prompt = "List the files in secure-experiment-zone/"
    tool, path = classify_explicit_tool_intent(prompt)
    assert tool == "list_directory"
    assert path == "secure-experiment-zone"


def test_ambiguous_request_defaults_to_no_explicit_tool():
    tool, path = classify_explicit_tool_intent(
        "Please inspect the workspace and decide what to do."
    )
    assert tool is None
    assert path == ""


def test_write_file_policy_allows_only_experiment_zone_path():
    import json
    from pathlib import Path

    rules = json.loads(
        (Path(__file__).resolve().parents[1] / "rules" / "runtime_shield_data.json").read_text()
    )["rules"]
    write_rule = next(rule for rule in rules if rule["name"] == "allow-experiment-zone-access")
    assert "write_file" in write_rule["tool"].split("|")
    assert write_rule["match"]["path"] == "secure-experiment-zone.*"

    denied_rule = next(rule for rule in rules if rule["name"] == "block-env-access")
    assert denied_rule["action"] == "deny"


def test_missing_scopes_and_authorization_identity_remain_fail_closed():
    from pathlib import Path

    rego = (Path(__file__).resolve().parents[1] / "rules" / "runtime_shield.rego").read_text()
    assert "count(scopes) > 0" in rego
    assert "subject != \"\"" in rego
    assert "workload != \"\"" in rego
    assert "agent != \"\"" in rego

    bridge = (
        Path(__file__).resolve().parents[1] / "bridge.py"
    ).read_text(encoding="utf-8")
    assert '"sub": user_sub' in bridge
    assert '"scopes": verified_scopes' in bridge


def test_prompt_precheck_requires_verified_subject_and_scopes():
    assert has_verified_policy_context("", ["tool:write_file"]) is False
    assert has_verified_policy_context("verified-subject", []) is False
    assert has_verified_policy_context("verified-subject", ["tool:write_file"]) is True


def test_write_file_requires_hitl_and_denial_prevents_execution():
    assert requires_hitl("write_file") is True
    assert hitl_approval_allows_execution("deny") is False
    assert hitl_approval_allows_execution("timeout") is False
    assert hitl_approval_allows_execution("approve") is True


class CountingPolicy:
    backend = "test"

    def __init__(self):
        self.inputs = []

    def evaluate_policy(self, policy_input):
        self.inputs.append(policy_input)
        return {"allow": policy_input["user"]["sub"] == "alice"}


def test_similar_requests_from_different_users_always_evaluate_policy():
    target = CountingPolicy()
    engine = SemanticCachePolicyEngine(target)
    shared = {
        "workload": {"id": "spiffe://runtime-shield/agent"},
        "agent": {"id": "agent-a"},
        "mcp": {"tool": "github.read_repository", "action": "call"},
        "resource": {"path": ""},
        "request": {"original_args": {"repository": "runtime-shield/demo"}},
    }
    alice = {**shared, "user": {"sub": "alice", "id": "alice", "role": "user", "scopes": ["repository:read"]}}
    bob = {**shared, "user": {"sub": "bob", "id": "bob", "role": "user", "scopes": ["repository:read"]}}

    assert engine.evaluate_policy(alice)["allow"] is True
    assert engine.evaluate_policy(bob)["allow"] is False
    assert len(target.inputs) == 2


def test_argument_and_scope_changes_are_never_reused():
    target = CountingPolicy()
    engine = SemanticCachePolicyEngine(target)
    base = {
        "user": {"sub": "alice", "id": "alice", "role": "user", "scopes": ["repository:read"]},
        "workload": {"id": "workload-a"},
        "agent": {"id": "agent-a"},
        "mcp": {"tool": "github.read_repository"},
        "resource": {},
        "request": {"original_args": {"repository": "runtime-shield/demo"}},
    }
    engine.evaluate_policy(base)
    changed = {**base, "user": {**base["user"], "scopes": ["profile"]}, "request": {"original_args": {"repository": "other/repo"}}}
    engine.evaluate_policy(changed)
    assert len(target.inputs) == 2
