from __future__ import annotations

from datetime import timedelta

import pytest

from src.a2a.tool_mapping import (
    A2AToolMapper,
    A2AToolMapping,
    AuthorizedDelegation,
    ToolMappingError,
)


TOOL_NAME = "a2a.test.case_summary"


class FakeToolRegistry:
    def __init__(self, tool_names=(), error=None):
        self.tool_names = set(tool_names)
        self.error = error
        self.lookups = []

    def is_registered(self, tool_name):
        self.lookups.append(tool_name)
        if self.error:
            raise self.error
        return tool_name in self.tool_names


def mapping_for(scenario, *, tool_name=TOOL_NAME):
    return A2AToolMapping(
        action=scenario["action"],
        target_agent_id=scenario["target_agent_id"],
        resource=scenario["resource"],
        tool_name=tool_name,
        required_scopes=frozenset(scenario["scopes"]),
        arguments={"case_id": "LM-A2A-CASE-001"},
        synthetic=True,
    )


def delegation_for(scenario, test_now, **overrides):
    values = {
        "request_id": "4fe7bf27-4803-4f3d-b893-2970f3769291",
        "grant_id": "c70a0664-5680-47c7-a1ba-a0c9d4dbbf4b",
        "initiating_user_id": scenario["user_id"],
        "source_agent_id": scenario["source_agent_id"],
        "workload_identity": (
            "spiffe://runtime-shield/workload/"
            + scenario["source_agent_id"].rsplit("/", 1)[-1]
        ),
        "target_agent_id": scenario["target_agent_id"],
        "delegated_scopes": frozenset(scenario["scopes"]),
        "audience": scenario["audience"],
        "action": scenario["action"],
        "resource": scenario["resource"],
        "expires_at": test_now + timedelta(minutes=2),
        "trace_id": "0123456789abcdef0123456789abcdef",
    }
    values.update(overrides)
    return AuthorizedDelegation(**values)


def make_mapper(scenario, registry, *, allow_synthetic=True):
    return A2AToolMapper(
        registry,
        [mapping_for(scenario)],
        allow_synthetic=allow_synthetic,
    )


def test_allowlisted_mapping_uses_fixed_tool_and_arguments(scenarios, test_now):
    scenario = scenarios["scenario_a_allow"]
    registry = FakeToolRegistry({TOOL_NAME})
    mapper = make_mapper(scenario, registry)

    request = mapper.map(delegation_for(scenario, test_now))

    assert request.tool_name == TOOL_NAME
    assert request.arguments == {"case_id": "LM-A2A-CASE-001"}
    assert request.resource == scenario["resource"]
    assert request.delegated_scopes == frozenset(scenario["scopes"])
    assert request.required_scopes == frozenset(scenario["scopes"])
    assert request.initiating_user_id == scenario["user_id"]
    assert request.workload_identity == (
        "spiffe://runtime-shield/workload/"
        + scenario["source_agent_id"].rsplit("/", 1)[-1]
    )
    assert registry.lookups == [TOOL_NAME]
    with pytest.raises(TypeError):
        request.arguments["case_id"] = "expanded-case"


def test_default_mapper_denies_all_unconfigured_actions(scenarios, test_now):
    scenario = scenarios["scenario_a_allow"]
    registry = FakeToolRegistry({TOOL_NAME})
    mapper = A2AToolMapper(registry)

    with pytest.raises(ToolMappingError, match="action_not_mapped"):
        mapper.map(delegation_for(scenario, test_now))
    assert registry.lookups == []


def test_unknown_action_and_host_isolation_are_unmapped(scenarios, test_now):
    scenario = scenarios["scenario_a_allow"]
    registry = FakeToolRegistry({TOOL_NAME})
    mapper = make_mapper(scenario, registry)

    for action in ("soc.case.export", "soc.host.isolate"):
        with pytest.raises(ToolMappingError, match="action_not_mapped"):
            mapper.map(delegation_for(scenario, test_now, action=action))
    assert registry.lookups == []


def test_unavailable_tool_mapping_is_denied(scenarios, test_now):
    scenario = scenarios["scenario_a_allow"]
    registry = FakeToolRegistry()
    mapper = make_mapper(scenario, registry)

    with pytest.raises(ToolMappingError, match="tool_unavailable"):
        mapper.map(delegation_for(scenario, test_now))
    assert registry.lookups == [TOOL_NAME]


def test_registry_failure_is_denied(scenarios, test_now):
    scenario = scenarios["scenario_a_allow"]
    registry = FakeToolRegistry(error=OSError("registry unavailable"))
    mapper = make_mapper(scenario, registry)

    with pytest.raises(ToolMappingError, match="tool_registry_unavailable"):
        mapper.map(delegation_for(scenario, test_now))


@pytest.mark.parametrize(
    ("override", "reason"),
    [
        ({"resource": "soc://cases/expanded"}, "resource_not_mapped"),
        (
            {"target_agent_id": "spiffe://runtime-shield/a2a-cti-agent"},
            "target_not_mapped",
        ),
        ({"delegated_scopes": frozenset({"soc:case:write"})}, "mapping_scope_not_granted"),
    ],
)
def test_resource_target_and_scope_expansion_are_denied(
    scenarios, test_now, override, reason
):
    scenario = scenarios["scenario_a_allow"]
    registry = FakeToolRegistry({TOOL_NAME})
    mapper = make_mapper(scenario, registry)

    with pytest.raises(ToolMappingError, match=reason):
        mapper.map(delegation_for(scenario, test_now, **override))
    assert registry.lookups == []


def test_synthetic_mapping_requires_explicit_test_opt_in(scenarios):
    scenario = scenarios["scenario_a_allow"]

    with pytest.raises(ValueError, match="synthetic mappings"):
        A2AToolMapper(FakeToolRegistry({TOOL_NAME}), [mapping_for(scenario)])
