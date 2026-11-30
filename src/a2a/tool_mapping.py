"""Default-deny mapping from approved A2A actions to fixed tool requests."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
import logging
import re
from types import MappingProxyType
from typing import Protocol


logger = logging.getLogger(__name__)
_ARGUMENT_NAME = re.compile(r"\A[a-z][a-z0-9_]{0,63}\Z")
_TOOL_NAME = re.compile(r"\A[A-Za-z][A-Za-z0-9_.-]{0,127}\Z")


@dataclass(frozen=True)
class AuthorizedDelegation:
    request_id: str
    grant_id: str
    initiating_user_id: str
    source_agent_id: str
    workload_identity: str
    target_agent_id: str
    delegated_scopes: frozenset[str]
    audience: str
    action: str
    resource: str
    expires_at: datetime
    trace_id: str | None

    def __post_init__(self) -> None:
        object.__setattr__(self, "delegated_scopes", frozenset(self.delegated_scopes))


@dataclass(frozen=True)
class ConstrainedToolRequest:
    request_id: str
    grant_id: str
    initiating_user_id: str
    source_agent_id: str
    workload_identity: str
    target_agent_id: str
    delegated_scopes: frozenset[str]
    required_scopes: frozenset[str]
    audience: str
    action: str
    resource: str
    tool_name: str
    arguments: Mapping[str, str]
    expires_at: datetime
    trace_id: str | None

    def __post_init__(self) -> None:
        delegated_scopes = frozenset(self.delegated_scopes)
        required_scopes = frozenset(self.required_scopes)
        if (
            not required_scopes
            or any(not isinstance(scope, str) or not scope for scope in required_scopes)
            or not required_scopes.issubset(delegated_scopes)
        ):
            raise ValueError("tool request required scopes are invalid")
        object.__setattr__(self, "delegated_scopes", delegated_scopes)
        object.__setattr__(self, "required_scopes", required_scopes)
        arguments = dict(self.arguments)
        if any(
            not isinstance(key, str)
            or _ARGUMENT_NAME.fullmatch(key) is None
            or not isinstance(value, str)
            for key, value in arguments.items()
        ):
            raise ValueError("tool arguments must be fixed string values")
        object.__setattr__(self, "arguments", MappingProxyType(arguments))


class ToolRegistry(Protocol):
    def is_registered(self, tool_name: str) -> bool:
        """Return whether the exact tool name is currently available."""


class ToolMappingError(ValueError):
    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


@dataclass(frozen=True)
class A2AToolMapping:
    action: str
    target_agent_id: str
    resource: str
    tool_name: str
    required_scopes: frozenset[str]
    arguments: Mapping[str, str]
    synthetic: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "required_scopes", frozenset(self.required_scopes))
        if (
            not self.action
            or not self.target_agent_id
            or not self.resource
            or not isinstance(self.tool_name, str)
            or _TOOL_NAME.fullmatch(self.tool_name) is None
            or not self.required_scopes
            or any(not isinstance(scope, str) or not scope for scope in self.required_scopes)
        ):
            raise ValueError("A2A tool mapping context is invalid")
        arguments = dict(self.arguments)
        if any(
            not isinstance(key, str)
            or _ARGUMENT_NAME.fullmatch(key) is None
            or not isinstance(value, str)
            for key, value in arguments.items()
        ):
            raise ValueError("mapping arguments must be fixed string values")
        object.__setattr__(self, "arguments", MappingProxyType(arguments))


class A2AToolMapper:
    """Maps only explicitly configured action/resource pairs to fixed tools."""

    def __init__(
        self,
        tool_registry: ToolRegistry,
        mappings: Iterable[A2AToolMapping] = (),
        *,
        allow_synthetic: bool = False,
    ) -> None:
        self._tool_registry = tool_registry
        self._mappings: dict[tuple[str, str], A2AToolMapping] = {}
        self._actions: set[str] = set()
        for mapping in mappings:
            if mapping.synthetic and not allow_synthetic:
                raise ValueError("synthetic mappings require explicit test opt-in")
            key = (mapping.action, mapping.resource)
            if key in self._mappings:
                raise ValueError("duplicate A2A action/resource mapping")
            self._mappings[key] = mapping
            self._actions.add(mapping.action)

    def is_action_mapped(self, action: str) -> bool:
        return action in self._actions

    def map(self, delegation: AuthorizedDelegation) -> ConstrainedToolRequest:
        mapping = self._mappings.get((delegation.action, delegation.resource))
        if mapping is None:
            reason_code = (
                "resource_not_mapped"
                if delegation.action in self._actions
                else "action_not_mapped"
            )
            raise ToolMappingError(reason_code)
        if delegation.target_agent_id != mapping.target_agent_id:
            raise ToolMappingError("target_not_mapped")
        if not mapping.required_scopes.issubset(delegation.delegated_scopes):
            raise ToolMappingError("mapping_scope_not_granted")
        try:
            registered = self._tool_registry.is_registered(mapping.tool_name)
        except Exception:
            logger.error("A2A tool registry unavailable; mapping denied")
            raise ToolMappingError("tool_registry_unavailable") from None
        if registered is not True:
            raise ToolMappingError("tool_unavailable")
        return ConstrainedToolRequest(
            request_id=delegation.request_id,
            grant_id=delegation.grant_id,
            initiating_user_id=delegation.initiating_user_id,
            source_agent_id=delegation.source_agent_id,
            workload_identity=delegation.workload_identity,
            target_agent_id=delegation.target_agent_id,
            delegated_scopes=delegation.delegated_scopes,
            required_scopes=mapping.required_scopes,
            audience=delegation.audience,
            action=delegation.action,
            resource=delegation.resource,
            tool_name=mapping.tool_name,
            arguments=mapping.arguments,
            expires_at=delegation.expires_at,
            trace_id=delegation.trace_id,
        )
