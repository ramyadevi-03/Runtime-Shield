"""OPA policy evaluator contract and an explicit-endpoint HTTP adapter."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Protocol
from urllib.parse import urlparse

import requests

from src.a2a.decision import DecisionStatus


class PolicyEvaluationError(RuntimeError):
    """Raised when OPA is unavailable or returns an invalid decision."""


@dataclass(frozen=True)
class PolicyResult:
    status: DecisionStatus
    reason_code: str
    policy_id: str


class PolicyEvaluator(Protocol):
    def evaluate(self, policy_input: Mapping[str, Any]) -> PolicyResult:
        """Evaluate the supplied authenticated context using OPA."""


class OpaHTTPPolicyEvaluator:
    """HTTP adapter requiring an explicit OPA endpoint; no live-service default."""

    def __init__(self, endpoint_url: str, timeout_seconds: float = 2.0) -> None:
        parsed = urlparse(endpoint_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("a valid explicit OPA endpoint URL is required")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self._endpoint_url = endpoint_url
        self._timeout_seconds = timeout_seconds

    def evaluate(self, policy_input: Mapping[str, Any]) -> PolicyResult:
        try:
            response = requests.post(
                self._endpoint_url,
                json={"input": policy_input},
                timeout=self._timeout_seconds,
            )
            response.raise_for_status()
            payload = response.json()
        except requests.RequestException:
            raise PolicyEvaluationError("OPA request failed") from None
        except ValueError:
            raise PolicyEvaluationError("OPA returned invalid JSON") from None

        result = payload.get("result") if isinstance(payload, dict) else None
        if not isinstance(result, dict):
            raise PolicyEvaluationError("OPA response has no decision object")
        try:
            status = DecisionStatus(result["status"])
            reason_code = result["reason_code"]
            policy_id = result["policy_id"]
        except (KeyError, ValueError, TypeError):
            raise PolicyEvaluationError("OPA response has an invalid decision shape") from None
        if not isinstance(reason_code, str) or not isinstance(policy_id, str):
            raise PolicyEvaluationError("OPA response has invalid decision metadata")

        expected = {
            DecisionStatus.ALLOW: (True, False, True),
            DecisionStatus.DENY: (False, False, False),
            DecisionStatus.HITL_REQUIRED: (False, True, False),
        }[status]
        actual = (
            result.get("allow"),
            result.get("requires_hitl"),
            result.get("can_execute"),
        )
        if actual != expected:
            raise PolicyEvaluationError("OPA response decision flags are inconsistent")
        return PolicyResult(status, reason_code, policy_id)
