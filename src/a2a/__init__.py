"""Isolated Agent-to-Agent authorization core."""

from src.a2a.authorization import A2AAuthorizer
from src.a2a.decision import AuthorizationDecision, DecisionStatus
from src.a2a.delegation import DelegationRequest
from src.a2a.identity import AuthenticatedCaller, FixtureAuthenticator

__all__ = [
    "A2AAuthorizer",
    "AuthenticatedCaller",
    "AuthorizationDecision",
    "DecisionStatus",
    "DelegationRequest",
    "FixtureAuthenticator",
]
