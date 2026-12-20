"""Vendored quality_gate access_control module."""

from .access_control import (
    AccessDecision,
    AgentIdentity,
    ApprovalToken,
    RolePolicy,
    UserClaims,
    claims_from_payload,
    sanitize_roles_for_query,
)

__all__ = [
    "AccessDecision",
    "AgentIdentity",
    "ApprovalToken",
    "RolePolicy",
    "UserClaims",
    "claims_from_payload",
    "sanitize_roles_for_query",
]
