"""
app/auth/claims.py
------------------
Strict Pydantic v2 schema for verified OIDC / JWT user claims.

Delegates to `quality_gate.access_control.UserClaims` and `claims_from_payload`
so caller identity (sub, roles, email, aud, iss) is typed, normalized, and
re-validated before being consumed by RBAC retrieval paths.
"""

from __future__ import annotations

from .quality_gate.access_control import UserClaims, claims_from_payload

__all__ = ["UserClaims", "claims_from_payload"]
