"""Reusable role sanitization and RBAC pre-filtering.

Extracted and generalized from enterprise-rag-pgvector-rbac so any downstream
project can enforce the In-DB RBAC Pre-Filter and Empty-Role Short-Circuit
invariants without duplicating logic.

NIST AI RMF: Map / Measure
ISO/IEC 42001: Access control lifecycle
EU CRA: Secure-by-default authorization
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

_ROLE_SANITIZE_RE = re.compile(r"[^A-Za-z0-9_]")
_MAX_ROLE_LENGTH = 128


class RoleSanitizer:
    """Sanitizes and validates role lists for database queries.

    Ensures roles are safe identifiers (no SQL injection surface) and that
    empty role lists short-circuit before any database call.
    """

    def __init__(self, max_role_length: int = _MAX_ROLE_LENGTH) -> None:
        self.max_role_length = max_role_length

    def __call__(self, roles: Optional[List[str]]) -> List[str]:
        return self.sanitize(roles)

    def sanitize(self, roles: Optional[List[str]]) -> List[str]:
        """Return a cleaned, deduplicated list of safe role strings.

        - ``None`` or empty input returns ``[]``.
        - Roles are stripped, lowercased, and validated against a safe
          identifier pattern.
        - Roles exceeding ``max_role_length`` are rejected.
        - Duplicates are removed while preserving order.
        """
        if not roles:
            return []

        cleaned: List[str] = []
        seen: set[str] = set()
        for role in roles:
            if role is None:
                continue
            role_str = str(role).strip().lower()
            if not role_str:
                continue
            if len(role_str) > self.max_role_length:
                raise ValueError(f"Role exceeds max length {self.max_role_length}: {role_str!r}")
            if _ROLE_SANITIZE_RE.search(role_str):
                raise ValueError(f"Unsafe characters in role: {role_str!r}")
            if role_str not in seen:
                seen.add(role_str)
                cleaned.append(role_str)
        return cleaned

    def is_empty(self, roles: Optional[List[str]]) -> bool:
        """Return True if the role list resolves to empty (short-circuit)."""
        return not self.sanitize(roles)


class RBACPreFilter:
    """Builds parameterized RBAC pre-filter SQL for in-database queries.

    Produces ``allowed_roles ?| $N::text[]`` with bound parameters, never
    inlined role values. Designed to be paired with a ``jsonb_ops`` GIN index
    in ``migration/schema.sql``.
    """

    def __init__(self, sanitizer: Optional[RoleSanitizer] = None) -> None:
        self.sanitizer = sanitizer or RoleSanitizer()

    def filter_sql(
        self,
        roles: Optional[List[str]],
        param_index: int = 1,
        column: str = "allowed_roles",
    ) -> Tuple[str, List[str]]:
        """Return ``(sql_fragment, bound_params)`` for an RBAC pre-filter.

        If roles resolve to empty, returns a fragment that evaluates to false
        (``1 = 0``) so the query short-circuits without scanning the table.
        """
        safe_roles = self.sanitizer.sanitize(roles)
        if not safe_roles:
            return "1 = 0", []

        param_name = f"${param_index}"
        sql = f"{column} ?| {param_name}::text[]"
        return sql, safe_roles

    def short_circuit_roles(self, roles: Optional[List[str]]) -> bool:
        """Return True if roles should short-circuit to empty results."""
        return self.sanitizer.is_empty(roles)


def sanitize_roles_for_query(roles: Optional[List[str]]) -> List[str]:
    """Convenience function mirroring the project-local helper.

    Delegates to :class:`RoleSanitizer` so downstream projects have one
    canonical role-cleaning function.
    """
    return RoleSanitizer().sanitize(roles)


def build_allowed_roles_sql(
    roles: Optional[List[str]],
    param_index: int = 1,
    column: str = "allowed_roles",
) -> Tuple[str, List[str]]:
    """Convenience function to build parameterized RBAC pre-filter SQL."""
    return RBACPreFilter().filter_sql(roles, param_index=param_index, column=column)
