"""
app/mcp/stale_authority.py
--------------------------
MCP stale-authority gate (§D-4, arXiv 2612.25397 "The Name Is Not the Tool").

The core insight: an MCP tool's *name* can stay the same while its manifest
(description, schema, required_roles) changes underneath. Any cached approval,
rating, or authorization decision bound only to the tool name goes stale and
lets a renamed/repurposed tool retain authority it should no longer have.

This module binds tool authority to the tool's manifest hash:

* ``StaleAuthorityGate`` tracks the current manifest hash per tool name and a
  cache of authority decisions keyed by ``(tool_name, caller_roles)``.
* When a tool's manifest hash changes, every cached authority entry for that
  tool is invalidated — the next call re-evaluates against the new manifest.
* ``authorize_mcp_tool`` combines the existing tool ACL (required roles) with
  stale-authority invalidation, so a tool whose manifest drifted is never
  served from a stale cache entry.

All state is in-memory (per process) and deterministic — no external
dependencies, safe to unit-test and safe to run in CI.
"""

from __future__ import annotations

import hashlib
import logging
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ToolManifestSnapshot:
    """A frozen snapshot of one tool's manifest at a point in time."""

    name: str
    manifest_hash: str
    required_roles: List[str]
    description: str
    annotations: Dict[str, Any]
    captured_at: float


class StaleAuthorityGate:
    """
    Bind MCP tool authority to manifest hash so manifest drift invalidates
    cached approvals/ratings ("The Name Is Not the Tool", arXiv 2612.25397).
    """

    def __init__(self) -> None:
        # tool_name -> current manifest hash
        self._tool_manifest_hash: Dict[str, str] = {}
        # cache_key -> (allowed, error_message, manifest_hash_at_capture)
        self._authority_cache: Dict[str, Tuple[bool, Optional[str], str]] = {}
        # tool_name -> list of historical snapshots (for audit)
        self._snapshots: Dict[str, List[ToolManifestSnapshot]] = {}
        self._invalidations: int = 0

    # ------------------------------------------------------------------
    # Manifest tracking
    # ------------------------------------------------------------------

    @staticmethod
    def _roles_fingerprint(caller_roles: Optional[List[str]]) -> str:
        roles = sorted(caller_roles or [])
        return hashlib.sha256(",".join(roles).encode("utf-8")).hexdigest()[:16]

    def _cache_key(self, tool_name: str, caller_roles: Optional[List[str]]) -> str:
        return f"{tool_name}:{self._roles_fingerprint(caller_roles)}"

    def record_manifest(
        self,
        tool_name: str,
        manifest_hash: str,
        required_roles: Optional[List[str]] = None,
        description: Optional[str] = None,
        annotations: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """
        Record the current manifest hash for a tool.

        Returns ``True`` if the hash changed from the previously recorded value
        (i.e. the tool's manifest drifted). All cached authority entries for the
        tool are invalidated on change.
        """
        prev = self._tool_manifest_hash.get(tool_name)
        changed = prev is not None and prev != manifest_hash

        self._tool_manifest_hash[tool_name] = manifest_hash

        snapshot = ToolManifestSnapshot(
            name=tool_name,
            manifest_hash=manifest_hash,
            required_roles=required_roles or [],
            description=description or "",
            annotations=annotations or {},
            captured_at=time.time(),
        )
        self._snapshots.setdefault(tool_name, []).append(snapshot)
        # Bound snapshot history per tool
        if len(self._snapshots[tool_name]) > 50:
            self._snapshots[tool_name] = self._snapshots[tool_name][-50:]

        if changed:
            self.invalidate_tool(tool_name)
            logger.warning(
                "Stale-authority gate: manifest hash changed for tool %r; "
                "%d cached authority entries invalidated",
                tool_name,
                self._invalidations,
            )
        return changed

    def invalidate_tool(self, tool_name: str) -> int:
        """Drop all cached authority entries for a tool. Returns count dropped.

        The manifest hash itself is retained — it is the source of truth for
        drift detection and must survive invalidation.
        """
        # NOTE: deliberately do NOT pop _tool_manifest_hash[tool_name].
        prefix = f"{tool_name}:"
        keys_to_remove = [k for k in self._authority_cache if k.startswith(prefix)]
        for key in keys_to_remove:
            del self._authority_cache[key]
        self._invalidations += len(keys_to_remove)
        return len(keys_to_remove)

    def get_manifest_hash(self, tool_name: str) -> Optional[str]:
        """Return the currently recorded manifest hash for a tool, if any."""
        return self._tool_manifest_hash.get(tool_name)

    # ------------------------------------------------------------------
    # Authority evaluation (pure, cache-free)
    # ------------------------------------------------------------------

    @staticmethod
    def _evaluate_acl(
        tool_name: str,
        caller_roles: Optional[List[str]],
        required_roles: List[str],
    ) -> Tuple[bool, Optional[str]]:
        """Replicate the tool ACL decision without side effects."""
        unrestricted = not required_roles or "*" in required_roles
        if caller_roles is None:
            # No auth context at all (e.g. REQUIRE_GOOGLE_AUTH=false dev path).
            return True, None
        if not caller_roles:
            if unrestricted:
                return True, None
            return (
                False,
                f"Tool authorization error: Tool '{tool_name}' requires one of "
                f"{required_roles}. Current roles: []",
            )
        if any(r in required_roles for r in caller_roles):
            return True, None
        return (
            False,
            f"Tool authorization error: Tool '{tool_name}' requires one of "
            f"{required_roles}. Current roles: {caller_roles}",
        )

    # ------------------------------------------------------------------
    # Cached authority check (the public gate)
    # ------------------------------------------------------------------

    def check_authority(
        self,
        tool_name: str,
        caller_roles: Optional[List[str]],
        required_roles: List[str],
        manifest_hash: str,
    ) -> Tuple[bool, Optional[str]]:
        """
        Return ``(allowed, error_message)`` for a tool invocation.

        The decision is cached per ``(tool_name, caller_roles)`` together with
        the manifest hash it was captured under. If the tool's manifest hash has
        changed since the cache entry was written, the entry is treated as stale
        and re-evaluated against the current manifest.
        """
        current_hash = self._tool_manifest_hash.get(tool_name)

        # Detect manifest drift: the caller-supplied live hash differs from the
        # stored one. Invalidate cached authority and record the new hash.
        if current_hash is not None and current_hash != manifest_hash:
            self.record_manifest(tool_name, manifest_hash, required_roles)
            current_hash = manifest_hash
        elif current_hash is None:
            # First time seeing this tool — record the manifest and proceed.
            self.record_manifest(tool_name, manifest_hash, required_roles)
            current_hash = manifest_hash

        cache_key = self._cache_key(tool_name, caller_roles)
        cached = self._authority_cache.get(cache_key)

        # Stale if captured under a different manifest hash.
        if cached is not None and cached[2] != manifest_hash:
            del self._authority_cache[cache_key]
            cached = None

        if cached is not None:
            return cached[0], cached[1]

        allowed, error = self._evaluate_acl(tool_name, caller_roles, required_roles)
        self._authority_cache[cache_key] = (allowed, error, manifest_hash)
        return allowed, error

    def is_authority_cached(self, tool_name: str, caller_roles: Optional[List[str]]) -> bool:
        """Return True if a non-stale cache entry exists for this call shape."""
        current_hash = self._tool_manifest_hash.get(tool_name)
        if current_hash is None:
            return False
        cache_key = self._cache_key(tool_name, caller_roles)
        cached = self._authority_cache.get(cache_key)
        return cached is not None and cached[2] == current_hash

    def stats(self) -> Dict[str, Any]:
        """Return gate statistics (for observability / dashboards)."""
        return {
            "tracked_tools": len(self._tool_manifest_hash),
            "cached_authority_entries": len(self._authority_cache),
            "invalidations": self._invalidations,
            "snapshot_history": {
                name: len(snaps) for name, snaps in self._snapshots.items()
            },
        }


# Module-level singleton used by the MCP gateway.
stale_authority_gate = StaleAuthorityGate()


def authorize_mcp_tool(
    tool_name: str,
    caller_roles: Optional[List[str]],
    required_roles: List[str],
    manifest_hash: str,
) -> Tuple[bool, Optional[str]]:
    """
    Convenience wrapper: ACL check + stale-authority invalidation for one MCP
    tool invocation. Returns ``(allowed, error_message)``.
    """
    return stale_authority_gate.check_authority(
        tool_name, caller_roles, required_roles, manifest_hash
    )
