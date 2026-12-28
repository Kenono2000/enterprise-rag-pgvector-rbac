"""
tests/test_mcp_stale_authority.py
---------------------------------
Tests for the MCP stale-authority gate (§D-4, arXiv 2612.25397 "The Name Is
Not the Tool").

Covers:
* Manifest drift invalidates cached authority entries
* First-time tool registration records manifest without invalidation
* Stale cache entry is re-evaluated (not silently reused)
* Unchanged manifest keeps cache entries valid (cache hit path)
* ACL decisions still enforced (required roles, empty roles, unrestricted)
* Per-role cache isolation (caller A's cache doesn't leak to caller B)
* Gate statistics and snapshot history
"""

from __future__ import annotations

from app.mcp.stale_authority import (
    StaleAuthorityGate,
    authorize_mcp_tool,
    stale_authority_gate,
)


def _fresh_gate() -> StaleAuthorityGate:
    """Return a fresh gate (module singleton is shared across tests)."""
    gate = StaleAuthorityGate()
    gate._tool_manifest_hash.clear()
    gate._authority_cache.clear()
    gate._snapshots.clear()
    gate._invalidations = 0
    return gate


def test_first_manifest_registration_records_without_invalidation():
    """First time seeing a tool: manifest recorded, authority evaluated fresh."""
    gate = _fresh_gate()
    allowed, err = gate.check_authority(
        "search_sdlc_context", ["engineer"], ["engineer"], "hash-a"
    )
    assert allowed is True
    assert err is None
    assert gate.get_manifest_hash("search_sdlc_context") == "hash-a"
    assert gate.is_authority_cached("search_sdlc_context", ["engineer"])


def test_manifest_drift_invalidates_cached_authority():
    """When a tool's manifest hash changes, cached authority is invalidated."""
    gate = _fresh_gate()
    # Baseline: engineer allowed, manifest hash-a
    allowed, _ = gate.check_authority(
        "propose_patch", ["engineer"], ["engineer", "admin"], "hash-a"
    )
    assert allowed is True
    assert gate.is_authority_cached("propose_patch", ["engineer"])

    # Drift: same tool name, new manifest hash-b -> cache invalidated
    allowed, err = gate.check_authority(
        "propose_patch", ["engineer"], ["engineer", "admin"], "hash-b"
    )
    assert allowed is True  # engineer still authorized under new manifest
    assert err is None
    # After re-evaluation, cache is repopulated under hash-b
    assert gate.get_manifest_hash("propose_patch") == "hash-b"
    assert gate.is_authority_cached("propose_patch", ["engineer"])
    # An invalidation was recorded
    assert gate.stats()["invalidations"] >= 1


def test_stale_cache_not_reused_for_different_caller():
    """Caller A's cached authority doesn't leak to caller B after drift."""
    gate = _fresh_gate()
    # Engineer caches allowed under hash-a
    gate.check_authority("search_sdlc_context", ["engineer"], ["engineer"], "hash-a")
    # Compliance auditor caches allowed under hash-a
    gate.check_authority(
        "search_sdlc_context", ["compliance_auditor"], ["engineer"], "hash-a"
    )
    # Drift for the tool
    gate.record_manifest("search_sdlc_context", "hash-b")
    # Both cache entries were invalidated (no longer cached)
    assert gate.is_authority_cached("search_sdlc_context", ["engineer"]) is False
    assert gate.is_authority_cached("search_sdlc_context", ["compliance_auditor"]) is False
    # Re-evaluating repopulates the cache under the new manifest
    allowed, err = gate.check_authority(
        "search_sdlc_context", ["engineer"], ["engineer"], "hash-b"
    )
    assert allowed is True
    assert err is None
    assert gate.is_authority_cached("search_sdlc_context", ["engineer"]) is True
    # Invalidation count reflects both entries dropped
    assert gate.stats()["invalidations"] == 2


def test_acl_still_enforced_after_manifest_stable():
    """With a stable manifest, ACL decisions are still enforced and cached."""
    gate = _fresh_gate()
    gate.record_manifest("propose_patch", "hash-a", ["engineer", "admin"])

    # Roleless caller denied (tool requires roles)
    allowed, err = gate.check_authority("propose_patch", [], ["engineer", "admin"], "hash-a")
    assert allowed is False
    assert "requires one of" in err

    # Unauthorized role denied
    allowed, err = gate.check_authority(
        "propose_patch", ["auditor"], ["engineer", "admin"], "hash-a"
    )
    assert allowed is False
    assert "requires one of" in err

    # Authorized role allowed
    allowed, err = gate.check_authority(
        "propose_patch", ["engineer"], ["engineer", "admin"], "hash-a"
    )
    assert allowed is True
    assert err is None


def test_unrestricted_tool_allows_roleless_caller():
    """A tool with no required roles allows a roleless caller."""
    gate = _fresh_gate()
    gate.record_manifest("search_sdlc_context", "hash-a", [])
    allowed, err = gate.check_authority("search_sdlc_context", [], [], "hash-a")
    assert allowed is True
    assert err is None


def test_no_auth_context_allowed():
    """caller_roles=None (no auth context) skips the ACL."""
    gate = _fresh_gate()
    gate.record_manifest("propose_patch", "hash-a", ["engineer"])
    allowed, err = gate.check_authority("propose_patch", None, ["engineer"], "hash-a")
    assert allowed is True
    assert err is None


def test_authorize_mcp_tool_convenience_wrapper():
    """The module-level convenience wrapper delegates to the singleton gate."""
    # Use the real singleton but isolate state
    stale_authority_gate._tool_manifest_hash.clear()
    stale_authority_gate._authority_cache.clear()
    stale_authority_gate._invalidations = 0

    allowed, err = authorize_mcp_tool(
        "recall_hermes_skills", ["engineer"], ["engineer"], "hash-x"
    )
    assert allowed is True
    assert err is None
    assert stale_authority_gate.get_manifest_hash("recall_hermes_skills") == "hash-x"

    # Cleanup singleton state
    stale_authority_gate._tool_manifest_hash.clear()
    stale_authority_gate._authority_cache.clear()
    stale_authority_gate._invalidations = 0


def test_stats_reporting():
    """Stats reflect tracked tools, cached entries, and invalidations."""
    gate = _fresh_gate()
    gate.check_authority("tool-a", ["engineer"], ["engineer"], "h1")
    gate.check_authority("tool-a", ["admin"], ["engineer"], "h1")
    gate.check_authority("tool-b", ["engineer"], ["engineer"], "h1")
    stats = gate.stats()
    assert stats["tracked_tools"] == 2
    assert stats["cached_authority_entries"] == 3
    assert stats["invalidations"] == 0
    assert "tool-a" in stats["snapshot_history"]
    assert "tool-b" in stats["snapshot_history"]

    # Drift tool-a -> 2 invalidations
    gate.check_authority("tool-a", ["engineer"], ["engineer"], "h2")
    stats = gate.stats()
    assert stats["invalidations"] == 2
