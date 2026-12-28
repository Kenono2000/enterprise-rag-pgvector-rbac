"""
tests/test_semantic_cache.py
----------------------------
Tests for the semantic response cache with poisoning defenses.

Covers:
* Key binding by query + role set + tenant (cross-principal isolation)
* Store + serve round-trip
* Expiry by sensitivity class (TTL)
* Re-validation at serve time: gate-blocked cached answers are refused
* Poisoning defense: exception in revalidate evicts and returns None
* LRU eviction when full
* Manual eviction by sensitivity class and full clear
* Stats reporting (hit/miss/block rates)
"""

from __future__ import annotations

import time

from app.rag.semantic_cache import (
    SemanticResponseCache,
    make_cache_key,
    semantic_cache,
)


def _fresh_cache() -> SemanticResponseCache:
    return SemanticResponseCache(max_entries=50, default_ttl_seconds=60.0)


def _revalidate_pass(answer: str, context: dict):
    """Revalidate that always returns the answer sanitized, not blocked."""
    return f"[served] {answer}", False


def _revalidate_block(answer: str, context: dict):
    """Revalidate that blocks everything (simulates gate failure at serve time)."""
    return answer, True


def _revalidate_raise(answer: str, context: dict):
    """Revalidate that raises (simulates gate crash)."""
    raise RuntimeError("gate unavailable")


# ---------------------------------------------------------------------------
# Cache key binding
# ---------------------------------------------------------------------------


def test_cache_key_binds_query_roles_tenant():
    key1 = make_cache_key("What is RBAC?", roles=["engineer"], tenant_id="t1")
    key2 = make_cache_key("What is RBAC?", roles=["engineer"], tenant_id="t1")
    key3 = make_cache_key("What is RBAC?", roles=["auditor"], tenant_id="t1")
    key4 = make_cache_key("What is RBAC?", roles=["engineer"], tenant_id="t2")
    key5 = make_cache_key("What is finance?", roles=["engineer"], tenant_id="t1")

    assert key1 == key2  # same inputs -> same key
    assert key1 != key3  # different roles -> different key
    assert key1 != key4  # different tenant -> different key
    assert key1 != key5  # different query -> different key
    assert len(key1) == 64  # sha256 hex


def test_cache_key_case_insensitive_query():
    assert make_cache_key("What is RBAC?", ["engineer"]) == make_cache_key(
        "what is rbac?", ["engineer"]
    )


# ---------------------------------------------------------------------------
# Store + serve round-trip
# ---------------------------------------------------------------------------


def test_store_and_serve_round_trip():
    cache = _fresh_cache()
    key = cache.store(
        "What is RBAC?",
        "RBAC requires role evaluation.",
        roles=["engineer"],
        tenant_id="t1",
        sensitivity_class="internal",
        grounded=True,
        gate_blocked=False,
    )
    served = cache.serve(key, revalidate=_revalidate_pass)
    assert served is not None
    assert served["answer"] == "[served] RBAC requires role evaluation."
    assert served["cached"] is True
    assert served["sensitivity_class"] == "internal"
    assert served["grounded"] is True
    assert served["tenant_id"] == "t1"


def test_serve_missing_key_returns_none():
    cache = _fresh_cache()
    assert cache.serve("nonexistent-key", revalidate=_revalidate_pass) is None


# ---------------------------------------------------------------------------
# Expiry by sensitivity class
# ---------------------------------------------------------------------------


def test_expired_entry_evicted_on_serve():
    cache = _fresh_cache()
    key = cache.store(
        "Q",
        "A",
        roles=["engineer"],
        sensitivity_class="strict",  # 30s TTL
        grounded=True,
        gate_blocked=False,
    )
    # Manage: set timestamp far in the past to force expiry
    entry = cache._cache[key]
    entry.timestamp = time.time() - 1000  # type: ignore[attr-defined]
    served = cache.serve(key, revalidate=_revalidate_pass)
    assert served is None
    assert key not in cache._cache


def test_expire_by_sensitivity_evicts_stale():
    cache = _fresh_cache()
    k1 = cache.store("Q1", "A1", sensitivity_class="strict", grounded=True, gate_blocked=False)
    k2 = cache.store("Q2", "A2", sensitivity_class="public", grounded=True, gate_blocked=False)
    # Expire strict (30s TTL) by backdating
    cache._cache[k1].timestamp = time.time() - 1000  # type: ignore[attr-defined]
    evicted = cache.expire_by_sensitivity()
    assert evicted == 1
    assert k1 not in cache._cache
    assert k2 in cache._cache  # public not expired


def test_evict_by_sensitivity_class():
    cache = _fresh_cache()
    cache.store("Q1", "A1", sensitivity_class="confidential", grounded=True, gate_blocked=False)
    cache.store("Q2", "A2", sensitivity_class="public", grounded=True, gate_blocked=False)
    cache.store("Q3", "A3", sensitivity_class="confidential", grounded=True, gate_blocked=False)
    evicted = cache.evict_by_sensitivity_class("confidential")
    assert evicted == 2
    # public entry remains
    assert len(cache._cache) == 1


def test_clear():
    cache = _fresh_cache()
    cache.store("Q1", "A1", grounded=True, gate_blocked=False)
    cache.store("Q2", "A2", grounded=True, gate_blocked=False)
    assert cache.clear() == 2
    assert len(cache._cache) == 0


# ---------------------------------------------------------------------------
# Poisoning defense at serve time
# ---------------------------------------------------------------------------


def test_serve_blocks_when_gate_revalidation_fails():
    """A cached answer that no longer passes the gate is refused and evicted."""
    cache = _fresh_cache()
    key = cache.store(
        "Q",
        "ungrounded answer",
        roles=["engineer"],
        grounded=False,
        gate_blocked=False,
    )
    served = cache.serve(key, revalidate=_revalidate_block)
    assert served is None
    assert key not in cache._cache  # evicted
    assert cache.stats()["blocks"] == 1


def test_serve_evicts_on_revalidate_exception():
    """A revalidate crash evicts the entry and returns None (no crash propagation)."""
    cache = _fresh_cache()
    key = cache.store("Q", "A", roles=["engineer"], grounded=True, gate_blocked=False)
    served = cache.serve(key, revalidate=_revalidate_raise)
    assert served is None
    assert key not in cache._cache


def test_serve_treats_cached_as_untrusted_requires_revalidation():
    """The cache never returns a stored answer verbatim — always via revalidate."""
    cache = _fresh_cache()
    key = cache.store(
        "Q",
        "raw cached answer",
        roles=["engineer"],
        grounded=True,
        gate_blocked=False,
    )
    served = cache.serve(key, revalidate=_revalidate_pass)
    assert served is not None
    # The answer came through revalidate, not verbatim from storage
    assert served["answer"] == "[served] raw cached answer"


# ---------------------------------------------------------------------------
# LRU eviction
# ---------------------------------------------------------------------------


def test_lru_eviction_when_full():
    cache = SemanticResponseCache(max_entries=3, default_ttl_seconds=60.0)
    k1 = cache.store("Q1", "A1", grounded=True, gate_blocked=False)
    cache.store("Q2", "A2", grounded=True, gate_blocked=False)
    cache.store("Q3", "A3", grounded=True, gate_blocked=False)
    assert len(cache._cache) == 3
    # Add a 4th -> oldest (k1) evicted
    k4 = cache.store("Q4", "A4", grounded=True, gate_blocked=False)
    assert len(cache._cache) == 3
    assert k1 not in cache._cache
    assert k4 in cache._cache


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------


def test_stats_reporting():
    cache = _fresh_cache()
    key = cache.store("Q1", "A1", grounded=True, gate_blocked=False)
    cache.serve(key, revalidate=_revalidate_pass)
    cache.serve("missing", revalidate=_revalidate_pass)
    stats = cache.stats()
    assert stats["entries"] == 1
    assert stats["hits"] == 1
    assert stats["misses"] == 1
    assert stats["hit_rate"] == 0.5
    assert "internal" in stats["by_sensitivity"]


def test_stats_empty():
    cache = _fresh_cache()
    stats = cache.stats()
    assert stats["entries"] == 0
    assert stats["hit_rate"] == 0.0


# ---------------------------------------------------------------------------
# Module singleton
# ---------------------------------------------------------------------------


def test_module_singleton_is_semantic_response_cache():
    assert isinstance(semantic_cache, SemanticResponseCache)
