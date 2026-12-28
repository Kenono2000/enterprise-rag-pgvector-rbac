"""
app/rag/semantic_cache.py
-------------------------
Semantic response cache with poisoning defenses (§D-7 / SECURITY.md cache-hygiene
doctrine).

Caches RAG answers keyed by query + role set + tenant so identical authorized
queries are served from cache instead of re-running the full pipeline. To avoid
the cache becoming a cross-principal disclosure and poisoning-persistence
channel (SECURITY.md §3 item 3), every cache entry:

* is scoped by role set and tenant (cache key binds caller identity);
* is re-validated against the grounding/citation gate before being served
  (a cached answer is never trusted blindly);
* expires by sensitivity class (higher sensitivity = shorter TTL);
* is treated as untrusted on read — fenced and re-sanitized before return.

All state is in-memory (per process), deterministic, and dependency-free.
"""

from __future__ import annotations

import hashlib
import logging
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)

# Default TTL (seconds) per sensitivity class. Higher sensitivity = shorter life.
SENSITIVITY_TTL_SECONDS: Dict[str, float] = {
    "public": 3600.0,       # 1 hour
    "internal": 900.0,      # 15 minutes
    "confidential": 300.0,  # 5 minutes
    "restricted": 60.0,     # 1 minute
    "strict": 30.0,         # 30 seconds
}
DEFAULT_TTL_SECONDS = 300.0


@dataclass
class CacheEntry:
    """A single cached response entry."""

    key: str
    answer: str
    sensitivity_class: str
    grounded: bool
    gate_blocked: bool
    timestamp: float
    ttl_seconds: float
    role_fingerprint: str
    tenant_id: Optional[str]
    query_hash: str

    @property
    def expired(self) -> bool:
        return (time.time() - self.timestamp) > self.ttl_seconds

    @property
    def age_seconds(self) -> float:
        return time.time() - self.timestamp


def _roles_fingerprint(roles: Optional[List[str]]) -> str:
    sorted_roles = sorted(roles or [])
    return hashlib.sha256(",".join(sorted_roles).encode("utf-8")).hexdigest()[:16]


def make_cache_key(
    query: str,
    roles: Optional[List[str]] = None,
    tenant_id: Optional[str] = None,
) -> str:
    """
    Build a cache key scoped by query + role set + tenant.

    Binding roles and tenant into the key prevents a cached answer computed for
    one caller's role set from being served to a caller with a different (more
    or less privileged) role set — a cross-principal disclosure vector.
    """
    parts = [query.strip().lower(), _roles_fingerprint(roles), tenant_id or ""]
    canonical = "|".join(parts)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class SemanticResponseCache:
    """
    Semantic response cache with poisoning defenses.

    Parameters
    ----------
    max_entries:
        Maximum number of entries retained (LRU eviction when full).
    default_ttl_seconds:
        Fallback TTL when a sensitivity class has no configured TTL.
    """

    def __init__(
        self,
        max_entries: int = 1000,
        default_ttl_seconds: float = DEFAULT_TTL_SECONDS,
        sensitivity_ttl: Optional[Dict[str, float]] = None,
    ) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self.max_entries = max_entries
        self.default_ttl_seconds = default_ttl_seconds
        self.sensitivity_ttl = dict(sensitivity_ttl or SENSITIVITY_TTL_SECONDS)
        self._cache: Dict[str, CacheEntry] = {}
        self._access_order: List[str] = []  # for LRU eviction
        self._hits = 0
        self._misses = 0
        self._blocks = 0  # entries blocked at serve time (gate re-validation failed)

    # ------------------------------------------------------------------
    # Core operations
    # ------------------------------------------------------------------

    def _ttl_for(self, sensitivity_class: str) -> float:
        return self.sensitivity_ttl.get(
            sensitivity_class, self.default_ttl_seconds
        )

    def _evict_if_needed(self) -> None:
        while len(self._cache) >= self.max_entries:
            if not self._access_order:
                break
            oldest = self._access_order.pop(0)
            self._cache.pop(oldest, None)

    def _touch(self, key: str) -> None:
        if key in self._access_order:
            self._access_order.remove(key)
        self._access_order.append(key)

    def store(
        self,
        query: str,
        answer: str,
        *,
        roles: Optional[List[str]] = None,
        tenant_id: Optional[str] = None,
        sensitivity_class: str = "internal",
        grounded: bool = False,
        gate_blocked: bool = False,
        ttl_seconds: Optional[float] = None,
    ) -> str:
        """
        Store a response in the cache.

        Returns the cache key. The entry is tagged with the sensitivity class
        (which governs its TTL) and whether it passed grounding. A blocked
        (ungrounded) answer is still cached so the *gate decision* is cached,
        but it is never served as-is — serve() re-validates.
        """
        key = make_cache_key(query, roles, tenant_id)
        query_hash = hashlib.sha256(query.strip().lower().encode("utf-8")).hexdigest()
        role_fp = _roles_fingerprint(roles)
        ttl = ttl_seconds if ttl_seconds is not None else self._ttl_for(sensitivity_class)

        entry = CacheEntry(
            key=key,
            answer=answer,
            sensitivity_class=sensitivity_class,
            grounded=grounded,
            gate_blocked=gate_blocked,
            timestamp=time.time(),
            ttl_seconds=ttl,
            role_fingerprint=role_fp,
            tenant_id=tenant_id,
            query_hash=query_hash,
        )

        self._evict_if_needed()
        self._cache[key] = entry
        self._touch(key)
        logger.debug(
            "Semantic cache: stored key=%s sensitivity=%s grounded=%s ttl=%.0fs",
            key[:12], sensitivity_class, grounded, ttl,
        )
        return key

    def get(self, key: str) -> Optional[CacheEntry]:
        """Return the entry if present and not expired, else None (and evict)."""
        entry = self._cache.get(key)
        if entry is None:
            self._misses += 1
            return None
        if entry.expired:
            del self._cache[key]
            if key in self._access_order:
                self._access_order.remove(key)
            self._misses += 1
            return None
        self._touch(key)
        self._hits += 1
        return entry

    # ------------------------------------------------------------------
    # Serve with poisoning defense (re-validate before returning)
    # ------------------------------------------------------------------

    def serve(
        self,
        key: str,
        *,
        revalidate: Callable[[str, Dict[str, Any]], tuple[str, bool]],
        context: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Serve a cached answer only after re-validating it against the
        grounding/citation gate.

        ``revalidate`` is a caller-supplied function ``(answer, context) ->
        (sanitized_answer, gate_blocked)`` that re-runs the grounding gate over
        the cached answer. If re-validation fails (gate_blocked True) or the
        entry is expired/poisoned, None is returned and the entry is evicted.

        The returned answer is treated as untrusted: it is re-sanitized through
        the revalidate callback rather than served from cache verbatim.
        """
        entry = self.get(key)
        if entry is None:
            return None

        # Poisoning defense: never trust a cached security decision. Re-validate
        # the cached answer against the current gate context.
        context = context or {}
        try:
            sanitized_answer, gate_blocked = revalidate(entry.answer, {
                "sensitivity_class": entry.sensitivity_class,
                "grounded": entry.grounded,
                "tenant_id": entry.tenant_id,
                "role_fingerprint": entry.role_fingerprint,
                **context,
            })
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Semantic cache: revalidation failed for key=%s: %s; evicting",
                key[:12], exc,
            )
            self._evict(key)
            self._blocks += 1
            return None

        if gate_blocked:
            # Cached answer no longer passes the gate — evict and refuse to serve.
            logger.debug(
                "Semantic cache: entry %s blocked at serve time (gate re-validation "
                "failed); evicting", key[:12],
            )
            self._evict(key)
            self._blocks += 1
            return None

        # Entry is current and passes the gate. Return the re-sanitized answer.
        self._touch(key)
        return {
            "answer": sanitized_answer,
            "cached": True,
            "key": key,
            "sensitivity_class": entry.sensitivity_class,
            "age_seconds": round(entry.age_seconds, 2),
            "ttl_seconds": entry.ttl_seconds,
            "grounded": entry.grounded,
            "tenant_id": entry.tenant_id,
        }

    def _evict(self, key: str) -> None:
        self._cache.pop(key, None)
        if key in self._access_order:
            self._access_order.remove(key)

    # ------------------------------------------------------------------
    # Expiration by sensitivity class
    # ------------------------------------------------------------------

    def expire_by_sensitivity(self) -> int:
        """
        Evict all entries whose TTL has elapsed, grouped by sensitivity class.

        Returns the number of entries evicted. Call this on a schedule (or
        before serving) to keep the cache free of stale/high-sensitivity
        entries.
        """
        evicted = 0
        for key in list(self._cache.keys()):
            entry = self._cache[key]
            if entry.expired:
                self._evict(key)
                evicted += 1
        return evicted

    def evict_by_sensitivity_class(self, sensitivity_class: str) -> int:
        """Evict all entries of a given sensitivity class immediately.

        Useful when a sensitivity class is declassified or a poisoning incident
        requires purging an entire class.
        """
        evicted = 0
        for key in list(self._cache.keys()):
            if self._cache[key].sensitivity_class == sensitivity_class:
                self._evict(key)
                evicted += 1
        return evicted

    def clear(self) -> int:
        """Evict all entries. Returns the count evicted."""
        count = len(self._cache)
        self._cache.clear()
        self._access_order.clear()
        return count

    # ------------------------------------------------------------------
    # Observability
    # ------------------------------------------------------------------

    def stats(self) -> Dict[str, Any]:
        """Return cache statistics (for dashboards / alerts)."""
        by_sensitivity: Dict[str, int] = {}
        for entry in self._cache.values():
            by_sensitivity[entry.sensitivity_class] = (
                by_sensitivity.get(entry.sensitivity_class, 0) + 1
            )
        total = self._hits + self._misses
        hit_rate = round(self._hits / total, 4) if total else 0.0
        return {
            "entries": len(self._cache),
            "max_entries": self.max_entries,
            "hits": self._hits,
            "misses": self._misses,
            "hit_rate": hit_rate,
            "blocks": self._blocks,
            "by_sensitivity": by_sensitivity,
        }


# Module-level singleton used by the RAG pipeline.
semantic_cache = SemanticResponseCache()
