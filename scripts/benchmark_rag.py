"""Deterministic offline micro-benchmark for RAG storage, scaling, and latency."""

from __future__ import annotations

import json
import statistics
import time
from typing import Dict, List

from app.db.manager import DatabaseManager
from app.rag.context import ContextAssembler
from app.rag.evaluator import RAGTriadEvaluator


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 3)


def run_benchmarks(iterations: int = 100) -> Dict[str, object]:
    """Measure halfvec, role scan scaling, context assembly, and triad gate."""
    vec = [0.0123456789] * 1536
    halfvec_times_ms: List[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        DatabaseManager.format_halfvec(vec)
        halfvec_times_ms.append((time.perf_counter() - t0) * 1000.0)

    role_tiers = {
        "1_role_narrow": ["engineer"],
        "2_roles_medium": ["engineer", "finance"],
        "3_roles_broad": ["engineer", "finance", "executive"],
    }
    scan_scaling = {
        tier: {
            "max_scan_tuples": DatabaseManager.scaled_scan_tuples(roles),
            "ef_search": DatabaseManager.scaled_ef_search(roles),
            "iterative_scan_mode": (
                DatabaseManager.recommended_iterative_scan_mode(roles)
            ),
        }
        for tier, roles in role_tiers.items()
    }

    chunks = [
        {
            "title": f"Architecture Doc {i}",
            "chunk_index": i,
            "similarity": 0.95 - (i * 0.01),
            "content": " ".join(
                ["Zero-trust RBAC and pgvector halfvec retrieval."] * 40
            ),
        }
        for i in range(25)
    ]
    question = "How does zero-trust RBAC enforce tenant and role isolation?"

    thinking_tiers = {}
    for budget in (0, 8000, 32000):
        max_ctx = min(32000, 4000 + budget // 4)
        times_ms: List[float] = []
        hashes = set()
        last_tokens = 0
        for _ in range(iterations):
            t0 = time.perf_counter()
            res = ContextAssembler.assemble(
                chunks, question, max_context_tokens=max_ctx, optimize_attention=True
            )
            times_ms.append((time.perf_counter() - t0) * 1000.0)
            hashes.add(res.prefix_hash)
            last_tokens = res.context_tokens
        thinking_tiers[f"budget_{budget}"] = {
            "max_context_tokens": max_ctx,
            "assembled_tokens": last_tokens,
            "prefix_hash_stable": len(hashes) == 1,
            "p50_ms": round(statistics.median(times_ms), 3),
            "p95_ms": _percentile(times_ms, 95),
        }

    triad_times_ms: List[float] = []
    answer = (
        "Zero-trust RBAC enforces tenant_id and allowed_roles "
        "inside PostgreSQL pgvector."
    )
    for _ in range(iterations):
        t0 = time.perf_counter()
        _, score, blocked = RAGTriadEvaluator.enforce_grounding_gate(
            question=question, answer=answer, context_chunks=chunks[:3]
        )
        triad_times_ms.append((time.perf_counter() - t0) * 1000.0)

    return {
        "iterations": iterations,
        "vector_storage_bytes": {
            "float32_3072d": 3072 * 4,
            "float32_1536d": 1536 * 4,
            "halfvec_1536d": 1536 * 2,
            "ram_savings_vs_1536_pct": 50.0,
            "ram_savings_vs_3072_pct": 75.0,
        },
        "format_halfvec_ms": {
            "p50_ms": round(statistics.median(halfvec_times_ms), 3),
            "p95_ms": _percentile(halfvec_times_ms, 95),
        },
        "role_cardinality_scaling": scan_scaling,
        "thinking_budget_scaling": thinking_tiers,
        "triad_grounding_gate": {
            "p50_ms": round(statistics.median(triad_times_ms), 3),
            "p95_ms": _percentile(triad_times_ms, 95),
            "last_status": score.status,
            "blocked": blocked,
        },
    }


if __name__ == "__main__":
    print(json.dumps(run_benchmarks(), indent=2))
