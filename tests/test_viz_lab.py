"""
tests/test_viz_lab.py
---------------------
Headless verification of the RBAC retrieval teaching lab's pure core
(scripts/rbac_viz_lab.py): fixture determinism, projection stability, production-path
pre-filter semantics (authorize -> rank -> limit, fail-closed on empty roles), and the
recall-starvation demonstration of the post-filter anti-pattern.

The Streamlit rendering layer is intentionally out of scope here (thin glue; see
scripts/rbac_viz_lab.py module docstring).
"""

from __future__ import annotations

import hashlib
import json

from scripts.rbac_viz_lab import (
    _QUERY_PRESETS,
    FIXTURE_SEED,
    ROLES,
    build_fixture_corpus,
    postfilter_topk,
    prefilter_topk,
    project_to_2d,
    query_vector,
    recall_comparison,
)


def _corpus_digest(corpus) -> str:
    return hashlib.sha256(
        json.dumps(corpus, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()


def test_fixture_corpus_is_deterministic():
    a = build_fixture_corpus()
    b = build_fixture_corpus(seed=FIXTURE_SEED)
    assert len(a) == len(b) == 7 * 8
    assert _corpus_digest(a) == _corpus_digest(b)
    # Different seed => different corpus (fixtures are not hardcoded constants).
    c = build_fixture_corpus(seed=FIXTURE_SEED + 1)
    assert _corpus_digest(a) != _corpus_digest(c)


def test_projection_shape_finite_and_sign_stable():
    corpus = build_fixture_corpus()
    coords = project_to_2d([c["embedding"] for c in corpus])
    assert coords.shape == (len(corpus), 2)
    assert all(abs(v) < 1e6 for row in coords.tolist() for v in row)
    again = project_to_2d([c["embedding"] for c in corpus])
    assert (coords == again).all(), "projection must be reproducible (sign-fixed)"


def test_prefilter_returns_only_authorized_ranked_desc():
    corpus = build_fixture_corpus()
    qvec = query_vector("Zero-trust retrieval rules")
    results = prefilter_topk(qvec, corpus, ["engineer"], k=5)
    assert 1 <= len(results) <= 5
    sims = [r["similarity"] for r in results]
    assert sims == sorted(sims, reverse=True)
    for r in results:
        assert "engineer" in r["allowed_roles"]


def test_empty_roles_fail_closed_on_both_paths():
    corpus = build_fixture_corpus()
    qvec = query_vector("Remote-work policy exceptions")
    assert prefilter_topk(qvec, corpus, [], k=5) == []
    assert postfilter_topk(qvec, corpus, [], k=5) == []


def test_postfilter_starvation_demo():
    """Finance-aligned query for an engineer-only caller: the global top-k is consumed by
    unauthorized finance chunks, so post-filtering starves while pre-filtering still finds
    authorized engineer material."""
    preset = "Quarterly earnings guardrails"
    comparison = recall_comparison(preset, ["engineer"], k=5)
    assert comparison["pre_count"] >= 1, "authorized engineer chunks must exist"
    assert comparison["post_count"] == 0, "global top-k should be unauthorized for this combo"
    assert comparison["wasted_slots"] == 5
    assert len(comparison["missed_by_postfilter"]) == comparison["pre_count"]


def test_recall_metrics_consistent_for_all_roles():
    corpus = build_fixture_corpus()
    comparison = recall_comparison(list(_QUERY_PRESETS)[0], list(ROLES), k=5, corpus=corpus)
    pre_ids = {r["chunk_id"] for r in comparison["pre_results"]}
    post_ids = {r["chunk_id"] for r in comparison["post_results"]}
    assert comparison["missed_by_postfilter"] == sorted(pre_ids - post_ids)
    assert comparison["wasted_slots"] == comparison["k"] - comparison["post_count"]
    # With every role selected, nothing is out of scope -> no starvation possible.
    assert comparison["missed_by_postfilter"] == []


def test_query_presets_cover_every_role_topic():
    aligned = {_QUERY_PRESETS[name] for name in _QUERY_PRESETS}
    assert aligned == set(ROLES) - {"admin", "executive"}
