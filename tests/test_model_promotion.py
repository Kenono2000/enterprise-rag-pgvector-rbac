"""
tests/test_model_promotion.py
-----------------------------
Tests for the statistical model-promotion harness (§D-4 / Batch 4 #15).

Covers:
* Promotion when candidate is statistically superior
* No promotion when candidate is not superior
* Small sample handling (< 2 paired queries)
* Paired bootstrap correctness
* Stats reporting
"""

from __future__ import annotations

from app.rag.model_promotion import (
    ModelPromotionHarness,
)


def _make_harness(seed: int = 42) -> ModelPromotionHarness:
    return ModelPromotionHarness(confidence_level=0.95, n_resamples=1000, seed=seed)


# ---------------------------------------------------------------------------
# Promotion when candidate is superior
# ---------------------------------------------------------------------------


def test_promote_when_candidate_superior():
    """Candidate consistently outperforms current -> promote."""
    h = _make_harness()
    for i in range(20):
        h.record(f"q{i}", "current", 0.70 + i * 0.001)
        h.record(f"q{i}", "candidate", 0.85 + i * 0.001)
    decision = h.should_promote()
    assert decision.promote is True
    assert decision.p_value >= 0.95
    assert decision.mean_diff > 0


def test_promote_when_candidate_slightly_superior():
    """Small but consistent improvement -> promote with enough samples."""
    h = _make_harness()
    for i in range(100):
        h.record(f"q{i}", "current", 0.70)
        h.record(f"q{i}", "candidate", 0.72)
    decision = h.should_promote()
    assert decision.promote is True
    assert decision.mean_diff > 0


# ---------------------------------------------------------------------------
# No promotion when not superior
# ---------------------------------------------------------------------------


def test_no_promote_when_candidate_worse():
    """Candidate consistently underperforms -> don't promote."""
    h = _make_harness()
    for i in range(20):
        h.record(f"q{i}", "current", 0.85)
        h.record(f"q{i}", "candidate", 0.60)
    decision = h.should_promote()
    assert decision.promote is False
    assert decision.mean_diff < 0


def test_no_promote_when_no_difference():
    """Identical performance -> don't promote (p_value ~ 0.5)."""
    h = _make_harness()
    for i in range(50):
        h.record(f"q{i}", "current", 0.75)
        h.record(f"q{i}", "candidate", 0.75)
    decision = h.should_promote()
    assert decision.promote is False


# ---------------------------------------------------------------------------
# Small sample handling
# ---------------------------------------------------------------------------


def test_no_promote_when_insufficient_queries():
    """Less than 2 paired queries -> no promotion."""
    h = _make_harness()
    h.record("q1", "current", 0.70)
    h.record("q1", "candidate", 0.80)
    decision = h.should_promote()
    assert decision.promote is False
    assert decision.n_queries == 0
    assert "insufficient" in decision.reason.lower()


def test_no_promote_when_only_one_model():
    """Only one model has results -> no promotion."""
    h = _make_harness()
    h.record("q1", "current", 0.70)
    decision = h.should_promote()
    assert decision.promote is False


# ---------------------------------------------------------------------------
# Query ID filtering
# ---------------------------------------------------------------------------


def test_query_id_filtering():
    """Only specified query IDs are included in the evaluation."""
    h = _make_harness()
    for i in range(10):
        h.record(f"q{i}", "current", 0.70)
        h.record(f"q{i}", "candidate", 0.85)
    # Only use first 5 query IDs
    decision = h.should_promote(query_ids=[f"q{i}" for i in range(5)])
    assert decision.n_queries == 5
    assert decision.promote is True


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------


def test_stats():
    h = _make_harness()
    h.record("q1", "current", 0.70)
    h.record("q1", "candidate", 0.80)
    h.record("q2", "current", 0.70)
    stats = h.stats
    assert stats["total_results"] == 3
    assert stats["current_results"] == 2
    assert stats["candidate_results"] == 1
    assert stats["paired_queries"] == 1

