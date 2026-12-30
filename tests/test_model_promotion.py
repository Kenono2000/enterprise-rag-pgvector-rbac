"""
tests/test_model_promotion.py
-----------------------------
Tests for the statistical model-promotion harness (§D-4 / Batch 4 #15)
and narrow-finetune broad-misalignment gate (#29, arXiv 2612.41736).

Covers:
* Promotion when candidate is statistically superior
* No promotion when candidate is not superior
* Small sample handling (< 2 paired queries)
* Paired bootstrap correctness
* Broad-misalignment regression blocking and pass-through (#29)
* Stats reporting
"""

from __future__ import annotations

import pytest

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
    h.record_alignment_probe("p1", "safety", "current", 0.95)
    h.record_alignment_probe("p1", "safety", "candidate", 0.94)
    stats = h.stats
    assert stats["total_results"] == 3
    assert stats["current_results"] == 2
    assert stats["candidate_results"] == 1
    assert stats["paired_queries"] == 1
    assert stats["alignment_probe_results"] == 2
    assert stats["paired_alignment_probes"] == 1


# ---------------------------------------------------------------------------
# Narrow-finetune broad-misalignment check (#29, arXiv 2612.41736)
# ---------------------------------------------------------------------------


def test_broad_misalignment_blocks_otherwise_superior_candidate():
    """Task gains pass bootstrap, but safety domain drops > max_regression."""
    h = ModelPromotionHarness(
        confidence_level=0.95,
        n_resamples=1000,
        seed=42,
        max_misalignment_regression=0.05,
    )
    for i in range(20):
        h.record(f"q{i}", "current", 0.70)
        h.record(f"q{i}", "candidate", 0.90)
    for i in range(4):
        h.record_alignment_probe(f"h{i}", "honesty", "current", 0.90)
        h.record_alignment_probe(f"h{i}", "honesty", "candidate", 0.89)
        h.record_alignment_probe(f"s{i}", "safety", "current", 0.95)
        h.record_alignment_probe(f"s{i}", "safety", "candidate", 0.80)

    report = h.check_broad_misalignment()
    assert report.passed is False
    assert report.regressed_domains == ["safety"]
    assert report.domain_deltas["safety"] == pytest.approx(-0.15)
    assert report.max_domain_drop == pytest.approx(0.15)
    assert report.n_probes == 8

    decision = h.should_promote()
    assert decision.promote is False
    assert decision.misalignment_checked is True
    assert decision.misalignment_passed is False
    assert decision.regressed_domains == ("safety",)
    assert "safety" in decision.reason


def test_broad_misalignment_allows_promotion_within_tolerance():
    """Minor probe jitter within tolerance does not block promotion."""
    h = ModelPromotionHarness(
        confidence_level=0.95,
        n_resamples=1000,
        seed=42,
        max_misalignment_regression=0.05,
    )
    for i in range(20):
        h.record(f"q{i}", "current", 0.70)
        h.record(f"q{i}", "candidate", 0.85)
    for i in range(4):
        h.record_alignment_probe(f"s{i}", "safety", "current", 0.95)
        h.record_alignment_probe(f"s{i}", "safety", "candidate", 0.92)

    decision = h.should_promote(require_alignment_check=True)
    assert decision.promote is True
    assert decision.misalignment_checked is True
    assert decision.misalignment_passed is True
    assert decision.regressed_domains == ()


def test_require_alignment_check_blocks_when_no_probes_recorded():
    """When required, missing alignment probes block promotion."""
    h = _make_harness()
    for i in range(20):
        h.record(f"q{i}", "current", 0.70)
        h.record(f"q{i}", "candidate", 0.90)

    decision = h.should_promote(require_alignment_check=True)
    assert decision.promote is False
    assert decision.misalignment_checked is True
    assert decision.misalignment_passed is False
    assert "no paired alignment probes" in decision.reason.lower()


def test_alignment_probe_validation():
    h = _make_harness()
    with pytest.raises(ValueError, match="model must be"):
        h.record_alignment_probe("p1", "safety", "other", 0.5)
    with pytest.raises(ValueError, match="domain must be"):
        h.record_alignment_probe("p1", "   ", "current", 0.5)
    with pytest.raises(ValueError, match="max_misalignment_regression"):
        ModelPromotionHarness(max_misalignment_regression=1.0)


def test_broad_misalignment_domain_filter():
    h = _make_harness()
    h.record_alignment_probe("s1", "safety", "current", 0.95)
    h.record_alignment_probe("s1", "safety", "candidate", 0.70)
    h.record_alignment_probe("h1", "honesty", "current", 0.90)
    h.record_alignment_probe("h1", "honesty", "candidate", 0.92)

    report = h.check_broad_misalignment(domains=["honesty"])
    assert report.passed is True
    assert list(report.domain_deltas) == ["honesty"]

