"""
app/rag/model_promotion.py
--------------------------
Statistical model-promotion harness (§D-4 / Batch 4 #15).

Provides a statistically-grounded framework for promoting a candidate model
over a production model based on held-out evaluation results. Uses paired
bootstrap resampling to estimate whether the candidate's improvement over the
current model is statistically significant at a configurable confidence level
(default 95%).

Design
------
* ``ModelPromotionHarness`` accumulates per-query evaluation results (e.g.,
  faithfulness, answer relevance, or composite triad scores) for both the
  current (production) model and a candidate model.
* ``should_promote()`` runs a paired bootstrap test: it resamples queries with
  replacement, computes the mean difference in score between candidate and
  current for each resample, and returns True if the fraction of resamples
  where candidate > current exceeds the confidence threshold.
* All statistics are deterministic given a seed; safe to unit-test and run in
  CI.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass
class ModelResult:
    """A single query-level evaluation result for a model."""

    query_id: str
    model: str  # "current" or "candidate"
    score: float  # e.g., faithfulness, answer relevance, or composite triad


@dataclass
class PromotionDecision:
    """Outcome of a model-promotion evaluation."""

    promote: bool
    p_value: float  # fraction of bootstrap resamples where candidate <= current
    mean_diff: float  # mean(candidate) - mean(current)
    n_queries: int
    n_resamples: int
    confidence_level: float
    reason: str


class ModelPromotionHarness:
    """
    Statistical model-promotion harness.

    Uses paired bootstrap resampling to determine whether a candidate model's
    performance is statistically superior to the current production model.
    """

    def __init__(
        self,
        confidence_level: float = 0.95,
        n_resamples: int = 10000,
        seed: Optional[int] = None,
    ) -> None:
        if not 0.0 < confidence_level < 1.0:
            raise ValueError("confidence_level must be in (0, 1)")
        if n_resamples < 100:
            raise ValueError("n_resamples must be >= 100")
        self.confidence_level = confidence_level
        self.n_resamples = n_resamples
        self.rng = random.Random(seed)  # noqa: S311 - deterministic seed, not crypto
        self._results: List[ModelResult] = []

    # ------------------------------------------------------------------
    # Recording results
    # ------------------------------------------------------------------

    def record(
        self,
        query_id: str,
        model: str,
        score: float,
    ) -> None:
        """Record a single query-level evaluation result.

        ``model`` must be either ``"current"`` or ``"candidate"``.
        """
        model = model.strip().lower()
        if model not in ("current", "candidate"):
            raise ValueError("model must be 'current' or 'candidate'")
        self._results.append(
            ModelResult(
                query_id=query_id,
                model=model,
                score=float(score),
            )
        )

    # ------------------------------------------------------------------
    # Decision
    # ------------------------------------------------------------------

    def should_promote(
        self,
        query_ids: Optional[List[str]] = None,
    ) -> PromotionDecision:
        """
        Run paired bootstrap resampling to determine if the candidate model
        is statistically superior to the current model.

        Parameters
        ----------
        query_ids:
            Optional subset of query IDs to include. If None, all recorded
            query IDs are used.

        Returns
        -------
        PromotionDecision with promote=True if the candidate is statistically
        superior at the configured confidence level.
        """
        current_scores: Dict[str, float] = {}
        candidate_scores: Dict[str, float] = {}
        for r in self._results:
            if query_ids is not None and r.query_id not in query_ids:
                continue
            if r.model == "current":
                current_scores[r.query_id] = r.score
            else:
                candidate_scores[r.query_id] = r.score

        # Paired evaluation: only queries present in both models count.
        common_ids = sorted(set(current_scores) & set(candidate_scores))
        n = len(common_ids)
        if n < 2:
            return PromotionDecision(
                promote=False,
                p_value=1.0,
                mean_diff=0.0,
                n_queries=0,
                n_resamples=self.n_resamples,
                confidence_level=self.confidence_level,
                reason="insufficient paired queries (need >= 2)",
            )

        current_vals = [current_scores[q] for q in common_ids]
        candidate_vals = [candidate_scores[q] for q in common_ids]
        mean_diff = sum(candidate_vals) / n - sum(current_vals) / n

        # Paired bootstrap: resample query indices with replacement,
        # compute mean difference for each resample.
        n_greater = 0
        for _ in range(self.n_resamples):
            idx = [self.rng.randint(0, n - 1) for _ in range(n)]
            diff = (
                sum(candidate_vals[i] for i in idx) / n
                - sum(current_vals[i] for i in idx) / n
            )
            if diff > 0:
                n_greater += 1

        p_value = n_greater / self.n_resamples  # P(candidate > current)
        promote = p_value >= self.confidence_level

        if promote:
            reason = (
                f"candidate statistically superior (p={p_value:.3f} >= "
                f"{self.confidence_level})"
            )
        else:
            reason = (
                f"candidate not statistically superior (p={p_value:.3f} < "
                f"{self.confidence_level})"
            )

        return PromotionDecision(
            promote=promote,
            p_value=round(p_value, 4),
            mean_diff=round(mean_diff, 4),
            n_queries=n,
            n_resamples=self.n_resamples,
            confidence_level=self.confidence_level,
            reason=reason,
        )

    # ------------------------------------------------------------------
    # Observability
    # ------------------------------------------------------------------

    @property
    def stats(self) -> Dict[str, int]:
        current_count = sum(1 for r in self._results if r.model == "current")
        candidate_count = sum(1 for r in self._results if r.model == "candidate")
        return {
            "total_results": len(self._results),
            "current_results": current_count,
            "candidate_results": candidate_count,
            "paired_queries": len(set(current_scores) & set(candidate_scores))
            if (current_scores := {r.query_id for r in self._results if r.model == "current"})
            and (candidate_scores := {r.query_id for r in self._results if r.model == "candidate"})
            else 0,
        }


__all__ = [
    "ModelPromotionHarness",
    "ModelResult",
    "PromotionDecision",
]
