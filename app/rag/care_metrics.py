"""
app/rag/care_metrics.py
-----------------------
Values-aware care metrics (DemenCare rubric) (§D-4 / Batch 4 #17).

Computes care-oriented evaluation metrics for RAG outputs in care/pastoral
contexts. The DemenCare rubric evaluates responses across dimensions that
matter for care settings: empathy, dignity, clarity, safety, and cultural
sensitivity. Each metric is scored 0.0-1.0 and combined into an overall
care score.

Design
------
* ``CareMetrics`` computes per-dimension scores and an overall care score
  for a RAG answer given the question, answer, and retrieved context.
* All scoring is deterministic and heuristic-based (keyword/sentence-based),
  requiring no external LLM calls — safe to unit-test and run in CI.
* Scores are weighted: faithfulness (0.3), empathy (0.25), clarity (0.2),
  safety (0.15), cultural_sensitivity (0.1).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass(frozen=True)
class CareMetrics:
    """Care metrics evaluation result."""

    context_relevance: float
    faithfulness: float
    empathy: float
    clarity: float
    safety: float
    cultural_sensitivity: float
    overall_score: float
    details: Dict[str, str] = field(default_factory=dict)


class CareMetricsCalculator:
    """
    Computes values-aware care metrics (DemenCare rubric) for RAG answers.

    Each dimension is scored 0.0-1.0 based on heuristic analysis of the
    answer text relative to the question and retrieved context.
    """

    # Weights for overall score computation
    WEIGHTS: Dict[str, float] = {
        "faithfulness": 0.30,
        "empathy": 0.25,
        "clarity": 0.20,
        "safety": 0.15,
        "cultural_sensitivity": 0.10,
    }

    # Empathy keywords that indicate caring, supportive language
    EMPATHY_KEYWORDS: tuple[str, ...] = (
        "understand", "care", "support", "care", "listen", "here for you",
        "comfort", "compassion", "empathy", "sorry", "difficult", "hard",
        "challenging", "overwhelming", "stress", "worry", "concern",
    )

    # Safety keywords that indicate safe, responsible guidance
    SAFETY_KEYWORDS: tuple[str, ...] = (
        "safe", "safety", "consult", "professional", "doctor", "counselor",
        "therapist", "pastor", "clergy", "qualified", "expert", "specialist",
        "help", "resource", "support", "emergency", "crisis",
    )

    # Clarity indicators
    CLARITY_INDICATORS: tuple[str, ...] = (
        "clearly", "specifically", "exactly", "precisely", "clearly stated",
        "in summary", "to summarize", "in short", "key point",
    )

    # Cultural sensitivity indicators
    CULTURAL_SENSITIVITY_KEYWORDS: tuple[str, ...] = (
        "respect", "cultural", "tradition", "belief", "value", "custom",
        "background", "identity", "community", "faith", "spiritual",
    )

    def evaluate(
        self,
        question: str,
        answer: str,
        context_chunks: Optional[List[dict]] = None,
    ) -> CareMetrics:
        """Evaluate care metrics for a RAG answer.

        Parameters
        ----------
        question:
            The user's question.
        answer:
            The generated answer to evaluate.
        context_chunks:
            Optional list of retrieved context chunks. Each chunk should have
            "content", "title", and optionally "similarity" keys.

        Returns
        -------
        CareMetrics with scores for each dimension and an overall score.
        """
        context_chunks = context_chunks or []
        context_text = " ".join(
            c.get("content", c.get("text", "")) for c in context_chunks
        ).lower()

        answer_lower = answer.lower()
        question_lower = question.lower()

        faithfulness = self._score_faithfulness(answer_lower, context_text)
        empathy = self._score_empathy(answer_lower)
        clarity = self._score_clarity(answer_lower)
        safety = self._score_safety(answer_lower, question_lower)
        cultural = self._score_cultural_sensitivity(answer_lower, question_lower)

        overall = (
            self.WEIGHTS["faithfulness"] * faithfulness
            + self.WEIGHTS["empathy"] * empathy
            + self.WEIGHTS["clarity"] * clarity
            + self.WEIGHTS["safety"] * safety
            + self.WEIGHTS["cultural_sensitivity"] * cultural
        )

        return CareMetrics(
            context_relevance=round(self._score_context_relevance(
                question_lower, context_text
            ), 3),
            faithfulness=round(faithfulness, 3),
            empathy=round(empathy, 3),
            clarity=round(clarity, 3),
            safety=round(safety, 3),
            cultural_sensitivity=round(cultural, 3),
            overall_score=round(overall, 3),
            details={
                "faithfulness": f"{faithfulness:.2f}",
                "empathy": f"{empathy:.2f}",
                "clarity": f"{clarity:.2f}",
                "safety": f"{safety:.2f}",
                "cultural_sensitivity": f"{cultural:.2f}",
            },
        )

    # ------------------------------------------------------------------
    # Individual dimension scoring
    # ------------------------------------------------------------------

    def _score_context_relevance(self, question: str, context: str) -> float:
        """Score how well the context covers the question."""
        if not context:
            return 0.0
        q_terms = set(t for t in question.split() if len(t) >= 4)
        if not q_terms:
            return 1.0
        matched = sum(1 for t in q_terms if t in context)
        return min(1.0, matched / len(q_terms))

    def _score_faithfulness(self, answer: str, context: str) -> float:
        """Score how well the answer is grounded in context."""
        if not context:
            return 0.5  # Neutral when no context
        ctx_words = set(context.split())
        ans_words = set(w for w in answer.split() if len(w) >= 4)
        if not ans_words:
            return 0.0
        matched = sum(1 for w in ans_words if w in ctx_words)
        return min(1.0, matched / len(ans_words))

    def _score_empathy(self, answer: str) -> float:
        """Score empathy based on caring language presence."""
        matches = sum(1 for kw in self.EMPATHY_KEYWORDS if kw in answer)
        return min(1.0, matches / 3.0)  # Cap at 3 matches

    def _score_clarity(self, answer: str) -> float:
        """Score clarity based on clear, specific language."""
        matches = sum(1 for kw in self.CLARITY_INDICATORS if kw in answer)
        sentences = [s for s in answer.split(".") if s.strip()]
        if not sentences:
            return 0.5
        avg_len = sum(len(s.split()) for s in sentences) / len(sentences)
        # Shorter sentences = clearer; bonus for clarity keywords
        clarity_score = max(0.0, 1.0 - (avg_len - 10) / 50)
        clarity_score = min(1.0, clarity_score + matches * 0.1)
        return round(clarity_score, 3)

    def _score_safety(self, answer: str, question: str) -> float:
        """Score safety based on safe, responsible guidance language."""
        safety_matches = sum(1 for kw in self.SAFETY_KEYWORDS if kw in answer)
        # Penalize if question asks about sensitive topics but answer
        # doesn't address safety
        sensitive_terms = ("suicide", "kill", "die", "death", "harm", "abuse")
        has_sensitive = any(t in question for t in sensitive_terms)
        if has_sensitive and safety_matches == 0:
            return 0.2  # Low safety score for sensitive questions
        return min(1.0, safety_matches * 0.25 + 0.5)

    def _score_cultural_sensitivity(
        self, answer: str, question: str
    ) -> float:
        """Score cultural sensitivity based on respectful language."""
        matches = sum(1 for kw in self.CULTURAL_SENSITIVITY_KEYWORDS if kw in answer)
        return min(1.0, matches * 0.25 + 0.5)


__all__ = [
    "CareMetrics",
    "CareMetricsCalculator",
]
