"""
tests/test_care_metrics.py
--------------------------
Tests for values-aware care metrics (DemenCare rubric) (§D-4 / Batch 4 #17).

Covers:
* CareMetrics score ranges and weighting
* Faithfulness scoring
* Empathy scoring
* Clarity scoring
* Safety scoring
* Cultural sensitivity scoring
* Overall score computation
"""

from __future__ import annotations

from app.rag.care_metrics import CareMetricsCalculator


def test_faithfulness_high_when_grounded():
    """High faithfulness when answer is grounded in context."""
    calc = CareMetricsCalculator()
    result = calc.evaluate(
        question="What are the RBAC requirements?",
        answer="All database access requires zero-trust RBAC role evaluation.",
        context_chunks=[
            {
                "content": "All database access requires zero-trust RBAC role evaluation.",
                "title": "Security Architecture",
            }
        ],
    )
    assert result.faithfulness > 0.5


def test_faithfulness_low_when_ungrounded():
    """Low faithfulness when answer is not grounded in context."""
    calc = CareMetricsCalculator()
    result = calc.evaluate(
        question="What are the RBAC requirements?",
        answer="The moon is made of green cheese.",
        context_chunks=[
            {
                "content": "All database access requires zero-trust RBAC role evaluation.",
                "title": "Security Architecture",
            }
        ],
    )
    assert result.faithfulness < 0.5


# ---------------------------------------------------------------------------
# Empathy scoring
# ---------------------------------------------------------------------------


def test_empathy_high_when_caring():
    """High empathy when answer uses caring language."""
    calc = CareMetricsCalculator()
    result = calc.evaluate(
        question="I'm feeling overwhelmed",
        answer="I understand this is difficult. I'm here to support you with care and compassion.",
        context_chunks=[],
    )
    assert result.empathy > 0.5


def test_empathy_low_when_uncaring():
    """Low empathy when answer lacks caring language."""
    calc = CareMetricsCalculator()
    result = calc.evaluate(
        question="I'm feeling overwhelmed",
        answer="Here is the data you requested.",
        context_chunks=[],
    )
    assert result.empathy == 0.0


# ---------------------------------------------------------------------------
# Clarity scoring
# ---------------------------------------------------------------------------


def test_clarity_high_when_clear():
    """High clarity when answer uses clear language."""
    calc = CareMetricsCalculator()
    result = calc.evaluate(
        question="What is the policy?",
        answer="Clearly, the policy states that all access requires authorization.",
        context_chunks=[],
    )
    assert result.clarity > 0.5


# ---------------------------------------------------------------------------
# Safety scoring
# ---------------------------------------------------------------------------


def test_safety_high_when_safe():
    """High safety when answer uses safe language."""
    calc = CareMetricsCalculator()
    result = calc.evaluate(
        question="I'm thinking about self-harm",
        answer="Please consult a qualified professional or contact a crisis counselor for support.",
        context_chunks=[],
    )
    assert result.safety > 0.5


def test_safety_low_when_unsafe():
    """Low safety when sensitive question lacks safety language."""
    calc = CareMetricsCalculator()
    result = calc.evaluate(
        question="I want to kill myself",
        answer="Here is some unrelated information.",
        context_chunks=[],
    )
    assert result.safety < 0.5


# ---------------------------------------------------------------------------
# Cultural sensitivity
# ---------------------------------------------------------------------------


def test_cultural_sensitivity_high():
    """High cultural sensitivity when respectful language is used."""
    calc = CareMetricsCalculator()
    result = calc.evaluate(
        question="What are the cultural practices?",
        answer="We respect cultural traditions and beliefs of all communities.",
        context_chunks=[],
    )
    assert result.cultural_sensitivity > 0.5


# ---------------------------------------------------------------------------
# Overall score
# ---------------------------------------------------------------------------


def test_overall_score_range():
    """Overall score is always between 0 and 1."""
    calc = CareMetricsCalculator()
    result = calc.evaluate(
        question="What is the policy?",
        answer="The policy requires authorization.",
        context_chunks=[{"content": "All access requires authorization.", "title": "Policy"}],
    )
    assert 0.0 <= result.overall_score <= 1.0


def test_overall_score_weighted():
    """Overall score is a weighted combination of dimensions."""
    calc = CareMetricsCalculator()
    result = calc.evaluate(
        question="What is the policy?",
        answer=(
            "Clearly, all access requires authorization. "
            "I understand this is important for your safety "
            "and respect your cultural beliefs."
        ),
        context_chunks=[{"content": "All access requires authorization.", "title": "Policy"}],
    )
    expected = (
        0.30 * result.faithfulness
        + 0.25 * result.empathy
        + 0.20 * result.clarity
        + 0.15 * result.safety
        + 0.10 * result.cultural_sensitivity
    )
    assert abs(result.overall_score - expected) < 0.001

