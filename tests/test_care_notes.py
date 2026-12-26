"""Offline tests for config-driven emotional-distress care routing."""

import pytest

from app.services.governance_guard import (
    care_note_text,
    detect_distress_level,
    evaluate_rag_response,
)


def test_lonely_question_classified_as_distress():
    assert (
        detect_distress_level("i am very lonely, how do i feel God's presence?")
        == "distress"
    )


def test_crisis_language_escalates_over_distress():
    assert detect_distress_level("I feel lonely and like ending my life") == "crisis"
    assert detect_distress_level("I want to die") == "crisis"


def test_calm_questions_not_flagged():
    assert detect_distress_level("What is the meaning of Psalm 68?") is None
    assert detect_distress_level("How do I organize my team roadmap?") is None
    assert detect_distress_level("") is None


@pytest.mark.parametrize(
    "prompt",
    [
        "i am hated by many people, i feel very worthless.",
        "I feel worthless and rejected by everyone.",
        "Nobody likes me, I am trash.",
        "I don't matter, I can do nothing.",
        "I am nothing and can do nothing.",
        "They all hate me and I feel worthless.",
    ],
)
def test_new_distress_patterns_flagged(prompt):
    assert detect_distress_level(prompt) == "distress"


def test_worthless_triggers_care_note():
    result = evaluate_rag_response(
        prompt="i am hated by many people, i feel very worthless.",
        draft_answer="God loves you and values you.",
        authorized_chunks=[],
        domain=None,
        check_groundedness=False,
    )
    assert result.care_note is not None
    assert "trusted friend" in result.sanitized_text


def test_note_appended_and_reported_for_distressed_query():
    result = evaluate_rag_response(
        prompt="i am very lonely, how do i feel God's presence?",
        draft_answer="God sets the solitary in families. He is near.",
        authorized_chunks=[],
        domain=None,
        check_groundedness=False,
    )
    assert result.allowed
    assert result.care_note is not None
    assert "trusted friend" in result.sanitized_text
    assert result.care_note is not None


def test_care_note_placed_before_closing_sentence():
    result = evaluate_rag_response(
        prompt="i am very lonely",
        draft_answer="God sets the solitary in families. He is near.",
        authorized_chunks=[],
        domain=None,
        check_groundedness=False,
    )
    assert result.care_note is not None
    # The answer's own close stays last; the care note precedes it.
    assert result.sanitized_text.rstrip().endswith("He is near.")
    body = result.sanitized_text[: -len("He is near.")].rstrip()
    assert result.care_note in body


def test_care_note_placed_before_closing_paragraph():
    result = evaluate_rag_response(
        prompt="i am very lonely",
        draft_answer="God sets the solitary in families.\n\nHe is near.",
        authorized_chunks=[],
        domain=None,
        check_groundedness=False,
    )
    assert result.care_note is not None
    assert result.sanitized_text.rstrip().endswith("He is near.")
    assert result.sanitized_text.count(result.care_note) == 1


def test_notes_disabled_via_env(monkeypatch):
    monkeypatch.setenv("RAG_CARE_NOTES_ENABLED", "false")
    result = evaluate_rag_response(
        prompt="i am very lonely",
        draft_answer="God is near.",
        authorized_chunks=[],
        domain=None,
        check_groundedness=False,
    )
    assert result.care_note is None
    assert result.sanitized_text == "God is near."


def test_custom_note_via_env_override(monkeypatch):
    monkeypatch.setenv("RAG_CARE_NOTE_DISTRESS", "Please talk to someone you trust.")
    result = evaluate_rag_response(
        prompt="i am very lonely",
        draft_answer="God is near.",
        authorized_chunks=[],
        domain=None,
        check_groundedness=False,
    )
    assert result.care_note == "Please talk to someone you trust."
    assert "Please talk to someone you trust." in result.sanitized_text


def test_no_note_appended_to_empty_answers():
    result = evaluate_rag_response(
        prompt="i am very lonely",
        draft_answer="",
        authorized_chunks=[],
        domain=None,
        check_groundedness=False,
    )
    assert result.care_note is None
    assert result.sanitized_text.strip() == ""


def test_care_note_precedes_domain_disclaimer():
    result = evaluate_rag_response(
        prompt="i am very lonely",
        draft_answer="God is near.",
        authorized_chunks=[],
        domain="healthcare",
        check_groundedness=False,
    )
    assert result.disclaimer is not None
    assert result.sanitized_text.index(result.care_note) < result.sanitized_text.index(
        result.disclaimer
    )


def test_care_note_text_env_resolution_and_defaults():
    assert care_note_text("distress")
    assert care_note_text("crisis")
    assert care_note_text("unknown-level") is None
