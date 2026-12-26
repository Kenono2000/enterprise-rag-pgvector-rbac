"""Offline tests for the mandatory inline-citation enforcement policy."""

import pytest

from app.services.governance_guard import enforce_citation_policy

ROWS = [
    {
        "title": "Lonely Presence",
        "chunk_index": 0,
        "content": 'God sets the solitary in families (Psalm 68:6).',
    }
]


def test_warn_mode_passes_uncited_answer(monkeypatch):
    monkeypatch.setenv("RAG_CITATION_ENFORCEMENT", "warn")
    answer = "God is near to the brokenhearted."
    out, blocked = enforce_citation_policy(answer, ROWS, False)
    assert out == answer
    assert not blocked


def test_block_mode_replaces_uncited_answer(monkeypatch):
    monkeypatch.setenv("RAG_CITATION_ENFORCEMENT", "block")
    out, blocked = enforce_citation_policy("God is near.", ROWS, False)
    assert blocked
    assert "quality gate policy" in out


@pytest.mark.parametrize(
    "cited",
    [
        "God is near [Doc: Lonely Presence, Chunk 0].",
        "He provides [Doc: Lonely Presence, Chunk 0] and comfort.",
    ],
)
def test_cited_answer_untouched_even_in_block_mode(monkeypatch, cited):
    monkeypatch.setenv("RAG_CITATION_ENFORCEMENT", "block")
    out, blocked = enforce_citation_policy(cited, ROWS, False)
    assert out == cited
    assert not blocked


def test_refusal_answers_are_exempt_from_block(monkeypatch):
    monkeypatch.setenv("RAG_CITATION_ENFORCEMENT", "block")
    refusal = (
        "I do not have sufficient information in the authorized documents "
        "to answer this question."
    )
    out, blocked = enforce_citation_policy(refusal, ROWS, False)
    assert out == refusal
    assert not blocked


def test_already_blocked_answers_pass_through():
    out, blocked = enforce_citation_policy("anything", ROWS, True)
    assert out == "anything"
    assert blocked


def test_empty_answer_and_no_chunks_pass_through(monkeypatch):
    monkeypatch.setenv("RAG_CITATION_ENFORCEMENT", "block")
    assert enforce_citation_policy("", ROWS, False) == ("", False)
    assert enforce_citation_policy("Uncited claim.", [], False) == ("Uncited claim.", False)


def test_invalid_mode_falls_back_to_warn(monkeypatch):
    monkeypatch.setenv("RAG_CITATION_ENFORCEMENT", "explode")
    answer = "God is near."
    out, blocked = enforce_citation_policy(answer, ROWS, False)
    assert out == answer
    assert not blocked


def test_default_enforcement_is_block(monkeypatch):
    monkeypatch.delenv("RAG_CITATION_ENFORCEMENT", raising=False)
    out, blocked = enforce_citation_policy("God is near.", ROWS, False)
    assert blocked
    assert "quality gate policy" in out
