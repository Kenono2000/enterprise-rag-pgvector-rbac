"""Offline tests for audience resolution and tail-directive prompt wiring.

Covers: GroundingGuardrail.resolve_audience (explicit arg / env / default),
tail-directive injection adjacent to the question without perturbing the
prefix-cache hash, ContextAssembler threading, and the faith-audience gating
+ fail-open contract of build_faith_scripture_tail shared by the API routers.
"""

import pytest

import app.rag.scripture as scripture_mod
from agent import GroundingGuardrail
from app.rag import ContextAssembler, build_faith_scripture_tail

VERSE_CHUNK = {
    "title": "is-god-listening",
    "content": (
        'He says. "You will seek me and find me when you seek me with all your '
        'heart" (Jeremiah 29:12-13, NIV). Written by Marshall Shelley'
    ),
    "chunk_index": 0,
}


def test_resolve_audience_prefers_explicit_then_env_then_default(monkeypatch):
    assert GroundingGuardrail.resolve_audience("  Christian ") == "christian"
    monkeypatch.setenv("RAG_AUDIENCE_TYPE", "Medical")
    assert GroundingGuardrail.resolve_audience() == "medical"
    monkeypatch.delenv("RAG_AUDIENCE_TYPE", raising=False)
    assert GroundingGuardrail.resolve_audience() == "default"
    monkeypatch.setenv("RAG_AUDIENCE_TYPE", "   ")
    assert GroundingGuardrail.resolve_audience() == "default"


def test_tail_directive_lands_before_question_and_preserves_prefix_hash():
    context_text = "[Doc: is-god-listening, Chunk 0]: verse body"
    base = GroundingGuardrail.build_prefix_cached_prompt(
        context_chunks_text=context_text, user_question="How do I feel God?"
    )
    directive = "Most Relevant Scripture (mandatory): quote this verse verbatim."
    with_tail = GroundingGuardrail.build_prefix_cached_prompt(
        context_chunks_text=context_text,
        user_question="How do I feel God?",
        tail_directive=directive,
    )
    # Static prefix (and therefore the KV cache hash) must be byte-identical.
    assert with_tail["prefix_hash"] == base["prefix_hash"]
    static_part = base["prompt"][: base["prompt"].index("\n\nUSER QUESTION:")]
    assert with_tail["prompt"].startswith(static_part)
    # Directive rides on the dynamic tail, immediately before the question.
    assert with_tail["prompt"].index(directive) < with_tail["prompt"].index(
        "USER QUESTION: How do I feel God?"
    )


@pytest.mark.parametrize("empty", ["", "   ", None])
def test_blank_tail_directive_is_a_no_op(empty):
    context_text = "[Doc: x, Chunk 0]: body"
    base = GroundingGuardrail.build_prefix_cached_prompt(
        context_chunks_text=context_text, user_question="q?"
    )
    same = GroundingGuardrail.build_prefix_cached_prompt(
        context_chunks_text=context_text, user_question="q?", tail_directive=empty
    )
    assert same["prompt"] == base["prompt"]
    assert same["prefix_hash"] == base["prefix_hash"]


def test_assembler_threads_audience_and_tail_directive():
    rows = [dict(VERSE_CHUNK, similarity=0.9)]
    result = ContextAssembler.assemble(
        rows,
        "how can I know God listens?",
        audience_type="christian",
        tail_directive="MANDATORY-VERSE-BLOCK",
    )
    assert result.tail_directive_injected
    assert result.prompt.index("MANDATORY-VERSE-BLOCK") < result.prompt.index(
        "USER QUESTION:"
    )
    plain = ContextAssembler.assemble(rows, "how can I know God listens?")
    assert not plain.tail_directive_injected


def test_faith_tail_gated_to_christian_audience():
    directive = build_faith_scripture_tail(
        [VERSE_CHUNK], "how can I know God listens?", "christian"
    )
    assert "Jeremiah 29:12-13" in directive
    assert "mandatory" in directive.lower()
    assert build_faith_scripture_tail([VERSE_CHUNK], "q", "default") == ""
    assert build_faith_scripture_tail([VERSE_CHUNK], "q", None) == ""
    assert build_faith_scripture_tail([VERSE_CHUNK], "q", "  CHRISTIAN  ") != ""


def test_faith_tail_fails_open_on_selection_error(monkeypatch):
    def _boom(*args, **kwargs):
        raise RuntimeError("selection exploded")

    monkeypatch.setattr(scripture_mod, "build_scripture_directive", _boom)
    assert build_faith_scripture_tail([VERSE_CHUNK], "q", "christian") == ""


def test_faith_tail_empty_when_no_labelled_scripture():
    rows = [{"title": "prose", "content": "Plain advice with no references.", "chunk_index": 0}]
    assert build_faith_scripture_tail(rows, "q", "christian") == ""
