"""Offline tests for output-side retrieval-plumbing scrubbing.

Covers the enforcement layer added for the prompts.json rule against narrating
retrieval plumbing ("the context shows ..."), including the exact leak observed
in production RAG evaluations and false-positive guards for idiomatic usage.
"""

from app.services.governance_guard import (
    detect_plumbing_language,
    evaluate_rag_response,
    scrub_plumbing_language,
)


def test_mid_sentence_qualifier_is_scrubbed():
    dirty = (
        "The prayer in the context shows that bringing that emptiness to God is "
        "a real and holy response."
    )
    clean = scrub_plumbing_language(dirty)
    assert clean == (
        "The prayer shows that bringing that emptiness to God is a real and holy "
        "response."
    )


def test_sentence_initial_phrase_is_removed_and_recapitalized():
    dirty = "According to the authorized context, God is near to the brokenhearted."
    assert scrub_plumbing_language(dirty) == "God is near to the brokenhearted."


def test_double_comma_artifact_is_repaired():
    dirty = "He is near, according to the context, and he sees you."
    assert scrub_plumbing_language(dirty) == "He is near, and he sees you."


def test_detection_flags_reporting_forms_without_rewrite():
    # Subject-verb reporting forms are detect-only: rewriting them would require
    # inventing a subject, which risks distorting meaning.
    dirty = "The documents say that loneliness can be part of growth."
    assert detect_plumbing_language(dirty)
    assert scrub_plumbing_language(dirty) == dirty


def test_idiomatic_context_of_is_protected():
    text = "In the context of grief, many people ask this question."
    assert scrub_plumbing_language(text) == text
    assert detect_plumbing_language(text) == []


def test_clean_pastoral_answer_is_untouched():
    text = (
        "I'm so sorry you're carrying this loneliness. God sets the solitary in "
        "families (Psalm 68:6). He is already near."
    )
    assert scrub_plumbing_language(text) == text
    assert detect_plumbing_language(text) == []


def test_evaluate_rag_response_reports_and_scrubs_leaks():
    draft = "The prayer in the context shows that God hears you. He is near."
    result = evaluate_rag_response(
        prompt="i am very lonely, how do i feel gods presence?",
        draft_answer=draft,
        authorized_chunks=[],
        domain=None,
        check_groundedness=False,
    )
    assert result.allowed
    assert not result.blocked
    assert result.plumbing_leaks >= 1
    assert "in the context" not in result.sanitized_text
    assert "God hears you" in result.sanitized_text


def test_evaluate_rag_response_clean_path_reports_zero_leaks():
    result = evaluate_rag_response(
        prompt="what is psalm 68?",
        draft_answer="Psalm 68 speaks of God as father to the fatherless.",
        authorized_chunks=[],
        domain=None,
        check_groundedness=False,
    )
    assert result.plumbing_leaks == 0
    assert result.sanitized_text == "Psalm 68 speaks of God as father to the fatherless."


# ---------------------------------------------------------------------------
# Verbatim quotation checker tests
# ---------------------------------------------------------------------------


def test_verbatim_quote_matching_context_passes():
    philippians_text = (
        "Not that I speak in regard to need, for I have learned in whatever state "
        "I am, to be content."
    )
    chunks = [
        {
            "title": "Philippians",
            "content": philippians_text,
            "chunk_index": 0,
        }
    ]
    answer = f'He wrote, "{philippians_text}"'
    result = evaluate_rag_response(
        prompt="what does Paul say about contentment?",
        draft_answer=answer,
        authorized_chunks=chunks,
        domain=None,
        check_groundedness=False,
    )
    assert result.quotation_violations == 0


def test_paraphrase_inside_quotes_flagged():
    philippians_text = (
        "Not that I speak in regard to need, for I have learned in whatever state "
        "I am, to be content."
    )
    chunks = [
        {
            "title": "Philippians",
            "content": philippians_text,
            "chunk_index": 0,
        }
    ]
    answer = (
        'He said, "I am not saying this because I am in need, for I have learned '
        'to be content whatever the circumstances."'
    )
    result = evaluate_rag_response(
        prompt="what does Paul say about contentment?",
        draft_answer=answer,
        authorized_chunks=chunks,
        domain=None,
        check_groundedness=False,
    )
    assert result.quotation_violations == 1


def test_no_quotes_no_violations():
    chunks = [{"title": "x", "content": "Some context here.", "chunk_index": 0}]
    answer = "God loves you and values you."
    result = evaluate_rag_response(
        prompt="does god love me?",
        draft_answer=answer,
        authorized_chunks=chunks,
        domain=None,
        check_groundedness=False,
    )
    assert result.quotation_violations == 0


def test_empty_chunks_no_violations():
    answer = 'He said, "Some quote here."'
    result = evaluate_rag_response(
        prompt="q",
        draft_answer=answer,
        authorized_chunks=[],
        domain=None,
        check_groundedness=False,
    )
    assert result.quotation_violations == 0


def test_find_quoted_spans_extracts_curly_and_straight():
    from app.services.governance_guard import find_quoted_spans

    text = 'He said "hello world" and she said \u201cgoodbye world\u201d.'
    spans = find_quoted_spans(text)
    assert "hello world" in spans
    assert "goodbye world" in spans
