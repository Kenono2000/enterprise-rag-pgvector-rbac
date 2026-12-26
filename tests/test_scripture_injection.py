"""Offline tests for deterministic scripture selection (app/rag/scripture.py)."""

from app.rag.scripture import (
    build_scripture_directive,
    find_scripture_candidates,
    select_most_relevant_verse,
)


def _row(title: str, content: str, idx: int = 0) -> dict:
    return {"title": title, "content": content, "chunk_index": idx}


VERSED_CHUNK = _row(
    "is-god-listening",
    'He says. "You will seek me and find me when you seek me with all your heart" '
    "(Jeremiah 29:12-13, NIV). Written by Marshall Shelley",
)


def test_detects_labeled_reference_and_extracts_quoted_verse():
    cands = find_scripture_candidates([VERSED_CHUNK])
    assert len(cands) == 1
    assert cands[0]["ref"] == "Jeremiah 29:12-13"
    assert "seek me and find me" in cands[0]["text"]


def test_reference_case_is_canonicalized():
    row = _row("x", 'As john 3:16 reminds us, "For God so loved the world."')
    cands = find_scripture_candidates([row])
    assert cands and cands[0]["ref"] == "John 3:16"


def test_numbered_book_with_verse_range():
    row = _row("x", "1 samuel 30:6-13 shows David strengthening himself in the Lord.")
    cands = find_scripture_candidates([row])
    assert cands and cands[0]["ref"] == "1 Samuel 30:6-13"


def test_sentence_fallback_when_unquoted():
    row = _row(
        "x",
        "Trust in the Lord with all your heart. Proverbs 3:5 continues the counsel.",
    )
    cands = find_scripture_candidates([row])
    assert cands and cands[0]["ref"] == "Proverbs 3:5"
    assert "Proverbs 3:5" in cands[0]["text"]


def test_no_reference_returns_empty():
    assert find_scripture_candidates([_row("x", "Plain prose with no scripture here.")]) == []


def test_ranking_prefers_question_overlap_over_source_order():
    presence = _row(
        "lonely-presence",
        'Lonely presence comfort promise: "Because you are precious in my sight." '
        "Isaiah 43:4 assures.",
        1,
    )
    finance = _row(
        "budget-finance",
        "Budget discipline topics: Malachi 3:10 tithing guidance appears elsewhere.",
        0,
    )
    best = select_most_relevant_verse([finance, presence], "lonely presence comfort")
    assert best is not None
    assert best["ref"] == "Isaiah 43:4"


def test_directive_shape_carries_quote_ref_and_citation_marker():
    directive = build_scripture_directive([VERSED_CHUNK], "how can I know God listens?")
    assert "mandatory" in directive.lower()
    assert '"You will seek me and find me when you seek me with all your heart"' in directive
    assert "Jeremiah 29:12-13" in directive
    assert "[Doc: is-god-listening, Chunk 0]" in directive


def test_directive_empty_without_scripture():
    assert build_scripture_directive([_row("x", "plain prose only")], "q") == ""


def test_directive_strips_embedded_citation_label():
    """Source chunks sometimes tack "(Book N:N)" onto verse text; the directive
    must not render it twice."""
    row = _row(
        "loneliness",
        'He declares, "God sets the solitary [lonely] in families (Psalm 68:5 NKJV)." '
        "The verse continues the theme.",
        0,
    )
    directive = build_scripture_directive([row], "lonely families")
    assert "(Psalm 68:5 NKJV)" not in directive
    assert "Psalm 68:5" in directive
    assert '— Psalm 68:5' in directive
    assert "do not repeat it" in directive
