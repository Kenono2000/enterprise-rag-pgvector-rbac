"""Offline tests for canonical scripture-reference QA (app/rag/scripture_qa.py)."""

import pytest

from app.rag.scripture import find_scripture_candidates, iter_labelled_references
from app.rag.scripture_qa import (
    audit_scripture_chunk,
    check_verse_text_watchlist,
    find_embedded_citations,
    find_gloss_artifacts,
    is_valid_ref,
    ref_issues,
)


@pytest.mark.parametrize(
    "ref",
    [
        "John 3:16",
        "Psalm 68:6",
        "Psalms 68:6",
        "1 Samuel 30:6-13",
        "Revelation 22:21",
        "Jude 1:25",
        "Matthew 1:1",
        "Psalm 119:176",
    ],
)
def test_canonical_refs_validate(ref):
    assert ref_issues(ref) == []
    assert is_valid_ref(ref)


@pytest.mark.parametrize(
    "ref",
    [
        "Matthew 29:1",  # chapter beyond book bounds
        "Psalm 68:999",  # verse beyond sanity cap
        "John 22:21",  # John has 21 chapters
        "Galatians 7:2",  # Galatians has 6 chapters
        "Jude 2:1",  # Jude is single-chapter
        "John 3:20-16",  # inverted range
        "Revelation 22:200",  # verse beyond sanity cap
    ],
)
def test_out_of_bounds_refs_flagged(ref):
    assert ref_issues(ref) != []
    assert not is_valid_ref(ref)


def test_unparseable_refs_flagged_not_silently_accepted():
    assert ref_issues("") != []
    assert ref_issues("not a reference") != []
    assert ref_issues("Blink 1:1") != []


def test_gloss_artifact_detected():
    text = "God sets the solitary [lonely] in families (Psalm 68:6 NKJV)."
    assert find_gloss_artifacts(text) == ["[lonely]"]


def test_citation_markers_are_not_gloss_artifacts():
    assert find_gloss_artifacts("[Doc: Lonely Presence, Chunk 0]") == []
    assert find_gloss_artifacts("clean prose without brackets") == []


def test_runtime_selection_drops_invalid_labelled_refs():
    row = {
        "title": "qa-mixed",
        "chunk_index": 0,
        "content": (
            'As Psalm 68:999 declares, "trust in the Lord." Also Jeremiah '
            '29:12 says, "You will seek me and find me."'
        ),
    }
    cands = find_scripture_candidates([row])
    refs = {c["ref"] for c in cands}
    assert "Psalm 68:999" not in refs
    assert "Jeremiah 29:12" in refs


def test_iter_labelled_references_is_unfiltered_for_qa():
    content = 'Broken label Psalm 68:999 and valid John 3:16 both appear here.'
    enumerated = {ref for _match, ref in iter_labelled_references(content)}
    assert enumerated == {"Psalm 68:999", "John 3:16"}


def test_embedded_citation_detected():
    text = 'God sets the solitary in families (Psalm 68:5 NKJV).'
    assert find_embedded_citations(text) == ["(Psalm 68:5 NKJV)"]


def test_embedded_citation_with_range_detected():
    text = 'See (John 3:16-18) for more.'
    assert find_embedded_citations(text) == ["(John 3:16-18)"]


def test_no_embedded_citation_in_plain_text():
    assert find_embedded_citations("No citations here at all.") == []


def test_watchlist_flags_psalm_68_mislabelling():
    text = 'God sets the solitary in families (Psalm 68:5 NKJV).'
    warnings = check_verse_text_watchlist("Psalm 68:5", text)
    assert len(warnings) == 1
    assert "Psalm 68:6" in warnings[0]
    assert "not Psalm 68:5" in warnings[0]


def test_watchlist_does_not_flag_correct_ref():
    text = 'A father of the fatherless, a defender of widows, is God in His holy habitation.'
    assert check_verse_text_watchlist("Psalm 68:5", text) == []
    assert check_verse_text_watchlist("Psalm 68:6", text) == []


def test_audit_scripture_chunk_reports_all_findings():
    text = (
        'God sets the solitary [lonely] in families (Psalm 68:5 NKJV). '
        'Broken: Matthew 29:1.'
    )
    findings = audit_scripture_chunk(text)
    assert any("Psalm 68:999" not in f and "Matthew 29:1" in f for f in findings)
    assert any("[lonely]" in f for f in findings)
    assert any("(Psalm 68:5 NKJV)" in f for f in findings)
    assert any("Psalm 68:6" in f for f in findings)
