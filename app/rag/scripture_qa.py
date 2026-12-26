"""
app/rag/scripture_qa.py
-----------------------
Deterministic corpus-QA utilities for labelled Bible references.

Two independent checks, both pure/offline:

1. Canonical bounds validation (``ref_issues`` / ``is_valid_ref``): parses a
   "Book Chapter:Verse[-End]" reference and rejects structurally impossible
   labels — unknown books, chapters beyond a book's canonical count, verse
   numbers beyond the longest chapter in the canon (Psalm 119 = 176 verses),
   and inverted verse ranges. This catches malformed labels such as
   "Psalm 68:999" or "Matthew 29:1" before they can be propagated into answers.
   Limitation (documented, by design): it cannot detect *misattribution*
   between two valid adjacent verses (e.g. wording of Psalm 68:6 labelled
   ":5") — that requires translation-text comparison against a licensed
   source and is handled at corpus level via scripts/qc_scripture_labels.py
   reporting plus human review, never silent rewriting.

2. Translation-gloss artifact detection (``find_gloss_artifacts``): finds
   bracketed single-word glosses such as "[lonely]" inside "solitary [lonely]".
   These source-document artifacts leak verbatim into quoted scripture when
   models obey the word-for-word quoting rule; they are reported for corpus
   cleanup rather than mutated at runtime (verbatim fidelity wins).
"""

from __future__ import annotations

import re
from typing import Dict, List

# Canonical chapter counts (Protestant canon). Keys are lower-cased book names
# matching the normalization used by app.rag.scripture. "Psalm"/"Psalms" both
# map to 150 to accept either rendering found in source documents.
_BOOK_MAX_CHAPTERS: dict[str, int] = {
    "genesis": 50, "exodus": 40, "leviticus": 27, "numbers": 36,
    "deuteronomy": 34, "joshua": 24, "judges": 21, "ruth": 4,
    "1 samuel": 31, "2 samuel": 24, "1 kings": 22, "2 kings": 25,
    "1 chronicles": 29, "2 chronicles": 36, "ezra": 10, "nehemiah": 13,
    "esther": 10, "job": 42, "psalm": 150, "psalms": 150, "proverbs": 31,
    "ecclesiastes": 12, "song of solomon": 8, "isaiah": 66, "jeremiah": 52,
    "lamentations": 5, "ezekiel": 48, "daniel": 12, "hosea": 14, "joel": 3,
    "amos": 9, "obadiah": 1, "jonah": 4, "micah": 7, "nahum": 3,
    "habakkuk": 3, "zephaniah": 3, "haggai": 2, "zechariah": 14, "malachi": 4,
    "matthew": 28, "mark": 16, "luke": 24, "john": 21, "acts": 28,
    "romans": 16, "1 corinthians": 16, "2 corinthians": 13, "galatians": 6,
    "ephesians": 6, "philippians": 4, "colossians": 4, "1 thessalonians": 5,
    "2 thessalonians": 3, "1 timothy": 6, "2 timothy": 4, "titus": 3,
    "philemon": 1, "hebrews": 13, "james": 5, "1 peter": 5, "2 peter": 3,
    "1 john": 5, "2 john": 1, "3 john": 1, "jude": 1, "revelation": 22,
}

# Longest chapter anywhere in the canon: Psalm 119 (176 verses). Any single
# verse number above this is structurally impossible.
MAX_VERSES_PER_CHAPTER_SANITY = 176

_REF_RE = re.compile(
    r"(?P<book>[A-Za-z0-9][A-Za-z0-9 .]*?)\s+"
    r"(?P<chapter>\d{1,3}):(?P<verse>\d{1,3})"
    r"(?:\s*[-\u2013\u2014]\s*(?P<verse_end>\d{1,3}))?"
)

# Bracketed single-word gloss artifacts, e.g. "solitary [lonely]". Deliberately
# narrow: citation markers like "[Doc: Title, Chunk 0]" contain spaces/colons
# and therefore never match.
_GLOSS_RE = re.compile(r"\[[A-Za-z][A-Za-z'\-]{1,24}\]")


def ref_issues(ref: str) -> List[str]:
    """Return human-readable structural problems with a scripture reference.

    Empty list means the reference is within canonical bounds. Unparseable
    strings are reported rather than silently accepted.
    """
    raw = (ref or "").strip()
    if not raw:
        return ["Empty scripture reference."]
    m = _REF_RE.match(raw)
    if not m:
        return [f"Unparseable scripture reference: {raw!r}."]
    book_key = " ".join(m.group("book").lower().split())
    max_chapters = _BOOK_MAX_CHAPTERS.get(book_key)
    issues: List[str] = []
    if max_chapters is None:
        issues.append(f"Unknown book '{m.group('book')}' in reference {raw!r}.")
    chapter = int(m.group("chapter"))
    verse = int(m.group("verse"))
    verse_end = int(m.group("verse_end")) if m.group("verse_end") else None
    if chapter < 1 or (max_chapters is not None and chapter > max_chapters):
        issues.append(
            f"Chapter {chapter} out of bounds for {m.group('book')} "
            f"(canonical maximum {max_chapters})."
        )
    if verse < 1 or verse > MAX_VERSES_PER_CHAPTER_SANITY:
        issues.append(
            f"Verse {verse} exceeds canonical sanity cap "
            f"({MAX_VERSES_PER_CHAPTER_SANITY}, Psalm 119)."
        )
    if verse_end is not None:
        if verse_end < 1 or verse_end > MAX_VERSES_PER_CHAPTER_SANITY:
            issues.append(f"Range end verse {verse_end} exceeds canonical bounds.")
        elif verse_end < verse:
            issues.append(
                f"Inverted verse range {verse}-{verse_end} in reference {raw!r}."
            )
    return issues


def is_valid_ref(ref: str) -> bool:
    """Convenience predicate: True when ``ref_issues`` reports no problems."""
    return not ref_issues(ref)


def find_gloss_artifacts(text: str) -> List[str]:
    """Return bracketed translation-gloss artifacts found in ``text``."""
    return [m.group(0) for m in _GLOSS_RE.finditer(text or "")]


# ---------------------------------------------------------------------------
# Embedded-citation detection
# ---------------------------------------------------------------------------
# Source documents sometimes tack a verse citation onto quoted verse text,
# e.g. "...families (Psalm 68:5 NKJV).". When the labeled reference and the
# embedded citation disagree (or the text is actually a different verse), the
# directive will render a misattributed verse. These are strong signals of
# manual mislabeling and are reported for human review.
_EMBEDDED_CITATION_RE = re.compile(
    r"\(\s*(?P<book>[A-Za-z0-9 .]*?)\s*(?P<chapter>\d{1,3}):(?P<verse>\d{1,3})"
    r"(?:\s*[-\u2013\u2014]\s*(?P<verse_end>\d{1,3}))?\s*(?:[A-Za-z .]*)?\s*\)"
)


def find_embedded_citations(text: str) -> List[str]:
    """Return parenthetical verse citations found inside ``text``."""
    return [m.group(0) for m in _EMBEDDED_CITATION_RE.finditer(text or "")]


# ---------------------------------------------------------------------------
# Known misattribution watchlist
# ---------------------------------------------------------------------------
# Verified against the NKJV: Psalm 68:5 is "A father of the fatherless..."
# while "God sets the solitary in families" is Psalm 68:6. This watchlist
# flags chunks where a reference label is attached to text that matches a
# different, well-known verse. Extend as more mislabelings are confirmed.
_VERSE_TEXT_WATCHLIST: List[Dict[str, str]] = [
    {
        "label": "Psalm 68:5",
        "text_contains": "God sets the solitary in families",
        "correct_ref": "Psalm 68:6",
        "note": "'God sets the solitary in families' is Psalm 68:6, not Psalm 68:5.",
    },
]


def check_verse_text_watchlist(ref: str, text: str) -> List[str]:
    """Return watchlist warnings for known reference/text mismatches."""
    findings: List[str] = []
    for entry in _VERSE_TEXT_WATCHLIST:
        ref_match = ref.lower() == entry["label"].lower()
        # Strip bracketed gloss artifacts before matching so "[lonely]" between
        # "solitary" and "in families" doesn't break the watchlist check.
        normalized_text = re.sub(r"\s+", " ", _GLOSS_RE.sub(" ", text or ""))
        text_match = entry["text_contains"].lower() in normalized_text.lower()
        if ref_match and text_match:
            findings.append(
                f"Possible misattribution: reference '{ref}' attached to text matching "
                f"{entry['correct_ref']}. {entry['note']}"
            )
    return findings


def audit_scripture_chunk(content: str) -> List[str]:
    """Combined read-only audit of a single chunk's scripture references.

    Reports: invalid references, bracketed gloss artifacts, embedded citations,
    and known watchlist mismatches. Never modifies content.
    """
    findings: List[str] = []
    from app.rag.scripture import iter_labelled_references  # lazy: avoids circular import

    for _match, ref in iter_labelled_references(content or ""):
        issues = ref_issues(ref)
        for issue in issues:
            findings.append(f"[{ref}] {issue}")
        findings.extend(check_verse_text_watchlist(ref, content))
    for artifact in find_gloss_artifacts(content or ""):
        findings.append(f"[gloss] {artifact}")
    for citation in find_embedded_citations(content or ""):
        findings.append(f"[embedded citation] {citation}")
    return findings
