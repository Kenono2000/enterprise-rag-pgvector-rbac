"""
app/rag/scripture.py
--------------------
Deterministic Bible-scripture selection for grounded advisory answers.

The Christian-audience mandate to quote a Scripture verse in every response is a
soft prompt instruction that models occasionally miss. This module closes the gap
deterministically: it scans the *retrieved, authorized* chunks for explicit
scripture references (e.g. "John 3:16", "Jeremiah 29:12-13, NIV"), extracts the
verse wording around each reference (nearest quoted passage, else the containing
sentence), ranks candidates against the user's question, and renders the winner
as a must-quote directive for the prompt tail.

Grounding is preserved by construction: only verses that already appear in the
authorized context can ever be selected — nothing is drawn from model memory.
When no reference is detected the module yields nothing and the soft
audience-prompt rule remains the fallback.

Pure, offline, deterministic; no network or LLM calls.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional, Tuple

from quality_gate.rag_guardrails import extract_keywords

from app.rag.scripture_qa import ref_issues

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Scripture reference detection
# ---------------------------------------------------------------------------

_BOOKS: List[str] = [
    "Genesis", "Exodus", "Leviticus", "Numbers", "Deuteronomy", "Joshua", "Judges",
    "Ruth", "1 Samuel", "2 Samuel", "1 Kings", "2 Kings", "1 Chronicles",
    "2 Chronicles", "Ezra", "Nehemiah", "Esther", "Job", "Psalms", "Psalm",
    "Proverbs", "Ecclesiastes", "Song of Solomon", "Isaiah", "Jeremiah",
    "Lamentations", "Ezekiel", "Daniel", "Hosea", "Joel", "Amos", "Obadiah",
    "Jonah", "Micah", "Nahum", "Habakkuk", "Zephaniah", "Haggai", "Zechariah",
    "Malachi", "Matthew", "Mark", "Luke", "John", "Acts", "Romans",
    "1 Corinthians", "2 Corinthians", "Galatians", "Ephesians", "Philippians",
    "Colossians", "1 Thessalonians", "2 Thessalonians", "1 Timothy", "2 Timothy",
    "Titus", "Philemon", "Hebrews", "James", "1 Peter", "2 Peter", "1 John",
    "2 John", "3 John", "Jude", "Revelation",
]
_CANONICAL_BOOKS: Dict[str, str] = {b.lower(): b for b in _BOOKS}
# Longest-first alternation so "1 John" wins over "John" at the same position.
_BOOK_ALT = "|".join(re.escape(b) for b in sorted(_BOOKS, key=len, reverse=True))

# "Book Chapter:Verse" with optional verse range and optional trailing period
# after the book name (e.g. "Gen. 3:8" is not covered; full names only).
_VERSE_REF_RE = re.compile(
    r"\b(" + _BOOK_ALT + r")\.?\s+(\d{1,3}):(\d{1,3})(?:\s*[-\u2013\u2014]\s*(\d{1,3}))?",
    re.IGNORECASE,
)

# Double-quoted spans (curly and straight) that may carry the verse wording.
_QUOTED_RES = (
    re.compile(r"\u201c([^\u201c\u201d\n]{15,700})\u201d"),
    re.compile(r'"([^"\n]{15,700})"'),
)

_QUOTE_PROXIMITY_CHARS = 80

# Focused pastoral excerpts: long passages can bury a mercy/grace promise under
# shame-heavy language (e.g. Ephesians 2:1-5 opens with "dead in transgressions",
# "disobedient", and "deserving of wrath"). For distress/guilt queries we keep
# the mandatory quotation short and focused while preserving verbatim wording.
MAX_FOCUSED_VERSE_WORDS = 45
_MERCY_FOCUS_RE = re.compile(
    r"\b(?:mercy|mercies|grace|gracious|love|loved|loving|compassion|compassions|"
    r"forgive|forgiveness|forgiven|cleanse|restore|restoration|heal|healing|hope|"
    r"alive|saved|salvation|peace|comfort|comforts|kindness|faithful|"
    r"not despise|contrite|broken spirit)\b",
    re.IGNORECASE,
)
_HARSH_PASTORAL_RE = re.compile(
    r"\b(?:wrath|disobedient|disobedience|deserving|condemn|condemned|"
    r"condemnation|punish|punished|punishment|eternal fire|children of wrath)\b",
    re.IGNORECASE,
)


def _looks_like_distress(question: str) -> bool:
    """Best-effort distress check without importing the governance layer."""
    if not question:
        return False
    try:
        from app.services.governance_guard import detect_distress_level

        return bool(detect_distress_level(question))
    except Exception:  # noqa: BLE001 - selection must never fail on this hint
        return bool(_THEME_EXPANSIONS[0][0].search(question))


def _best_verbatim_window(
    sentence: str, question: str, max_words: int = MAX_FOCUSED_VERSE_WORDS
) -> str:
    """Return a verbatim contiguous word window of at most ``max_words``."""
    words = sentence.split()
    if len(words) <= max_words:
        return sentence
    q_tokens = _token_set(question)
    q_expanded = _expand_query_tokens(question)
    distress = _looks_like_distress(question)

    def _word_weight(word: str) -> int:
        toks = _token_set(word)
        weight = 0
        if toks & q_tokens:
            weight += 2
        if toks & q_expanded:
            weight += 1
        if distress:
            weight += 2 * len(_MERCY_FOCUS_RE.findall(word))
            weight -= 3 * len(_HARSH_PASTORAL_RE.findall(word))
        return weight

    weights = [_word_weight(w) for w in words]
    best_start = 0
    best_total: int | None = None
    for start in range(0, len(words) - max_words + 1):
        total = sum(weights[start : start + max_words])
        if best_total is None or total > best_total:
            best_total, best_start = total, start
    excerpt = " ".join(words[best_start : best_start + max_words]).strip()
    return excerpt.strip(",;: ")


def focus_scripture_text(
    text: str, question: str = "", ref: Optional[str] = None
) -> str:
    """Shorten a long verse quotation to a focused, verbatim excerpt.

    The return value is always an exact word-for-word slice of ``text`` (modulo
    collapsed whitespace), so quotation-grounding checks remain satisfied. Short
    passages (<= MAX_FOCUSED_VERSE_WORDS) are returned unchanged. Long passages
    are reduced to the sentence that best fits the question/theme; for
    distress/guilt queries the mercy/grace sentence is preferred and shame-heavy
    sentences are avoided.
    """
    tidy = _tidy(text)
    if not tidy or len(tidy.split()) <= MAX_FOCUSED_VERSE_WORDS:
        return tidy

    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", tidy) if s.strip()]
    if len(sentences) > 1:
        q_tokens = _token_set(question)
        q_expanded = _expand_query_tokens(question)
        distress = _looks_like_distress(question)

        def _sentence_score(idx_sentence: Tuple[int, str]) -> Tuple[int, int, int]:
            idx, sentence = idx_sentence
            toks = _token_set(sentence)
            score = len(q_tokens & toks) * 2 + len(q_expanded & toks)
            if distress:
                score += 2 * len(_MERCY_FOCUS_RE.findall(sentence))
                score -= 3 * len(_HARSH_PASTORAL_RE.findall(sentence))
            word_count = len(sentence.split())
            # Prefer sentences that fit the cap, then later (often resolution)
            # sentences over earlier problem-focused ones.
            fits = 1 if word_count <= MAX_FOCUSED_VERSE_WORDS else 0
            return score, fits, idx

        chosen = max(enumerate(sentences), key=_sentence_score)[1]
        if len(chosen.split()) <= MAX_FOCUSED_VERSE_WORDS:
            return chosen
        return _best_verbatim_window(chosen, question)
    return _best_verbatim_window(tidy, question)


def _tidy(text: str) -> str:
    return " ".join((text or "").split())


def _canonical_ref(book: str, chapter: str, verse: str, verse_end: Optional[str]) -> str:
    canon = _CANONICAL_BOOKS.get(book.lower(), book.title())
    ref = f"{canon} {chapter}:{verse}"
    if verse_end:
        ref += f"-{verse_end}"
    return ref


def _sentence_bounds(content: str, start: int, end: int) -> Tuple[int, int]:
    """Expand a reference span to its enclosing sentence (terminator-delimited)."""
    last_term = -1
    for term in (".", "!", "?"):
        last_term = max(last_term, content.rfind(term, 0, start))
    seg_start = last_term + 1
    lead = re.search(r"\S", content[seg_start:])
    if lead:
        seg_start += lead.start()
    trail = re.search(r"[.!?](?=\s|$)", content[end:])
    seg_end = end + trail.end() if trail else min(len(content), end + 200)
    return seg_start, seg_end


def _nearest_quoted(content: str, start: int, end: int) -> Optional[str]:
    """Inner text of the double-quoted passage closest to the reference span."""
    best_text: Optional[str] = None
    best_dist: Optional[int] = None
    for pat in _QUOTED_RES:
        for m in pat.finditer(content):
            span_start, span_end = m.start(), m.end()
            if span_start <= end and start <= span_end:
                dist = 0  # reference sits inside the quoted passage
            else:
                dist = min(abs(span_start - end), abs(start - span_end))
            if best_dist is None or dist < best_dist:
                best_dist, best_text = dist, m.group(1).strip()
    if best_text is not None and best_dist is not None and best_dist <= _QUOTE_PROXIMITY_CHARS:
        return best_text
    return None


def _analyze_reference(content: str, start: int, end: int) -> Tuple[str, str]:
    """Return ``(verse_text, context)`` for one reference occurrence."""
    quoted = _nearest_quoted(content, start, end)
    seg_start, seg_end = _sentence_bounds(content, start, end)
    context = content[seg_start:seg_end].strip()
    if quoted:
        return _tidy(quoted), _tidy(context)
    text = context
    if len(text) < 25:
        # Very short sentence: extend toward the next terminator for usable verse text.
        nxt = re.search(r"[.!?](?=\s|$)", content[seg_end:])
        extra_end = seg_end + nxt.end() if nxt else min(len(content), seg_end + 160)
        text = content[seg_start:extra_end].strip()
    if not text:
        lo = max(0, start - 160)
        text = content[lo : min(len(content), end + 240)]
    return _tidy(text), _tidy(context)


def find_scripture_candidates(chunks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Detect verse candidates across retrieved chunks (list order = retrieval rank).

    Each candidate carries: ``ref`` (normalized "Book Chapter:Verse[-End]"),
    ``text`` (verse wording for verbatim injection), ``context`` (enclosing
    sentence, used for relevance scoring), ``doc_title``, ``chunk_index`` and
    ``source_rank``.
    """
    out: List[Dict[str, Any]] = []
    seen = set()
    for rank, chunk in enumerate(chunks or []):
        if not isinstance(chunk, dict):
            continue
        content = str(chunk.get("content") or chunk.get("text") or "")
        if not content:
            continue
        title = str(chunk.get("title") or "Document")
        try:
            chunk_index = int(chunk.get("chunk_index") or 0)
        except (TypeError, ValueError):
            chunk_index = 0
        for m in _VERSE_REF_RE.finditer(content):
            ref = _canonical_ref(m.group(1), m.group(2), m.group(3), m.group(4))
            issues = ref_issues(ref)
            if issues:
                # Malformed source labels must not propagate into answers: drop
                # the candidate (the soft audience-prompt rule remains fallback).
                logger.debug(
                    "Skipping scripture candidate with invalid reference %r: %s",
                    ref,
                    "; ".join(issues),
                )
                continue
            text, context = _analyze_reference(content, m.start(), m.end())
            if len(text) < 15:
                continue  # fragment / label-only noise
            key = (ref.lower(), text[:48].lower())
            if key in seen:
                continue
            seen.add(key)
            out.append(
                {
                    "ref": ref,
                    "text": text,
                    "full_text": text,
                    "context": context,
                    "doc_title": title,
                    "chunk_index": chunk_index,
                    "source_rank": rank,
                }
            )
    return out


def iter_labelled_references(content: str) -> List[Tuple["re.Match", str]]:
    """Yield ``(match, normalized_ref)`` for every labelled reference occurrence.

    Unfiltered companion to :func:`find_scripture_candidates` intended for
    corpus-QA tooling: structurally invalid labels are included so they can be
    reported for human review instead of silently disappearing.
    """
    for m in _VERSE_REF_RE.finditer(content or ""):
        yield m, _canonical_ref(m.group(1), m.group(2), m.group(3), m.group(4))


def _token_set(text: str) -> set:
    """Normalized keyword set; splits glued delimiter forms like slug 'lonely-presence'."""
    try:
        raw = extract_keywords(text or "")
    except Exception:  # noqa: BLE001 - tokenizer must never break selection
        raw = re.findall(r"[A-Za-z0-9_.\-]{3,}", text or "")
    tokens = set()
    for item in raw:
        for part in re.split(r"[-_.]+", item.lower()):
            if len(part) >= 3:
                tokens.add(part)
    return tokens


# Pastoral theme expansion: people describe guilt, ruin, and distress in everyday
# words ("mistakes", "ruined", "messed up") that scripture verses rarely use
# verbatim. Expanding the query into the vocabulary of restoration/mercy
# passages lets selection prefer a genuinely relevant verse instead of falling
# back to retrieval order (which can surface an unrelated passage).
_THEME_EXPANSIONS: Tuple[Tuple[re.Pattern, frozenset], ...] = (
    (
        re.compile(
            r"\b(?:mistakes?|wrong(?:s|doing)?|guilt(?:y)?|fail(?:ed|ure|ures)?|"
            r"regret|repent(?:ance)?|ashamed|shame|ruin(?:ed)?|wrecked|destroyed|"
            r"messed up|unworthy|sin(?:s|ned)?|broken)\b",
            re.IGNORECASE,
        ),
        frozenset(
            {
                "forgive", "forgiveness", "forgiven", "confess", "confession",
                "mercy", "mercies", "grace", "compassion", "compassions",
                "cleanse", "clean", "restore", "restoration", "repent",
                "repentance", "sin", "sins", "transgressions", "iniquity",
                "faithful", "new", "morning", "hope", "heal", "healing",
                "contrite", "broken", "spirit", "sacrifice", "sacrifices",
                "despise", "despised", "condemn", "condemnation", "condemned",
                "remove", "blot", "wash",
            }
        ),
    ),
    (
        re.compile(
            r"\b(?:lonely|alone|abandoned|isolated|rejected|left out)\b",
            re.IGNORECASE,
        ),
        frozenset(
            {
                "solitary", "fatherless", "near", "comfort", "comforts",
                "never", "leave", "forsake", "help", "uphold", "cares",
            }
        ),
    ),
    (
        re.compile(
            r"\b(?:afraid|fear(?:ful)?|anxious|anxiety|worried|worry|panic)\b",
            re.IGNORECASE,
        ),
        frozenset(
            {
                "fear", "afraid", "peace", "anxious", "cast", "care", "cares",
                "trust", "strength", "refuge", "help", "heart",
            }
        ),
    ),
    (
        re.compile(
            r"\b(?:grief|grieving|mourn(?:ing)?|sad|sorrow|heartbroken|"
            r"died|death|loss|lost)\b",
            re.IGNORECASE,
        ),
        frozenset(
            {
                "comfort", "comforts", "mourn", "weep", "weeping", "sorrow",
                "sorrows", "brokenhearted", "heal", "heals", "near", "tears",
                "restore",
            }
        ),
    ),
    (
        re.compile(
            r"\b(?:hopeless|despair(?:ing)?|give up|worthless|empty)\b",
            re.IGNORECASE,
        ),
        frozenset(
            {
                "hope", "hopes", "despair", "courage", "strength", "weary",
                "faint", "renew", "wait", "trust", "help",
            }
        ),
    ),
)


def _expand_query_tokens(question: str) -> set:
    """Map emotional/pastoral language in the query to scripture theme tokens."""
    text = question or ""
    expanded = set()
    for pattern, terms in _THEME_EXPANSIONS:
        if pattern.search(text):
            expanded.update(terms)
    return expanded


def select_most_relevant_verse(
    chunks: List[Dict[str, Any]], question: str
) -> Optional[Dict[str, Any]]:
    """Pick the candidate whose verse+context best matches the question.

    Direct keyword overlap is weighted twice as heavily as expanded pastoral
    theme terms. When the question has meaningful tokens but no candidate
    matches either directly or thematically, return ``None`` rather than forcing
    an unrelated verse onto the person.
    """
    candidates = find_scripture_candidates(chunks)
    if not candidates:
        return None
    q_tokens = _token_set(question)
    q_expanded = _expand_query_tokens(question)
    distress = _looks_like_distress(question)

    focused_candidates: List[Dict[str, Any]] = []
    for cand in candidates:
        full_text = cand.get("full_text") or cand["text"]
        focused = focus_scripture_text(full_text, question, cand.get("ref"))
        enriched = dict(cand)
        enriched["full_text"] = full_text
        enriched["text"] = focused
        enriched["excerpted"] = focused != _tidy(full_text)
        focused_candidates.append(enriched)

    def _score(cand: Dict[str, Any]) -> int:
        cand_tokens = _token_set(
            f"{cand['text']} {cand.get('context', '')} {cand['doc_title']}"
        )
        direct = len(q_tokens & cand_tokens)
        thematic = len(q_expanded & cand_tokens)
        score = direct * 2 + thematic
        if distress:
            score -= 2 * len(_HARSH_PASTORAL_RE.findall(cand["text"]))
            if len(cand["text"].split()) > MAX_FOCUSED_VERSE_WORDS:
                score -= 2
        return score

    scored = [(cand, _score(cand)) for cand in focused_candidates]
    best_cand, best_score = min(
        scored, key=lambda item: (-item[1], item[0]["source_rank"])
    )
    if q_tokens and best_score == 0:
        return None
    return best_cand


# Citation labels that source documents sometimes tack onto quoted verse text,
# e.g. "...families (Psalm 68:5 NKJV).". The trailing "(Book N:N)" parenthetical
# is rendered again by the directive ("... — Psalm 68:5"), doubling the reference.
# Strip it at directive render time; the verse wording itself stays verbatim.
_EMBEDDED_LABEL_RE = re.compile(
    r"\s*\(\s*[A-Za-z0-9 .]*?\s*\d{1,3}:\d{1,3}(?:-\d{1,3})?[^)]*\)\s*\.?\s*$",
    re.IGNORECASE,
)
# A trailing "— Book N:N" citation suffix the source may have appended.
_TRAILING_CITE_RE = re.compile(
    r"\s*—\s*[A-Za-z0-9 .]+\s*\d{1,3}:\d{1,3}(?:-\d{1,3})?\s*\.?\s*$",
    re.IGNORECASE,
)


def _strip_embedded_scripture_label(text: str) -> str:
    """Remove a citation label the source chunk already tacked onto verse text.

    The verse wording itself is preserved verbatim; only the duplicated
    reference label is removed so the mandatory-quote directive cannot render
    a doubled reference. Logs when stripping occurs so operators can see
    source chunks that carry embedded citation labels.
    """
    cleaned = _EMBEDDED_LABEL_RE.sub("", text).strip()
    cleaned = _TRAILING_CITE_RE.sub("", cleaned).strip()
    if cleaned != text.strip():
        logger.warning(
            "Stripped embedded scripture citation label from verse text: %r -> %r",
            text,
            cleaned,
        )
    return cleaned


def build_scripture_directive(chunks: List[Dict[str, Any]], question: str) -> str:
    """Render the mandatory-quote directive for the best in-context verse, or ''.

    Empty string means "no labelled scripture detected" — callers fall back to the
    soft audience-prompt rule (and, ultimately, to no verse rather than a
    fabricated one).
    """
    best = select_most_relevant_verse(chunks, question)
    if not best:
        return ""
    text = _strip_embedded_scripture_label(best["text"])
    citation = f"Doc: {best['doc_title']}, Chunk {best['chunk_index']}"
    excerpt_rule = ""
    if best.get("excerpted"):
        excerpt_rule = (
            "This is a focused, mercy/grace-focused excerpt of the passage, not the full "
            "verse range: quote ONLY this excerpt verbatim (do not expand it to the longer "
            "passage or add surrounding wrath/judgment lines) and name the reference exactly "
            f"as shown ({best['ref']}).\n"
        )
    return (
        "Most Relevant Scripture (mandatory): quote this verse verbatim in your reply, "
        "name its reference exactly as shown, and place the inline citation "
        f"[{citation}] at the end of the sentence carrying the quotation "
        "(immediately after the closing quotation mark, before any '— Book N:N').\n"
        + excerpt_rule
        + "If the quoted text already names the reference inline, do not repeat it.\n"
        "Every other substantive claim drawn from the authorized context must also end "
        "with its own [Doc: <Title>, Chunk <Index>] citation; do not present ungrounded "
        "encouragement, application, or doctrinal claims as if they came from the context.\n"
        f"\"{text}\" — {best['ref']} [{citation}]\n\n"
    )


# Audiences that receive the deterministic scripture guarantee. Mirrors the
# Streamlit chat wiring (streamlit_app.py) so API and UI behave identically.
_FAITH_AUDIENCES = frozenset({"christian"})


def build_faith_scripture_tail(
    chunks: List[Dict[str, Any]],
    question: str,
    audience_type: Optional[str],
) -> str:
    """Faith-audience-gated scripture tail directive for non-UI callers (API routers).

    Returns the mandatory-quote directive only when ``audience_type`` resolves to a
    faith audience; otherwise '' (the soft audience-prompt rule remains the sole
    mechanism). Any selection failure fails open to '' rather than breaking the
    query path — same contract as the Streamlit wiring.
    """
    if (audience_type or "").strip().lower() not in _FAITH_AUDIENCES:
        return ""
    try:
        return build_scripture_directive(chunks, question)
    except Exception as exc:  # noqa: BLE001 - must never break generation
        logger.warning("Scripture directive skipped: %s", exc)
        return ""
