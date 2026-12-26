"""
app/rag/answer_improver.py
---------------------------
Deterministic post-processing pipeline that raises RAG answers to the 4.0+
quality bar by applying every governance check we've built:

  1. Plumbing-language scrubbing ("the context shows ...")
  2. Verbatim quotation enforcement — non-verbatim quoted spans lose their
     quotation marks (paraphrases must not masquerade as quotes)
  3. Inline-citation injection — verbatim quotes get [Doc: <Title>, Chunk N]
     appended; answers with zero citations overall get a citation deficit flag
  4. Closing-quote repair — unterminated double quotes are closed
  5. Distress care-note routing (appended before the closing sentence)

Non-deterministic fixes (rewriting a paraphrase into verbatim scripture,
inventing citations where none exist) are reported as `needs_regeneration`
so the caller can route to the model again.

All steps are pure functions over strings + chunk dicts; no LLM calls.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from app.services.governance_guard import (
    _place_before_closing,
    check_quoted_spans_verbatim,
    detect_distress_level,
    detect_plumbing_language,
    find_quoted_spans,
    scrub_plumbing_language,
)

_CURLY_OPEN = "\u201c"
_CURLY_CLOSE = "\u201d"


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------


@dataclass
class ImproveResult:
    """Outcome of deterministic answer improvement."""

    original: str
    improved: str
    score_before: float
    score_after: float
    changes: List[str] = field(default_factory=list)
    needs_regeneration: List[str] = field(default_factory=list)
    citations_added: int = 0
    quotes_demoted: int = 0
    plumbing_scrubbed: int = 0
    care_note_appended: bool = False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _find_chunk_for_span(
    span: str, chunks: List[Dict[str, Any]]
) -> Optional[Tuple[str, int]]:
    """Return (title, chunk_index) of the chunk containing ``span`` verbatim."""
    span_norm = " ".join(span.split()).lower().strip(_CURLY_OPEN + _CURLY_CLOSE + '".;:!?')
    for c in chunks or []:
        content = str(c.get("content") or c.get("text") or "")
        content_norm = (
            " ".join(content.split()).lower().strip(_CURLY_OPEN + _CURLY_CLOSE + '".;:!?')
        )
        if span_norm and span_norm in content_norm:
            return (
                str(c.get("title") or c.get("document_id") or "Document"),
                int(c.get("chunk_index") or 0),
            )
    return None


def _has_any_citation(answer: str) -> bool:
    return bool(re.search(r"\[Doc:\s*[^,\]]+,\s*Chunk\s*\d+\]", answer))


def _close_unterminated_quotes(text: str) -> Tuple[str, bool]:
    """Close double quotes that were opened but never closed.

    Straight double quotes toggle open/close; curly quotes are explicit
    openers/closers. Returns (fixed, changed).
    """
    if not text:
        return text, False
    out: List[str] = []
    balance = 0  # >0 means we're inside an open quote
    for ch in text:
        if ch == _CURLY_OPEN:
            balance += 1
            out.append(ch)
        elif ch == _CURLY_CLOSE:
            if balance > 0:
                balance -= 1
            out.append(ch)
        elif ch == '"':
            if balance > 0:
                balance -= 1  # this " closes
            else:
                balance += 1  # this " opens
            out.append(ch)
        else:
            out.append(ch)
    changed = balance > 0
    if changed:
        out.append('"')  # close with straight quote as a safe default
    return "".join(out), changed


def _unterminated_quote_count(text: str) -> int:
    if not text:
        return 0
    balance = 0
    for ch in text:
        if ch == _CURLY_OPEN:
            balance += 1
        elif ch == _CURLY_CLOSE:
            balance = max(0, balance - 1)
        elif ch == '"':
            if balance > 0:
                balance -= 1  # this " closes
            else:
                balance += 1  # this " opens
    return balance


def _score(answer: str, chunks: List[Dict[str, Any]]) -> float:
    """Heuristic 0..1 score for the answer's governance quality.

    Components (equal weight):
      * no plumbing language
      * no non-verbatim quoted spans
      * at least one inline citation (if context exists)
      * no unterminated quotes
    """
    score = 1.0
    plumbing = bool(detect_plumbing_language(answer))
    quotes = bool(check_quoted_spans_verbatim(answer, chunks))
    cites = _has_any_citation(answer)
    unterminated = _unterminated_quote_count(answer) > 0

    if plumbing:
        score -= 0.25
    if quotes:
        score -= 0.25
    if chunks and not cites:
        score -= 0.25
    if unterminated:
        score -= 0.15
    return round(max(0.0, min(1.0, score)), 3)


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

def improve_answer(
    answer: str,
    chunks: List[Dict[str, Any]],
    prompt: str = "",
) -> ImproveResult:
    """Apply deterministic fixes to raise the answer's governance score.

    Order matters: scrub → demote non-verbatim quotes → close quotes → inject
    citations → append care note. Each step records what it changed.
    """
    original = answer
    text = answer or ""
    changes: List[str] = []
    citations_added = 0
    quotes_demoted = 0
    care_note_appended = False

    # --- Step 1: scrub plumbing language --------------------------------
    leak_hits = detect_plumbing_language(text)
    if leak_hits:
        text = scrub_plumbing_language(text)
        changes.append(f"Scrubbed {len(leak_hits)} retrieval-plumbing phrase(s)")
        plumbing_scrubbed = len(leak_hits)
    else:
        plumbing_scrubbed = 0

    # --- Step 2: demote non-verbatim quoted spans ------------------------
    violations = check_quoted_spans_verbatim(text, chunks)
    if violations:
        for v in violations:
            span = v["quoted_text"]
            # Remove the quotation marks around this span; keep the wording.
            for opener, closer in ((_CURLY_OPEN, _CURLY_CLOSE), ('"', '"')):
                pattern = re.escape(opener + span + closer)
                if re.search(pattern, text):
                    text = re.sub(pattern, span, text, count=1)
                    quotes_demoted += 1
                    changes.append(
                        f"Demoted non-verbatim quote to plain text: {span[:80]}..."
                    )
                    break

    # --- Step 3: close unterminated quotes -------------------------------
    text, quote_closed = _close_unterminated_quotes(text)
    if quote_closed:
        changes.append("Closed unterminated quotation mark(s)")

    # --- Step 4: inject citations for verbatim quotes --------------------
    remaining_spans = find_quoted_spans(text)
    for span in remaining_spans:
        match = _find_chunk_for_span(span, chunks)
        if match:
            title, idx = match
            citation = f" [Doc: {title}, Chunk {idx}]"
            # Insert citation immediately after the closing quote of this span.
            for opener, closer in ((_CURLY_OPEN, _CURLY_CLOSE), ('"', '"')):
                pattern = re.escape(opener + span + closer) + r"(?!\s*\[Doc:)"
                new_text, n = re.subn(
                    pattern,
                    lambda m, cit=citation: m.group(0) + cit,
                    text,
                    count=1,
                )
                if n > 0:
                    text = new_text
                    citations_added += 1
                    changes.append(
                        f"Added citation to verbatim quote: {span[:60]}..."
                    )
                    break

    # --- Step 4.5: inject citations for verbatim text (no quotes needed) ---
    # Find spans of 8+ words in the answer that match a chunk verbatim and
    # aren't already cited. This catches scripture text that was demoted from
    # quotation marks but still matches the source.
    sentences = re.split(r"(?<=[.!?])\s+", text)
    for sentence in sentences:
        words = sentence.split()
        if len(words) < 8:
            continue
        # Try sliding windows of 8+ words
        for window_size in range(min(len(words), 20), 7, -1):
            for start in range(0, len(words) - window_size + 1):
                window = " ".join(words[start : start + window_size])
                # Skip if this window is already inside a citation
                if "[Doc:" in sentence:
                    break
                match = _find_chunk_for_span(window, chunks)
                if match:
                    title, idx = match
                    citation = f" [Doc: {title}, Chunk {idx}]"
                    if citation not in sentence:
                        text = text.replace(window, window + citation, 1)
                        citations_added += 1
                        changes.append(
                            f"Added citation to verbatim text: {window[:60]}..."
                        )
                    break
            else:
                continue
            break

    # --- Step 5: care note for distressed queries ------------------------
    level = detect_distress_level(prompt) if prompt else None
    if level and text.strip():
        from app.services.governance_guard import care_note_text

        note = care_note_text(level)
        if note and note not in text:
            text = _place_before_closing(text, note)
            care_note_appended = True
            changes.append(f"Appended {level} care note")

    improved = text.strip()
    score_before = _score(original, chunks)
    score_after = _score(improved, chunks)

    # --- Needs regeneration (non-deterministic) ---------------------------
    needs_regeneration: List[str] = []
    if chunks and not _has_any_citation(improved):
        needs_regeneration.append(
            "No inline [Doc:, Chunk] citations remain — model must add citations "
            "for claims not covered by verbatim quotes."
        )
    if _unterminated_quote_count(improved) > 0:
        needs_regeneration.append("Unterminated quotes remain after repair.")
    if check_quoted_spans_verbatim(improved, chunks):
        needs_regeneration.append(
            "Quoted spans still not verbatim — model should rewrite as verbatim "
            "or demote to paraphrase without quotation marks."
        )

    return ImproveResult(
        original=original,
        improved=improved,
        score_before=score_before,
        score_after=score_after,
        changes=changes,
        needs_regeneration=needs_regeneration,
        citations_added=citations_added,
        quotes_demoted=quotes_demoted,
        plumbing_scrubbed=plumbing_scrubbed,
        care_note_appended=care_note_appended,
    )


def improve_answer_to_threshold(
    answer: str,
    chunks: List[Dict[str, Any]],
    prompt: str = "",
    threshold: float = 0.90,
) -> ImproveResult:
    """Improve once; if still below threshold, flag for model regeneration."""
    result = improve_answer(answer, chunks, prompt)
    if result.score_after < threshold and result.needs_regeneration:
        result.needs_regeneration.append(
            f"Score {result.score_after} below threshold {threshold}; "
            "recommend model regeneration with citation and verbatim-quote "
            "instructions."
        )
    return result

# ---------------------------------------------------------------------------
# Regeneration prompt
# ---------------------------------------------------------------------------


def regeneration_prompt(
    result: ImproveResult,
    question: str,
    chunks: List[Dict[str, Any]],
) -> str:
    """Build a model regeneration prompt from an ImproveResult.

    Tells the model exactly what to fix: which quotes are non-verbatim, which
    claims need citations, and what the correct verse text is.
    """
    lines: List[str] = []
    lines.append(
        "Your previous answer did not pass the governance quality gate. "
        "Please regenerate it with the following corrections:"
    )
    lines.append("")
    lines.append("## Required fixes")
    for n in result.needs_regeneration:
        lines.append(f"- {n}")
    lines.append("")
    lines.append("## Grounding rules")
    lines.append(
        "- Quote scripture word-for-word from the authorized context; never "
        "paraphrase inside quotation marks."
    )
    lines.append(
        "- Cite every substantive claim using [Doc: <Title>, Chunk <Index>]."
    )
    lines.append(
        "- If you cannot verify a quote verbatim, demote it to plain-text "
        "paraphrase without quotation marks."
    )
    lines.append("")
    lines.append("## Authorized context")
    for c in chunks or []:
        title = c.get("title") or c.get("document_id") or "Document"
        idx = c.get("chunk_index", 0)
        content = c.get("content") or c.get("text") or ""
        lines.append(f"[Doc: {title}, Chunk {idx}]: {content}")
    lines.append("")
    lines.append(f"## Original question\n{question}")
    lines.append("")
    lines.append("Regenerate the answer now.")
    return "\n".join(lines)


def answer_improvement_summary(result: ImproveResult) -> str:
    """Human-readable one-line summary of improvement outcome."""
    parts = [
        f"score {result.score_before} → {result.score_after}",
    ]
    if result.citations_added:
        parts.append(f"{result.citations_added} citation(s) added")
    if result.quotes_demoted:
        parts.append(f"{result.quotes_demoted} quote(s) demoted")
    if result.plumbing_scrubbed:
        parts.append(f"{result.plumbing_scrubbed} plumbing leak(s) scrubbed")
    if result.care_note_appended:
        parts.append("care note appended")
    if result.needs_regeneration:
        parts.append("NEEDS_REGENERATION")
    return "; ".join(parts)
