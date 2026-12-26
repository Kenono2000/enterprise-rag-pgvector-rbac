"""
app/rag/answer_improver.py
---------------------------
Deterministic post-processing pipeline that raises RAG answers to the 4.0+
quality bar by applying every governance check we've built:

  0. Contradictory double-negative encouragement repair
  1. Plumbing-language scrubbing ("the context shows ...")
  2. Verbatim quotation enforcement — non-verbatim quoted spans lose their
     quotation marks (paraphrases must not masquerade as quotes)
  3. Closing-quote repair — unterminated double quotes are closed
  4. Inline-citation injection — verbatim quotes, verbatim text windows, and
     strong paraphrases/allusions get [Doc: <Title>, Chunk N] appended
  5. Distress care-note routing (appended before the closing sentence, unless
     the answer already includes a human-support pointer)
  6. Brevity check for distress/emotionally weighty prompts — short answers are
     penalised and flagged for expansion

Non-deterministic fixes (rewriting a paraphrase into verbatim scripture,
inventing citations where none exist, expanding a terse answer) are reported as
`needs_regeneration` so the caller can route to the model again.

All steps in `improve_answer` are pure functions over strings + chunk dicts.
`apply_answer_improvement` is the shared orchestrator used by the API routers,
MCP gateway, and Streamlit UI: it injects the chat-completion callback so the
module itself still makes no network or LLM calls.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from app.services.governance_guard import (
    _place_before_closing,
    attach_paraphrase_citations,
    attach_quote_citations,
    attach_scripture_references,
    check_quoted_spans_verbatim,
    detect_distress_level,
    detect_plumbing_language,
    find_chunk_for_span,
    find_quoted_spans,
    focus_distress_scripture_quotes,
    has_human_support_pointer,
    repair_contradictory_encouragement,
    scrub_plumbing_language,
)

logger = logging.getLogger(__name__)

_CURLY_OPEN = "\u201c"
_CURLY_CLOSE = "\u201d"

# Emotionally weighty/distress queries need a developed pastoral response rather
# than a terse reply. Answers below this threshold are flagged for expansion and
# penalised in the deterministic quality score so regeneration can win.
MIN_DISTRESS_ANSWER_WORDS = 180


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
    return find_chunk_for_span(span, chunks)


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


def _score(answer: str, chunks: List[Dict[str, Any]], prompt: str = "") -> float:
    """Heuristic 0..1 score for the answer's governance quality.

    Components:
      * no plumbing language
      * no non-verbatim quoted spans
      * at least one inline citation (if context exists)
      * no unterminated quotes
      * adequate developed length for distress/emotionally weighty prompts
    """
    score = 1.0
    plumbing = bool(detect_plumbing_language(answer))
    quotes = bool(check_quoted_spans_verbatim(answer, chunks))
    cites = _has_any_citation(answer)
    unterminated = _unterminated_quote_count(answer) > 0
    too_brief_for_distress = bool(
        prompt
        and detect_distress_level(prompt)
        and len((answer or "").split()) < MIN_DISTRESS_ANSWER_WORDS
    )

    if plumbing:
        score -= 0.25
    if quotes:
        score -= 0.25
    if chunks and not cites:
        score -= 0.25
    if unterminated:
        score -= 0.15
    if too_brief_for_distress:
        score -= 0.25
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

    # --- Step 0: repair contradictory double-negative encouragement ----
    text, contradiction_repairs = repair_contradictory_encouragement(text)
    if contradiction_repairs:
        changes.append(
            f"Repaired {contradiction_repairs} contradictory encouragement phrase(s)"
        )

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

    # --- Step 3.5: focus long, shame-heavy quotes for distress prompts ---
    text, focused_quotes = focus_distress_scripture_quotes(text, prompt, chunks)
    if focused_quotes:
        changes.append(
            f"Focused {focused_quotes} long/shame-heavy Scripture quote(s) on mercy"
        )

    # --- Step 4: inject citations for verbatim quotes --------------------
    before_quote_citations = text
    text, quote_citations = attach_quote_citations(text, chunks)
    if quote_citations:
        citations_added += quote_citations
        for span in find_quoted_spans(before_quote_citations):
            if _find_chunk_for_span(span, chunks):
                changes.append(f"Added citation to verbatim quote: {span[:60]}...")
    text, ref_repairs = attach_scripture_references(text, chunks)
    if ref_repairs:
        changes.append(
            f"Added {ref_repairs} missing Scripture reference(s) to grounded quotes"
        )

    # --- Step 4.5: inject citations for verbatim text (no quotes needed) ---
    # Find spans of 8+ words in the answer that match a chunk verbatim and
    # aren't already cited. This catches scripture text that was demoted from
    # quotation marks but still matches the source.
    sentences = re.split(r"(?<=[.!?])\s+", text)
    for sentence in sentences:
        if "[Doc:" in sentence:
            continue
        words = sentence.split()
        if len(words) < 8:
            continue
        cited = False
        for window_size in range(min(len(words), 20), 7, -1):
            for start in range(0, len(words) - window_size + 1):
                window = " ".join(words[start : start + window_size])
                match = _find_chunk_for_span(window, chunks)
                if not match:
                    continue
                title, idx = match
                citation = f" [Doc: {title}, Chunk {idx}]"
                if citation in sentence:
                    cited = True
                    break
                text = text.replace(window, window + citation, 1)
                citations_added += 1
                changes.append(f"Added citation to verbatim text: {window[:60]}...")
                cited = True
                break
            if cited:
                break

    # --- Step 4.6: cite uncited paraphrases/allusions to context --------
    text, paraphrase_citations = attach_paraphrase_citations(text, chunks)
    if paraphrase_citations:
        citations_added += paraphrase_citations
        changes.append(
            f"Added citations to {paraphrase_citations} paraphrased claim(s)/allusion(s)"
        )

    # --- Step 5: care note for distressed queries ------------------------
    distress_level = detect_distress_level(prompt) if prompt else None
    if distress_level and text.strip():
        from app.services.governance_guard import care_note_text

        note = care_note_text(distress_level)
        if note and note not in text and not has_human_support_pointer(text):
            text = _place_before_closing(text, note)
            care_note_appended = True
            changes.append(f"Appended {distress_level} care note")

    improved = text.strip()
    score_before = _score(original, chunks, prompt)
    score_after = _score(improved, chunks, prompt)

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
    if distress_level and len(improved.split()) < MIN_DISTRESS_ANSWER_WORDS:
        needs_regeneration.append(
            f"Answer is too brief ({len(improved.split())} words) for an emotionally "
            "weighty or distress-filled question — expand to 4-6 short paragraphs "
            "(roughly 200-300 words) with empathy, grounded Scripture/context, "
            "concrete next steps, and a gentle close, without padding or repetition."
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
    lines.append(
        "- For emotionally weighty or distress-filled questions, do not give a "
        "terse reply: write 4-6 short paragraphs (roughly 200-300 words) with "
        "empathy, grounded Scripture/context, concrete next steps, and a gentle "
        "close. Never pad with repetition or include ungrounded claims."
    )
    lines.append(
        "- Do not introduce biblical illustrations, narratives, or examples not "
        "present in the authorized context; cite any paraphrase or allusion to "
        "Scripture with its [Doc: <Title>, Chunk <Index>] citation or omit it."
    )
    lines.append(
        "- Use gentle, non-shaming language, avoid contradictory double "
        "negatives, and include one human-support pointer (pastor, trusted "
        "friend, or qualified counselor) for distress without duplicating the "
        "care note."
    )
    lines.append(
        "- Write like a warm, caring friend who is present with the person: "
        "include a brief empathic reflection, a gentle invitational question "
        "where natural (e.g., \"How are you feeling right now?\" or \"Would you "
        "be willing to tell me more about what happened?\"), and a plain "
        "reassurance such as \"I'm here for you\" — without implying you replace "
        "human support."
    )
    lines.append(
        "- Whenever you quote or paraphrase Scripture and the authorized context "
        "supplies a book chapter:verse reference, name that reference in the "
        "answer (for example, \"Ephesians 2:4-5\") in addition to the inline "
        "[Doc: <Title>, Chunk <Index>] citation."
    )
    lines.append(
        "- For acute guilt, shame, or distress, keep Scripture quotations short "
        "and mercy/grace-focused (roughly 45 words or fewer). Never lead with or "
        "emphasize wrath, judgment, or shame-heavy wording; if a longer passage "
        "mixes mercy with wrath/judgment language, quote only the focused "
        "mercy/grace excerpt and do not expand the Most Relevant Scripture "
        "excerpt."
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


def _is_better_result(candidate: ImproveResult, current: ImproveResult) -> bool:
    """Prefer the candidate with the higher score, then fewer unresolved issues."""
    if candidate.score_after != current.score_after:
        return candidate.score_after > current.score_after
    if len(candidate.needs_regeneration) != len(current.needs_regeneration):
        return len(candidate.needs_regeneration) < len(current.needs_regeneration)
    if candidate.citations_added != current.citations_added:
        return candidate.citations_added > current.citations_added
    return False


async def apply_answer_improvement(
    answer_text: str,
    chunks: List[Dict[str, Any]],
    question: str,
    chat_fn: Callable[[str], Awaitable[str]],
    *,
    gate_blocked: bool = False,
    threshold: float = 0.90,
    sanitize_fn: Optional[Callable[[str], str]] = None,
) -> str:
    """Shared improvement orchestrator: deterministic fixes, then one regen.

    ``chat_fn`` is injected by each caller (API routers / MCP gateway / UI) so
    this module stays free of network and LLM-client imports. Regeneration is
    attempted only when deterministic fixes leave unresolved defects, and the
    regenerated answer is accepted only if it is genuinely better.
    """
    if gate_blocked:
        return answer_text

    result = improve_answer_to_threshold(answer_text, chunks, question, threshold=threshold)
    if result.changes:
        logger.info("Answer improvement changes: %s", answer_improvement_summary(result))
    if not result.needs_regeneration:
        return result.improved

    regen_prompt = regeneration_prompt(result, question, chunks)
    try:
        regen_answer = await chat_fn(regen_prompt)
        if sanitize_fn is not None:
            regen_answer = sanitize_fn(regen_answer)
        result2 = improve_answer_to_threshold(
            regen_answer, chunks, question, threshold=threshold
        )
        if result2.changes:
            logger.info(
                "Regenerated answer improvement changes: %s",
                answer_improvement_summary(result2),
            )
        if _is_better_result(result2, result):
            logger.info(
                "Accepted regenerated answer (score %.3f -> %.3f, unresolved %d -> %d)",
                result.score_after,
                result2.score_after,
                len(result.needs_regeneration),
                len(result2.needs_regeneration),
            )
            return result2.improved
        logger.info(
            "Kept deterministic answer (candidate score %.3f vs current %.3f)",
            result2.score_after,
            result.score_after,
        )
    except Exception as exc:  # pragma: no cover - regeneration must not break request
        logger.warning("Answer regeneration failed: %s", exc)
    return result.improved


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
