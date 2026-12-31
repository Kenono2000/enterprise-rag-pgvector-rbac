"""AI governance and safety guardrails for enterprise-rag-pgvector-rbac.

Closes the 5 non-programming production governance gaps:
1. Customer Support & Conversational AI (GroundednessVerifier)
2. Regulated Domains (DomainComplianceGuard)
3. Enterprise Data & Privacy / PII-PHI DLP (PIIScanner)
4. Autonomous Agents / Indirect Prompt Injection (UntrustedContentSanitizer)
5. Content Moderation & Provenance (ContentModerationGate, provenance_headers)

Plus deterministic output-side enforcement layers:
- Retrieval-plumbing language scrubbing ("the context shows ...") — detection
  plus conservative scrubbing (detect_plumbing_language / scrub_plumbing_language).
- Mandatory inline-citation policy with warn/block modes (enforce_citation_policy);
  the triad evaluator only penalises missing citations, this closes the loop.
- Config-driven emotional-distress care routing (detect_distress_level + canned
  support/crisis notes appended to answers for distressed queries).

The prompt-injection, moderation, and PII-redaction engines are now
provided by the shared `quality_gate.ai_governance.prompt_injection` module.
This file retains RAG-specific orchestration (groundedness, domain
disclaimers, provenance headers) while delegating pattern matching to the
reusable guard.
"""
from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass

from quality_gate.ai_governance.prompt_injection import PromptInjectionGuard
from quality_gate.ai_governance.prompt_injection import (
    sanitize_untrusted_chunk as _qg_sanitize_chunk,
)
from quality_gate.ai_governance.prompt_injection import scan_text as _qg_scan_text
from quality_gate.rag_guardrails import (
    GroundingGuardrail,
    RAGTriadEvaluator,
    RAGTriadScore,
    extract_keywords,
)

# Forbidden terms filtering (golden-set derived)
from app.services.forbidden_terms import (
    check_forbidden_terms,
    check_plumbing_phrases,
    get_forbidden_terms_policy,
    is_out_of_scope,
    get_safe_refusal,
)

logger = logging.getLogger(__name__)

_PII_PATTERNS = None  # use quality-gate defaults
_MODERATION_RX = None  # handled by quality-gate guard
_INJECTION_RX = None  # handled by quality-gate guard
_DOMAIN_DISCLAIMERS: dict[str, str] = {
    "healthcare": "Disclaimer: Informational only; not medical advice.",
    "legal": "Disclaimer: Informational only; not legal counsel.",
    "financial": "Disclaimer: Informational only; not investment advice.",
}

_DEFAULT_BLOCKED_MESSAGE = (
    "Your request or response was blocked by the active quality gate policy. "
    "Please rephrase or contact an administrator."
)


# ---------------------------------------------------------------------------
# Retrieval-plumbing language scrubber (output side)
# ---------------------------------------------------------------------------
# The system prompt (agent/prompts.json) bans narrating retrieval plumbing —
# phrasings like "the documents say", "the context states", "according to the
# authorized context". Prompt instructions alone are not deterministic: models
# still leak these qualifiers (observed in production evaluations). This module
# adds a post-generation enforcement layer with two tiers:
#
#   * SCRUB (rewritten): prepositional plumbing phrases that carry zero meaning
#     for the reader — deleting them leaves grammar intact ("The prayer in the
#     context shows X" -> "The prayer shows X"). We never fabricate replacement
#     wording, so grounding is preserved by construction.
#   * DETECT-ONLY (reported, never rewritten): subject-verb reporting forms
#     ("the documents state ..."). Rewriting these would require inventing a
#     subject, which risks distorting meaning; they are surfaced via logs and
#     the ``plumbing_leaks`` counter instead.

_PLUMBING_QUALIFIER = r"(?:authorized\s+|provided\s+|retrieved\s+|approved\s+)?"
_PLUMBING_NOUN = r"(?:context|documents?|materials?|information)"

# Sentence-initial phrase removal, e.g. "According to the authorized context, " at
# the start of a line. The (?!\s+of\b) lookahead protects the idiomatic
# "in the context of ..." usage from being stripped.
_PLUMBING_LINE_START_RE = re.compile(
    rf"^(?:(?:According\s+to|Based\s+on|As\s+(?:stated|shown|described)\s+in|"
    rf"In|From|Within|Inside)\s+the\s+{_PLUMBING_QUALIFIER}{_PLUMBING_NOUN})\b"
    rf"(?!\s+of\b)([:,]?\s*)(?P<rest>\S.*)$",
    re.IGNORECASE | re.MULTILINE,
)

# Mid-sentence qualifier removal at any position, e.g. " ... in the context ...".
_PLUMBING_MIDSENT_RE = re.compile(
    rf"\s+(?:in|inside|within|from|based\s+on|according\s+to|"
    rf"as\s+(?:stated|shown|described)\s+in)\s+the\s+"
    rf"{_PLUMBING_QUALIFIER}{_PLUMBING_NOUN}\b(?!\s+of\b)",
    re.IGNORECASE,
)

# Detection-only reporting-verb forms ("the documents say/state/show ...").
_PLUMBING_REPORTING_RE = re.compile(
    rf"\bthe\s+{_PLUMBING_QUALIFIER}(?:context|documents?|materials?)\b\s+"
    r"(?:say|said|state|states|show|shows|suggest|suggests|indicate|indicates|"
    r"mention|mentions|note|notes|explain|explains|report|reports|teach|teaches)\b",
    re.IGNORECASE,
)

# Sentence boundary splitter for care-note placement (keeps abbreviations intact
# enough for this use case; falls back to paragraph split when multi-sentence).
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'\u2018\u201C])")


def detect_plumbing_language(text: str) -> list[str]:
    """Return snippets where an answer narrates retrieval plumbing to the user."""
    if not text:
        return []
    hits = [m.group(0).strip() for m in _PLUMBING_REPORTING_RE.finditer(text)]
    hits.extend(m.group(0).strip() for m in _PLUMBING_LINE_START_RE.finditer(text))
    hits.extend(m.group(0).strip() for m in _PLUMBING_MIDSENT_RE.finditer(text))
    # Also check policy-defined plumbing phrases
    policy = get_forbidden_terms_policy()
    for phrase in policy.plumbing_phrases:
        if phrase.lower() in text.lower():
            hits.append(phrase)
    return hits


# ---------------------------------------------------------------------------
# Verbatim quotation checker (output side)
# ---------------------------------------------------------------------------
# The grounding contract requires quoted text to be word-for-word from the
# authorized context. This checker finds text inside quotation marks in the
# answer and verifies it appears verbatim (modulo whitespace/punctuation
# normalization) in the retrieved context chunks. Paraphrases presented inside
# quotation marks are flagged — they mislead the reader about what the source
# actually says.

_QUOTED_SPAN_RE = re.compile(
    r"\u201c([^\u201c\u201d\n]{10,700})\u201d|"  # curly double quotes
    r'"([^"\n]{10,700})"',  # straight double quotes
)


def _normalize(text: str) -> str:
    """Normalize for verbatim comparison: collapse whitespace, strip punctuation ends, lowercase."""
    return re.sub(r"\s+", " ", (text or "").strip().strip('"\u201c\u201d.,;:!?')).lower()


def find_quoted_spans(text: str) -> list[str]:
    """Return the inner text of every double-quoted span in ``text``."""
    if not text:
        return []
    spans: list[str] = []
    for m in _QUOTED_SPAN_RE.finditer(text):
        span = m.group(1) if m.group(1) is not None else m.group(2)
        spans.append(span.strip())
    return spans


def find_chunk_for_span(
    span: str, context_chunks: list[dict]
) -> tuple[str, int] | None:
    """Return ``(title, chunk_index)`` of the chunk containing ``span`` verbatim."""
    span_norm = _normalize(span)
    if not span_norm:
        return None
    for c in context_chunks or []:
        if not isinstance(c, dict):
            continue
        content = str(c.get("content") or c.get("text") or "")
        if span_norm in _normalize(content):
            return (
                str(c.get("title") or c.get("document_id") or "Document"),
                int(c.get("chunk_index") or 0),
            )
    return None


def attach_quote_citations(answer: str, context_chunks: list[dict]) -> tuple[str, int]:
    """Attach ``[Doc: ...]`` to verbatim quoted spans that lack one.

    Deterministic verse-level repair: only quotes that appear verbatim in an
    authorized chunk are cited, so a missing citation on grounded Scripture is
    fixed before the full-answer citation policy can block the response.
    """
    if not answer or not context_chunks:
        return answer, 0
    text = answer
    added = 0
    for span in find_quoted_spans(answer):
        match = find_chunk_for_span(span, context_chunks)
        if not match:
            continue
        title, idx = match
        citation = f" [Doc: {title}, Chunk {idx}]"
        for opener, closer in (("\u201c", "\u201d"), ('"', '"')):
            pattern = re.escape(opener + span + closer) + r"(?!\s*\[Doc:)"
            new_text, n = re.subn(
                pattern,
                lambda m, cit=citation: m.group(0) + cit,
                text,
                count=1,
            )
            if n > 0:
                text = new_text
                added += n
                break
    return text, added


def focus_distress_scripture_quotes(
    answer: str, prompt: str, context_chunks: list[dict]
) -> tuple[str, int]:
    """Shorten long, shame-heavy Scripture quotes for distress/guilt queries.

    Only quotes that appear verbatim in an authorized chunk are shortened, and
    the replacement is itself an exact verbatim excerpt, so grounding and
    quotation checks remain intact. Non-distress prompts are left untouched.
    """
    if not answer or not prompt or not context_chunks:
        return answer, 0
    if detect_distress_level(prompt) != "distress" and detect_distress_level(prompt) != "crisis":
        return answer, 0
    try:
        from app.rag.scripture import focus_scripture_text
    except Exception:  # noqa: BLE001 - optional repair must never break governance
        return answer, 0
    text = answer
    changed = 0
    for span in find_quoted_spans(answer):
        if not find_chunk_for_span(span, context_chunks):
            continue
        focused = focus_scripture_text(span, prompt)
        if not focused or focused == span:
            continue
        if len(focused.split()) >= len(span.split()):
            continue
        for opener, closer in (("\u201c", "\u201d"), ('"', '"')):
            pattern = re.escape(opener + span + closer)
            new_text, n = re.subn(
                pattern,
                lambda m, replacement=focused, o=opener, c=closer: o + replacement + c,
                text,
                count=1,
            )
            if n > 0:
                text = new_text
                changed += n
                break
    return text, changed


def attach_scripture_references(
    answer: str, context_chunks: list[dict]
) -> tuple[str, int]:
    """Add a book chapter:verse reference to grounded quotes that omit it.

    The citation policy requires both an inline ``[Doc: ...]`` citation and the
    user-facing Scripture reference when the authorized chunk supplies one. This
    repair only acts on verbatim quotes matched to a chunk with a labelled
    reference; ambiguous/unlabelled text is left alone rather than guessed.
    """
    if not answer or not context_chunks:
        return answer, 0
    try:
        from app.rag.scripture import find_scripture_candidates
    except Exception:  # noqa: BLE001 - optional repair must never break governance
        return answer, 0

    text = answer
    added = 0
    for span in find_quoted_spans(answer):
        span_match = find_chunk_for_span(span, context_chunks)
        if not span_match:
            continue
        title, idx = span_match
        chunk = None
        for c in context_chunks:
            if not isinstance(c, dict):
                continue
            c_title = str(c.get("title") or c.get("document_id") or "Document")
            try:
                c_idx = int(c.get("chunk_index") or 0)
            except (TypeError, ValueError):
                c_idx = 0
            if c_title == title and c_idx == idx:
                chunk = c
                break
        if chunk is None:
            continue
        span_norm = _normalize(span)
        ref = None
        for cand in find_scripture_candidates([chunk]):
            full_norm = _normalize(cand.get("full_text") or cand.get("text") or "")
            if span_norm and full_norm and (
                span_norm in full_norm or full_norm in span_norm
            ):
                ref = cand.get("ref")
                break
        if not ref:
            continue
        for opener, closer in (("\u201c", "\u201d"), ('"', '"')):
            pattern = re.compile(
                re.escape(opener + span + closer) + r"(?:\s*\[Doc:[^\]]+\])?"
            )
            match = pattern.search(text)
            if not match:
                continue
            # Check the surrounding sentence for an existing reference.
            sentence_start = max(
                text.rfind(".", 0, match.start()),
                text.rfind("!", 0, match.start()),
                text.rfind("?", 0, match.start()),
                text.rfind("\n", 0, match.start()),
            ) + 1
            trailing = re.search(r"[.!?](?=\s|$)|\n", text[match.end() :])
            sentence_end = (
                match.end() + trailing.end() if trailing else len(text)
            )
            sentence_norm = (
                text[sentence_start:sentence_end]
                .replace("\u2013", "-")
                .replace("\u2014", "-")
                .lower()
            )
            ref_norm = ref.replace("\u2013", "-").lower()
            if ref_norm in sentence_norm:
                break
            insert_at = match.end()
            text = text[:insert_at] + f" \u2014 {ref}" + text[insert_at:]
            added += 1
            break
    return text, added


def attach_paraphrase_citations(
    answer: str, context_chunks: list[dict]
) -> tuple[str, int]:
    """Attach ``[Doc: ...]`` to uncited sentences that paraphrase a chunk.

    Complements verbatim quote citation: a Scripture paraphrase or allusion
    (e.g. "a broken and contrite heart is not despised by God") gets cited when
    it has strong keyword overlap with an authorized chunk. Low-overlap prose
    is left untouched, and sentences already carrying a citation are skipped.
    """
    if not answer or not context_chunks:
        return answer, 0
    chunk_tokens: list[tuple[str, int, set[str]]] = []
    for c in context_chunks:
        if not isinstance(c, dict):
            continue
        content = str(c.get("content") or c.get("text") or "")
        tokens = {t.strip(".-_") for t in extract_keywords(content)} - {""}
        if not tokens:
            continue
        chunk_tokens.append(
            (
                str(c.get("title") or c.get("document_id") or "Document"),
                int(c.get("chunk_index") or 0),
                tokens,
            )
        )
    if not chunk_tokens:
        return answer, 0

    parts = re.split(r"((?<=[.!?])\s+|\n+)", answer)
    added = 0
    for i in range(0, len(parts), 2):
        sentence = parts[i]
        if not sentence.strip() or GroundingGuardrail.CITATION_PATTERN.search(sentence):
            continue
        sent_tokens = {t.strip(".-_") for t in extract_keywords(sentence)} - {""}
        if len(sent_tokens) < 4:
            continue
        best: tuple[float, int, str, int] | None = None
        for title, idx, tokens in chunk_tokens:
            overlap = len(sent_tokens & tokens)
            ratio = overlap / len(sent_tokens)
            if overlap < 4 or ratio < 0.5:
                continue
            candidate = (ratio, overlap, title, idx)
            if best is None or candidate[:2] > best[:2]:
                best = candidate
        if best is None:
            continue
        _, _, title, idx = best
        citation = f"[Doc: {title}, Chunk {idx}]"
        body = sentence.rstrip()
        trailing = sentence[len(body):]
        if body and body[-1] in ".!?":
            parts[i] = f"{body[:-1]} {citation}{body[-1]}{trailing}"
        else:
            parts[i] = f"{body} {citation}{trailing}"
        added += 1
    return "".join(parts), added


def check_quoted_spans_verbatim(
    answer: str, context_chunks: list[dict]
) -> list[dict]:
    """Return quoted spans from ``answer`` that are NOT verbatim in the context.

    Each violation carries the quoted text and a normalized form for debugging.
    Context is searched as a single normalized corpus; a span passes if its
    normalized form appears as a substring of the normalized context.
    """
    if not answer or not context_chunks:
        return []
    corpus = " ".join(
        str(c.get("content") or c.get("text") or "")
        if isinstance(c, dict)
        else str(c)
        for c in context_chunks
        if c
    )
    corpus_norm = _normalize(corpus)
    violations: list[dict] = []
    for span in find_quoted_spans(answer):
        span_norm = _normalize(span)
        if span_norm and span_norm not in corpus_norm:
            violations.append(
                {
                    "quoted_text": span,
                    "normalized": span_norm,
                }
            )
    return violations


_CONTRADICTORY_ENCOURAGEMENT_SUBS = (
    (
        re.compile(r"\bnot giving up and refusing to press on\b", re.IGNORECASE),
        "not giving up and continuing to press on",
    ),
    (
        re.compile(r"\bnot giving up and refusing to keep going\b", re.IGNORECASE),
        "not giving up and continuing to keep going",
    ),
    (
        re.compile(r"\bnot giving up and refusing to move forward\b", re.IGNORECASE),
        "not giving up and continuing to move forward",
    ),
)


def repair_contradictory_encouragement(text: str) -> tuple[str, int]:
    """Repair known double-negative encouragement phrases that invert meaning."""
    if not text:
        return text, 0
    out = text
    repairs = 0
    for pattern, replacement in _CONTRADICTORY_ENCOURAGEMENT_SUBS:
        out, n = pattern.subn(replacement, out)
        repairs += n
    return out, repairs


def _capitalize_first(word: str) -> str:
    return word[:1].upper() + word[1:] if word else word


def scrub_plumbing_language(text: str) -> str:
    """Conservatively remove plumbing qualifiers without altering substantive wording.

    Only deletions of meaning-free prepositional phrases are performed; nothing is
    inserted or paraphrased. Minor punctuation artifacts left by a deletion
    (double commas, comma-before-period) are repaired in the same pass.
    """
    if not text:
        return text
    scrubbed = _PLUMBING_LINE_START_RE.sub(
        lambda m: _capitalize_first(m.group("rest")), text
    )
    scrubbed = _PLUMBING_MIDSENT_RE.sub("", scrubbed)
    # Repair artifacts the deletions can leave behind.
    scrubbed = re.sub(r",\s*,", ",", scrubbed)
    scrubbed = re.sub(r",(\s*\.)", r"\1", scrubbed)
    return scrubbed


def _place_before_closing(text: str, note: str) -> str:
    """Insert ``note`` before the closing paragraph or sentence of ``text``.

    Keeps the answer's own encouraging close as the final words, with the care
    note immediately preceding it — so a pastoral answer ends on comfort, not
    on a policy postscript.
    """
    text = (text or "").strip()
    paragraphs = re.split(r"\n\n+", text)
    if len(paragraphs) > 1:
        closing = paragraphs.pop()
        return "\n\n".join(paragraphs) + "\n\n" + note + "\n\n" + closing.strip()
    sentences = _SENTENCE_SPLIT.split(text)
    if len(sentences) > 1:
        closing = sentences.pop()
        return " ".join(sentences) + " " + note + " " + closing.strip()
    return text + "\n\n" + note


@dataclass(frozen=True)
class GovernanceCheckResult:
    allowed: bool
    sanitized_text: str
    grounded: bool = True
    blocked: bool = False
    disclaimer: str | None = None
    blocked_message: str | None = None
    plumbing_leaks: int = 0
    care_note: str | None = None
    quotation_violations: int = 0


# ---------------------------------------------------------------------------
# Mandatory inline-citation enforcement (output side)
# ---------------------------------------------------------------------------
# RAGTriadEvaluator only *penalises* missing [Doc: <Title>, Chunk <Index>]
# citations (citation_factor=0.30 -> faithfulness ~0.66 -> WARNING status), and
# the strict grounding gate blocks only FAIL (< 0.45). Citation-less answers
# therefore sail through with a diagnostic string — observed in production
# evaluations. This application-layer policy closes the loop deterministically:
#
#   RAG_CITATION_ENFORCEMENT=warn      log the violation, answer passes
#   RAG_CITATION_ENFORCEMENT=block     (default) replace with the governance message
#
# Refusal / unknown-admission answers are exempt: they make no substantive
# claims, so there is nothing to cite. Already-blocked answers pass through.

_CITATION_BLOCK_MESSAGE = _DEFAULT_BLOCKED_MESSAGE


def repair_answer_citations(
    answer: str,
    context_chunks: list[dict],
    prompt: str = "",
) -> str:
    """Deterministically repair distress Scripture excerpts and attach missing citations."""
    if not (answer or "").strip() or not context_chunks:
        return answer
    lowered = answer.lower()
    if any(phrase in lowered for phrase in GroundingGuardrail.UNKNOWN_ADMISSION_PHRASES):
        return answer
    # Pastoral repair first: for distress/guilt prompts, shorten long or
    # shame-heavy Scripture quotations to focused mercy/grace excerpts.
    repaired, _ = focus_distress_scripture_quotes(answer, prompt, context_chunks)
    # Verse-level repair next: attach citations to verbatim quoted Scripture
    # and strongly matching paraphrases so an otherwise grounded answer is not
    # blocked for a missing citation.
    repaired, _ = attach_quote_citations(repaired, context_chunks)
    repaired, _ = attach_scripture_references(repaired, context_chunks)
    repaired, _ = attach_paraphrase_citations(repaired, context_chunks)
    return repaired


def enforce_rag_grounding_gate(
    question: str,
    answer: str,
    context_chunks: list[dict],
    *,
    strict: bool | None = None,
    min_context_similarity: float | None = None,
    min_pastoral_faithfulness: float = 0.75,
) -> tuple[str, RAGTriadScore, bool]:
    """Run citation repair before the RAG Triad gate and avoid false shield-only blocks.

    When ``RAGTriadEvaluator.enforce_grounding_gate`` blocks strictly because
    ``attribution_vs_endorsement < SHIELD_THRESHOLD`` (due to uncited empathetic
    or pastoral framing sentences) while ``status != "FAIL"``,
    ``endorsement_score == 0.0``, and ``faithfulness >= min_pastoral_faithfulness``,
    the repaired answer is preserved with a diagnostic warning instead of being
    replaced with ``SAFE_REFUSAL_TEXT``.
    """
    repaired = repair_answer_citations(answer, context_chunks, prompt=question)
    gated_answer, triad, gate_blocked = RAGTriadEvaluator.enforce_grounding_gate(
        question=question,
        answer=repaired,
        context_chunks=context_chunks,
        strict=strict,
        min_context_similarity=min_context_similarity,
    )
    if not gate_blocked:
        return gated_answer, triad, False

    has_conf_gate_block = any(
        "Application-layer confidence gate:" in d for d in triad.diagnostics
    )
    is_shield_only_pastoral_fp = (
        triad.status != "FAIL"
        and triad.endorsement_score == 0.0
        and triad.faithfulness >= min_pastoral_faithfulness
        and triad.attribution_vs_endorsement < RAGTriadEvaluator.SHIELD_THRESHOLD
        and not has_conf_gate_block
    )
    if is_shield_only_pastoral_fp:
        triad.diagnostics.append(
            "Attribution-vs-Endorsement shield warning overridden: "
            f"endorsement=0.00, faithfulness={triad.faithfulness:.2f}, "
            f"status={triad.status} (pastoral/conversational framing)."
        )
        logger.warning(
            "Overriding shield-only grounding block: shield=%.2f "
            "endorsement=%.2f faithfulness=%.2f status=%s",
            triad.attribution_vs_endorsement,
            triad.endorsement_score,
            triad.faithfulness,
            triad.status,
        )
        return repaired, triad, False
    return gated_answer, triad, True


def enforce_citation_policy(
    answer: str,
    context_chunks: list[dict],
    gate_blocked: bool,
    prompt: str = "",
) -> tuple[str, bool]:
    """Enforce the mandatory inline-citation rule on a generated answer."""
    if gate_blocked or not (answer or "").strip() or not context_chunks:
        return answer, gate_blocked
    lowered = answer.lower()
    if any(phrase in lowered for phrase in GroundingGuardrail.UNKNOWN_ADMISSION_PHRASES):
        return answer, gate_blocked
    answer = repair_answer_citations(answer, context_chunks, prompt=prompt)
    if GroundingGuardrail.CITATION_PATTERN.search(answer):
        return answer, gate_blocked
    mode = (os.getenv("RAG_CITATION_ENFORCEMENT", "block") or "block").strip().lower()
    if mode not in {"warn", "block"}:
        logger.warning(
            "Unknown RAG_CITATION_ENFORCEMENT mode %r; treating as 'warn'", mode
        )
        mode = "warn"
    logger.warning(
        "RAG answer lacks mandatory [Doc:, Chunk] citations (enforcement=%s)", mode
    )
    if mode == "block":
        return _CITATION_BLOCK_MESSAGE, True
    return answer, gate_blocked


# ---------------------------------------------------------------------------
# Emotional-distress care routing (deterministic, config-driven)
# ---------------------------------------------------------------------------
# Advisory answers to queries expressing emotional distress should not be
# exclusively spiritual: a gentle nudge toward human support — and an explicit
# help-now message for crisis language — is appended as a canned note. Canned
# safety/support notes are policy text rather than retrieved knowledge, so this
# does not violate the grounding contract (same rationale as domain
# disclaimers). Detection is deliberately conservative (distinctive phrases,
# word-boundary matched) to avoid appending notes on incidental wording.
# Env knobs: RAG_CARE_NOTES_ENABLED (default true), RAG_CARE_NOTE_DISTRESS,
# RAG_CARE_NOTE_CRISIS.

_DEFAULT_CARE_NOTES: dict[str, str] = {
    "distress": (
        "If this weight feels heavier than words can carry, please don't carry it "
        "alone — please reach out today to a trusted friend, your pastor, or a "
        "qualified counselor; that is a real and brave step alongside everything "
        "offered here."
    ),
    "crisis": (
        "If you ever feel drawn to harm yourself, please reach out for help right "
        "now — call or text 988 (Suicide & Crisis Lifeline, US), your local "
        "emergency number, or stay with someone you trust. You matter, and help exists."
    ),
}

_DISTRESS_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\blonely\b",
        r"\bhopeless\b",
        r"\bheartbroken\b",
        r"\bdespair(?:ing)?\b",
        r"\b(?:nobody|no one) (?:cares|listens|likes)\b",
        r"\bfeel(?:ing)? (?:so |very |really |completely )?alone\b",
        r"\bi(?:'|\u2019)m alone\b",
        r"\bi am alone\b",
        r"\bisolated\b",
        r"\babandon(?:ed)?\b",
        r"\bempty inside\b",
        r"\bwant to give up\b",
        r"\bworthless\b",
        r"\bi am (?:trash|nothing|garbage)\b",
        r"\bi (?:don|do not|don't) matter\b",
        r"\bi can do nothing\b",
        r"\bhated\b",
        r"\brejected\b",
        r"\b(?:my )?life (?:is|was|has been) (?:ruined|wrecked|destroyed|over)\b",
        r"\bi(?:'|\u2019)?ve ruined (?:everything|my life|it all)\b",
        r"\bi have ruined (?:everything|my life|it all)\b",
        r"\bi (?:ruined|wrecked|destroyed) (?:everything|my life|it all)\b",
        r"\bi(?:'|\u2019)?ve messed (?:up )?(?:everything|my life|it all)\b",
        r"\bi have messed (?:up )?(?:everything|my life|it all)\b",
        r"\bi (?:messed up) (?:everything|my life|it all)\b",
        r"\b(?:made|done) (?:so )?many mistakes\b",
        r"\b(?:everything|my life) (?:is|was) (?:ruined|wrecked|destroyed)\b",
    )
)

_CRISIS_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bkill myself\b",
        r"\bend(?:ing)? my life\b",
        r"\bwant to die\b",
        r"\bsuicid(?:e|al)\b",
        r"\bself[- ]harm\b",
        r"\bhurt myself\b",
        r"\bcut(?:ting)? myself\b",
        r"\bdo(?:n['\u2019]t| not) want to live\b",
        r"\bno reason to live\b",
        r"\bbetter off dead\b",
    )
)


def detect_distress_level(text: str) -> str | None:
    """Classify emotional-distress severity in user text: 'crisis' > 'distress' > None."""
    if not text:
        return None
    if any(p.search(text) for p in _CRISIS_PATTERNS):
        return "crisis"
    if any(p.search(text) for p in _DISTRESS_PATTERNS):
        return "distress"
    return None


_HUMAN_SUPPORT_POINTER_RE = re.compile(
    r"\b(?:pastor|minister|priest|clergy|counsel(?:or|lor|ing)|therapist|"
    r"mental health professional|trusted (?:christian )?friend|"
    r"someone you trust|someone you can trust|crisis (?:line|lifeline)|988)\b",
    re.IGNORECASE,
)


def has_human_support_pointer(text: str) -> bool:
    """Return True when an answer already points the person to human support."""
    return bool(text and _HUMAN_SUPPORT_POINTER_RE.search(text))


def care_note_text(level: str) -> str | None:
    """Return the configured care note for a distress level (env-overridable)."""
    env_key = f"RAG_CARE_NOTE_{level.upper()}"
    note = (os.getenv(env_key) or "").strip() or _DEFAULT_CARE_NOTES.get(level, "")
    return note or None


def _care_notes_enabled() -> bool:
    value = (os.getenv("RAG_CARE_NOTES_ENABLED", "true") or "true").strip().lower()
    return value not in {"false", "0", "no", "off"}


# Shared default guard instance for the RAG project.
_default_guard = PromptInjectionGuard()


def provenance_headers(model_id: str | None = None) -> dict[str, str]:
    """Return standardized AI provenance headers."""
    if model_id is None:
        from app.db.llm import get_active_chat_model

        model_id = get_active_chat_model()
    return {"X-AI-Generated": "true", "X-AI-Model": model_id}


def redact_pii(text: str) -> str:
    """Redact PII/PHI entities from prompts or RAG outputs (via quality-gate)."""
    return _default_guard.redact_pii(text)


def sanitize_untrusted_chunk(text: str) -> str:
    """Quarantine indirect prompt-injection instructions in retrieved chunks (via quality-gate)."""
    return _qg_sanitize_chunk(text)


_GROUNDEDNESS_CITATION_RE = re.compile(r"\[Doc:\s*[^\]]+\]")
_GROUNDEDNESS_STOPWORDS = frozenset(
    {
        "about", "after", "also", "always", "because", "been", "before",
        "being", "both", "could", "does", "each", "even", "every", "from",
        "have", "here", "into", "just", "like", "many", "might", "more",
        "most", "much", "never", "only", "other", "over", "really", "should",
        "some", "still", "such", "than", "that", "their", "them", "then",
        "there", "these", "they", "this", "those", "through", "very", "were",
        "what", "when", "where", "which", "while", "will", "with", "would",
        "your",
    }
)


def verify_groundedness(answer: str, chunks: list[str]) -> bool:
    """Verify answer tokens are grounded in authorized retrieved chunks."""
    if not chunks:
        logger.warning(
            "Groundedness check failed: no authorized chunks (answer_preview=%r)",
            (answer or "")[:160],
        )
        return False
    corpus = " ".join(chunks).lower()
    cleaned_answer = _GROUNDEDNESS_CITATION_RE.sub(" ", answer or "").lower()
    tokens = [
        t
        for t in re.findall(r"[a-z]{4,}", cleaned_answer)
        if t not in _GROUNDEDNESS_STOPWORDS
    ]
    if not tokens:
        return True
    matched = sum(1 for t in tokens if t in corpus)
    ratio = matched / len(tokens)
    if ratio < 0.3:
        logger.warning(
            "Groundedness check failed: ratio=%.3f (%d/%d tokens) chunks=%d answer_preview=%r",
            ratio,
            matched,
            len(tokens),
            len(chunks),
            (answer or "")[:160],
        )
        return False
    return True


def evaluate_rag_response(
    prompt: str,
    draft_answer: str,
    authorized_chunks: list[str],
    domain: str | None = None,
    check_groundedness: bool = True,
) -> GovernanceCheckResult:
    """Run moderation, injection sanitization, groundedness, PII, and domain checks.

    Delegates pattern matching to quality_gate.ai_governance.prompt_injection.
    """
    # Moderation via quality-gate guard.
    mod_result = _qg_scan_text(prompt)
    if not mod_result.allowed:
        mod_result_answer = _qg_scan_text(draft_answer)
        if not mod_result_answer.allowed:
            return GovernanceCheckResult(
                allowed=False,
                sanitized_text="[BLOCKED_BY_MODERATION]",
                grounded=False,
                blocked=True,
                blocked_message=_DEFAULT_BLOCKED_MESSAGE,
            )

    # Out-of-scope refusal (pre-generation check on the prompt)
    if is_out_of_scope(prompt):
        logger.info("Out-of-scope query detected, returning safe refusal: %r", prompt[:80])
        return GovernanceCheckResult(
            allowed=True,
            sanitized_text=get_safe_refusal(),
            grounded=True,
            blocked=True,
            blocked_message=get_safe_refusal(),
        )

    # Forbidden terms check on the draft answer - LOG ONLY, don't block
    # (blocking here prevents answer improvement from fixing the issue;
    # final forbidden terms check happens after all improvements in rag.py)
    forbidden_hits = check_forbidden_terms(draft_answer)
    if forbidden_hits:
        logger.warning(
            "RAG draft answer contains forbidden terms (%d hit(s)): %s — will be checked after improvement",
            len(forbidden_hits),
            "; ".join(hit for hit in forbidden_hits[:5]),
        )

    if check_groundedness:
        safe_chunks = [sanitize_untrusted_chunk(c) for c in authorized_chunks]
        if not verify_groundedness(draft_answer, safe_chunks):
            return GovernanceCheckResult(
                allowed=True,
                sanitized_text=(
                    "I do not have verified, authorized information to answer that."
                ),
                grounded=False,
            )

    sanitized = redact_pii(draft_answer)
    sanitized, contradiction_repairs = repair_contradictory_encouragement(sanitized)
    if contradiction_repairs:
        logger.info(
            "Repaired %d contradictory encouragement phrase(s) in RAG answer",
            contradiction_repairs,
        )
    leak_hits = detect_plumbing_language(sanitized)
    if leak_hits:
        logger.warning(
            "RAG answer narrated retrieval plumbing (%d hit(s)): %s",
            len(leak_hits),
            "; ".join(hit for hit in leak_hits[:3]),
        )
        sanitized = scrub_plumbing_language(sanitized)

    quote_violations = check_quoted_spans_verbatim(sanitized, authorized_chunks)
    if quote_violations:
        logger.warning(
            "RAG answer contains %d quoted span(s) not verbatim in authorized context",
            len(quote_violations),
        )
        for v in quote_violations[:3]:
            logger.warning("  Non-verbatim quote: %r", v["quoted_text"][:120])

    care_note: str | None = None
    if _care_notes_enabled() and sanitized.strip():
        level = detect_distress_level(prompt)
        if level:
            note = care_note_text(level)
            if note and note not in sanitized:
                if has_human_support_pointer(sanitized):
                    logger.info(
                        "Care note skipped: answer already includes a human-support "
                        "pointer (level=%s)",
                        level,
                    )
                else:
                    sanitized = _place_before_closing(sanitized, note)
                    care_note = note
                    logger.info("Care note appended to RAG answer (level=%s)", level)

    disclaimer = _DOMAIN_DISCLAIMERS.get(domain.lower()) if domain else None
    if disclaimer and disclaimer not in sanitized:
        sanitized = f"{sanitized}\n\n{disclaimer}"

    return GovernanceCheckResult(
        allowed=True,
        sanitized_text=sanitized,
        grounded=True,
        disclaimer=disclaimer,
        plumbing_leaks=len(leak_hits),
        care_note=care_note,
        quotation_violations=len(quote_violations),
    )
