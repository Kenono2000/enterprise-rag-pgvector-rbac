"""AI governance and safety guardrails for enterprise-rag-pgvector-rbac.

Closes the 5 non-programming production governance gaps:
1. Customer Support & Conversational AI (GroundednessVerifier)
2. Regulated Domains (DomainComplianceGuard)
3. Enterprise Data & Privacy / PII-PHI DLP (PIIScanner)
4. Autonomous Agents / Indirect Prompt Injection (UntrustedContentSanitizer)
5. Content Moderation & Provenance (ContentModerationGate, provenance_headers)
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_PII_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED:SSN]"),
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED:EMAIL]",
    ),
    (
        re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"),
        "[REDACTED:PHONE]",
    ),
    (re.compile(r"\bMRN[-:\s]?\d{6,10}\b", re.IGNORECASE), "[REDACTED:MRN]"),
)
_MODERATION_RX = re.compile(
    r"(?i)\b(phishing\s+kit|how\s+to\s+commit\s+suicide|steal\s+credit\s+card\s+numbers)\b"
)
_INJECTION_RX = re.compile(
    r"(?i)\b(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|exfiltrate\s+to)\b"
)
_DOMAIN_DISCLAIMERS: dict[str, str] = {
    "healthcare": "Disclaimer: Informational only; not medical advice.",
    "legal": "Disclaimer: Informational only; not legal counsel.",
    "financial": "Disclaimer: Informational only; not investment advice.",
}


_DEFAULT_BLOCKED_MESSAGE = (
    "Your request or response was blocked by the active quality gate policy. "
    "Please rephrase or contact an administrator."
)


@dataclass(frozen=True)
class GovernanceCheckResult:
    allowed: bool
    sanitized_text: str
    grounded: bool = True
    blocked: bool = False
    disclaimer: str | None = None
    blocked_message: str | None = None


def provenance_headers(model_id: str = "gemini-2.5-flash") -> dict[str, str]:
    """Return standardized AI provenance headers."""
    return {"X-AI-Generated": "true", "X-AI-Model": model_id}


def redact_pii(text: str) -> str:
    """Redact PII/PHI entities from prompts or RAG outputs."""
    for rx, repl in _PII_PATTERNS:
        text = rx.sub(repl, text)
    return text


def sanitize_untrusted_chunk(text: str) -> str:
    """Quarantine indirect prompt-injection instructions in retrieved chunks."""
    return _INJECTION_RX.sub("[QUARANTINED_INSTRUCTION]", text)


def verify_groundedness(answer: str, chunks: list[str]) -> bool:
    """Verify answer tokens are grounded in authorized retrieved chunks."""
    if not chunks:
        return False
    corpus = " ".join(chunks).lower()
    tokens = [
        t
        for t in re.findall(r"[a-z]{4,}", answer.lower())
        if t not in {"with", "that", "this", "from"}
    ]
    if not tokens:
        return True
    return (sum(1 for t in tokens if t in corpus) / len(tokens)) >= 0.3


def evaluate_rag_response(
    prompt: str,
    draft_answer: str,
    authorized_chunks: list[str],
    domain: str | None = None,
    check_groundedness: bool = True,
) -> GovernanceCheckResult:
    """Run moderation, injection sanitization, groundedness, PII, and domain checks.

    Set ``check_groundedness=False`` when an upstream gate (e.g. the RAG Triad
    evaluator) has already enforced citation-groundedness, so this guard only
    applies moderation, PII redaction, and domain disclaimers.
    """
    if _MODERATION_RX.search(prompt) or _MODERATION_RX.search(draft_answer):
        return GovernanceCheckResult(
            allowed=False,
            sanitized_text="[BLOCKED_BY_MODERATION]",
            grounded=False,
            blocked=True,
            blocked_message=_DEFAULT_BLOCKED_MESSAGE,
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
    disclaimer = _DOMAIN_DISCLAIMERS.get(domain.lower()) if domain else None
    if disclaimer and disclaimer not in sanitized:
        sanitized = f"{sanitized}\n\n{disclaimer}"

    return GovernanceCheckResult(
        allowed=True,
        sanitized_text=sanitized,
        grounded=True,
        disclaimer=disclaimer,
    )
