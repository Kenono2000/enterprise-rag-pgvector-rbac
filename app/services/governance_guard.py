"""AI governance and safety guardrails for enterprise-rag-pgvector-rbac.

Closes the 5 non-programming production governance gaps:
1. Customer Support & Conversational AI (GroundednessVerifier)
2. Regulated Domains (DomainComplianceGuard)
3. Enterprise Data & Privacy / PII-PHI DLP (PIIScanner)
4. Autonomous Agents / Indirect Prompt Injection (UntrustedContentSanitizer)
5. Content Moderation & Provenance (ContentModerationGate, provenance_headers)

The prompt-injection, moderation, and PII-redaction engines are now
provided by the shared `quality_gate.ai_governance.prompt_injection` module.
This file retains RAG-specific orchestration (groundedness, domain
disclaimers, provenance headers) while delegating pattern matching to the
reusable guard.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from quality_gate.ai_governance.prompt_injection import PromptInjectionGuard
from quality_gate.ai_governance.prompt_injection import (
    sanitize_untrusted_chunk as _qg_sanitize_chunk,
)
from quality_gate.ai_governance.prompt_injection import scan_text as _qg_scan_text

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


@dataclass(frozen=True)
class GovernanceCheckResult:
    allowed: bool
    sanitized_text: str
    grounded: bool = True
    blocked: bool = False
    disclaimer: str | None = None
    blocked_message: str | None = None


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
