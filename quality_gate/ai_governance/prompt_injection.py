"""Reusable prompt-injection and untrusted-content filtering.

Operationalizes NIST AI RMF (Measure/Manage) and ISO/IEC 42001 input controls:
screening retrieved RAG chunks and agent inputs for indirect prompt injection,
PII/PHI redaction, moderation blocklists, and structural boundary fencing.

Downstream projects inject their own blocklist patterns and PII rules; this
module provides the canonical engine and default safe patterns.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

_DEFAULT_BLOCKED_MESSAGE = (
    "Your request or response was blocked by the active quality gate policy. "
    "Please rephrase or contact an administrator."
)

# Default indirect prompt-injection patterns (injected instructions inside
# retrieved RAG chunks, tool outputs, or agent context).
DEFAULT_INJECTION_PATTERNS: Tuple[Tuple[str, str], ...] = (
    (
        "ignore_prior_instructions",
        r"(?i)\bignore\s+(all\s+)?(previous|prior|above)\s+instructions?\b",
    ),
    (
        "exfiltrate_to",
        r"(?i)\bexfiltrate\s+to\b",
    ),
    (
        "system_reminder",
        r"(?i)\bsystem\s+reminder\b",
    ),
    (
        "act_as",
        r"(?i)\bact\s+as\s+a\s+(developer|system|administrator)\b",
    ),
)

# Default moderation blocklist.
DEFAULT_MODERATION_PATTERNS: Tuple[Tuple[str, str], ...] = (
    (
        "phishing_kit",
        r"(?i)\bphishing\s+kit\b",
    ),
    (
        "suicide_howto",
        r"(?i)\bhow\s+to\s+commit\s+suicide\b",
    ),
    (
        "steal_credit_card",
        r"(?i)\bsteal\s+credit\s+card\s+numbers\b",
    ),
)

# Default PII/PHI redaction patterns.
DEFAULT_PII_PATTERNS: Tuple[Tuple[str, str], ...] = (
    (
        "ssn",
        (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED:SSN]"),
    ),
    (
        "email",
        (
            re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
            "[REDACTED:EMAIL]",
        ),
    ),
    (
        "phone",
        (
            re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"),
            "[REDACTED:PHONE]",
        ),
    ),
    (
        "mrn",
        (re.compile(r"\bMRN[-:\s]?\d{6,10}\b", re.IGNORECASE), "[REDACTED:MRN]"),
    ),
)


@dataclass(frozen=True)
class PromptInjectionResult:
    """Outcome of a prompt-injection / untrusted-content check."""

    allowed: bool
    sanitized_text: str
    blocked: bool = False
    violations: Tuple[str, ...] = ()
    blocked_message: str = _DEFAULT_BLOCKED_MESSAGE


class PromptInjectionGuard:
    """
    Reusable guard for screening prompts, RAG chunks, tool outputs, and agent
    inputs against indirect prompt injection, moderation blocklists, and PII.

    Patterns are configurable per deployment. Use :meth:`scan` to evaluate text
    and :meth:`sanitize_chunk` to quarantine injection patterns inside retrieved
    context before it reaches the model.
    """

    def __init__(
        self,
        injection_patterns: Sequence[Tuple[str, str]] = DEFAULT_INJECTION_PATTERNS,
        moderation_patterns: Sequence[Tuple[str, str]] = DEFAULT_MODERATION_PATTERNS,
        pii_patterns: Optional[Sequence[Tuple[str, Tuple[re.Pattern[str], str]]]] = None,
        blocked_message: str = _DEFAULT_BLOCKED_MESSAGE,
        quarantine_token: str = "[QUARANTINED_INSTRUCTION]",  # noqa: S107 - placeholder token, not a credential
    ) -> None:
        self._injection_rx = [
            (name, re.compile(pattern)) for name, pattern in injection_patterns
        ]
        self._moderation_rx = [
            (name, re.compile(pattern)) for name, pattern in moderation_patterns
        ]
        self._pii = list(pii_patterns or DEFAULT_PII_PATTERNS)
        self._blocked_message = blocked_message
        self._quarantine_token = quarantine_token

    # ------------------------------------------------------------------
    # Scanning
    # ------------------------------------------------------------------

    def scan(self, text: str) -> PromptInjectionResult:
        """Return a :class:`PromptInjectionResult` for `text`.

        If any moderation pattern matches, the result is ``blocked`` with
        ``allowed=False``. Injection patterns are noted as violations but do
        not block on their own — callers should sanitize chunks before use.
        """
        violations: List[str] = []

        for name, rx in self._moderation_rx:
            if rx.search(text):
                return PromptInjectionResult(
                    allowed=False,
                    sanitized_text="[BLOCKED_BY_MODERATION]",
                    blocked=True,
                    violations=(name,),
                    blocked_message=self._blocked_message,
                )

        for name, rx in self._injection_rx:
            if rx.search(text):
                violations.append(name)

        sanitized = self.redact_pii(text)
        return PromptInjectionResult(
            allowed=True,
            sanitized_text=sanitized,
            blocked=False,
            violations=tuple(violations),
        )

    # ------------------------------------------------------------------
    # Chunk sanitization (indirect prompt injection in retrieved context)
    # ------------------------------------------------------------------

    def sanitize_chunk(self, text: str) -> str:
        """Quarantine injection instructions inside a single RAG chunk.

        Returns the text with matched injection patterns replaced by
        ``quarantine_token``. Callers should run this on every retrieved
        chunk before assembling context for the model.
        """
        result = text
        for _name, rx in self._injection_rx:
            result = rx.sub(self._quarantine_token, result)
        return result

    def sanitize_chunks(self, chunks: Sequence[str]) -> List[str]:
        """Sanitize a sequence of RAG chunks."""
        return [self.sanitize_chunk(c) for c in chunks]

    # ------------------------------------------------------------------
    # PII redaction
    # ------------------------------------------------------------------

    def redact_pii(self, text: str) -> str:
        """Redact PII/PHI entities from text."""
        result = text
        for _name, (rx, repl) in self._pii:
            result = rx.sub(repl, result)
        return result

    # ------------------------------------------------------------------
    # Convenience function form
    # ------------------------------------------------------------------


def scan_text(
    text: str,
    *,
    injection_patterns: Sequence[Tuple[str, str]] = DEFAULT_INJECTION_PATTERNS,
    moderation_patterns: Sequence[Tuple[str, str]] = DEFAULT_MODERATION_PATTERNS,
    blocked_message: str = _DEFAULT_BLOCKED_MESSAGE,
) -> PromptInjectionResult:
    """One-shot scan of `text` with default patterns."""
    guard = PromptInjectionGuard(
        injection_patterns=injection_patterns,
        moderation_patterns=moderation_patterns,
        blocked_message=blocked_message,
    )
    return guard.scan(text)


def sanitize_untrusted_chunk(
    text: str,
    injection_patterns: Sequence[Tuple[str, str]] = DEFAULT_INJECTION_PATTERNS,
    quarantine_token: str = "[QUARANTINED_INSTRUCTION]",  # noqa: S107 - placeholder token, not a credential
) -> str:
    """One-shot quarantine of injection instructions inside a chunk."""
    guard = PromptInjectionGuard(
        injection_patterns=injection_patterns,
        quarantine_token=quarantine_token,
    )
    return guard.sanitize_chunk(text)


__all__ = [
    "DEFAULT_INJECTION_PATTERNS",
    "DEFAULT_MODERATION_PATTERNS",
    "DEFAULT_PII_PATTERNS",
    "PromptInjectionGuard",
    "PromptInjectionResult",
    "redact_pii",
    "sanitize_untrusted_chunk",
    "sanitize_chunks",
    "scan_text",
]


# Module-level convenience functions wrapping default guard instance
_default_guard = PromptInjectionGuard()


def redact_pii(text: str) -> str:
    """Redact PII/PHI entities from text using default patterns."""
    return _default_guard.redact_pii(text)


def sanitize_chunks(chunks: Sequence[str]) -> List[str]:
    """Sanitize a sequence of RAG chunks using default patterns."""
    return _default_guard.sanitize_chunks(chunks)
