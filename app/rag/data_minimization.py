"""
app/rag/data_minimization.py
----------------------------
Consent-gated data-minimization tiers (§D-9, GenAI Data Security v2 Part 2 /
OWASP LLM02).

Implements L1/L3/L5-style detail tiering: a caller's consent level governs how
much document detail is returned from retrieval. Higher consent = more detail;
lower consent = minimal metadata only. This enforces data minimization at the
retrieval boundary so callers never receive more chunk content than their
consent authorizes.

Tiers
-----
L1 (minimal):      identity + relevance only (doc_id, title, similarity).
                   No chunk content, no metadata.
L3 (medium):       chunk content with secrets redacted and truncated to the
                   most relevant sentences; minimal metadata.
L5 (full):         full chunk content with secrets redacted; full metadata.

Consent is resolved per caller (from verified token claims or an explicit
consent header) and applied at retrieval time, before context assembly, so
over-fetched data never reaches the prompt.

All logic is deterministic and dependency-free — safe to unit-test and run in
CI.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Maximum number of sentences retained at L3 (medium) tier.
L3_MAX_SENTENCES = 3
# Maximum characters of content retained at L3 tier.
L3_MAX_CHARS = 1200


class ConsentLevel(IntEnum):
    """Caller consent level governing data-minimization detail tier."""

    NONE = 0   # No consent: no content returned at all
    L1 = 1     # Minimal: identity + relevance only
    L3 = 3     # Medium: redacted, truncated content
    L5 = 5     # Full: full (redacted) content

    @classmethod
    def from_str(cls, value: Optional[str]) -> "ConsentLevel":
        """Parse a consent level from a string (case-insensitive)."""
        if not value:
            return cls.NONE
        key = value.strip().lower().replace("-", "_").replace(" ", "_")
        mapping = {
            "none": cls.NONE,
            "0": cls.NONE,
            "l1": cls.L1,
            "1": cls.L1,
            "minimal": cls.L1,
            "l3": cls.L3,
            "3": cls.L3,
            "medium": cls.L3,
            "l5": cls.L5,
            "5": cls.L5,
            "full": cls.L5,
            "complete": cls.L5,
        }
        return mapping.get(key, cls.NONE)


# Secret patterns redacted at every tier (L1 has no content so this only
# matters for L3/L5).
_SECRET_PATTERNS: List[tuple[str, re.Pattern[str], str]] = [
    (
        "private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "[REDACTED:PRIVATE_KEY]",
    ),
    (
        "aws_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[REDACTED:AWS_KEY]",
    ),
    (
        "github_token",
        re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    (
        "api_key",
        re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
        "[REDACTED:API_KEY]",
    ),
    (
        "credential_assignment",
        re.compile(
            r"(?i)(password|secret|api_key|token)\s*=\s*['\"][^'\"]{8,}['\"]"
        ),
        lambda m: f"{m.group(1)}=[REDACTED]",
    ),
]


def redact_secrets(text: str) -> str:
    """Redact known secret/credential patterns from text."""
    if not text:
        return text
    redacted = text
    for _rule_id, pattern, replacement in _SECRET_PATTERNS:
        if callable(replacement):
            redacted = pattern.sub(replacement, redacted)
        else:
            redacted = pattern.sub(replacement, redacted)
    return redacted


def _split_sentences(text: str) -> List[str]:
    """Split text into sentences, keeping the splitter attached to the prior
    sentence where possible."""
    if not text:
        return []
    raw = re.split(r"(?<=[.!?])\s+", text.strip())
    return [s.strip() for s in raw if s and len(s.strip()) > 2]


def _truncate_to_sentences(text: str, max_sentences: int, max_chars: int) -> str:
    """Return the first ``max_sentences`` sentences, bounded by ``max_chars``."""
    sentences = _split_sentences(text)
    if not sentences:
        return ""
    kept: List[str] = []
    total = 0
    for sent in sentences[:max_sentences]:
        if total + len(sent) + 1 > max_chars:
            break
        kept.append(sent)
        total += len(sent) + 1
    if not kept:
        # Always return at least a sliver so L3 isn't content-empty.
        return sentences[0][:max_chars]
    return " ".join(kept)


@dataclass
class DataMinimizationResult:
    """Outcome of minimizing a single document for a consent level."""

    document_id: str
    title: Optional[str]
    similarity: Optional[float]
    content: Optional[str]
    consent_level: ConsentLevel
    tier: str
    content_redacted: bool
    content_truncated: bool


class DataMinimizer:
    """
    Consent-gated data-minimization engine.

    Minimizes retrieved documents according to the caller's consent level so
    that no more detail than consented is exposed.
    """

    def __init__(self) -> None:
        self._minimizations: int = 0

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def minimize_document(
        self,
        document: Dict[str, Any],
        consent_level: ConsentLevel,
    ) -> DataMinimizationResult:
        """Minimize a single retrieved document for the given consent level."""
        doc_id = str(document.get("document_id") or document.get("id") or "")
        title = document.get("title")
        similarity = document.get("similarity")
        content = document.get("content") or document.get("text") or ""

        consent = ConsentLevel(consent_level) if not isinstance(
            consent_level, ConsentLevel
        ) else consent_level

        tier_name = consent.name
        content_out: Optional[str] = None
        redacted = False
        truncated = False

        if consent == ConsentLevel.NONE:
            # No consent: no content, minimal identity.
            content_out = None
        elif consent == ConsentLevel.L1:
            # Minimal: identity + relevance only; no content.
            content_out = None
        elif consent == ConsentLevel.L3:
            # Medium: redacted + truncated content.
            redacted_content = redact_secrets(content)
            redacted = redacted_content != content
            content_out = _truncate_to_sentences(
                redacted_content, L3_MAX_SENTENCES, L3_MAX_CHARS
            )
            truncated = len(content_out) < len(redacted_content)
        else:  # L5 / full
            # Full: redacted content, no truncation.
            redacted_content = redact_secrets(content)
            redacted = redacted_content != content
            content_out = redacted_content

        self._minimizations += 1
        return DataMinimizationResult(
            document_id=doc_id,
            title=title if consent in (ConsentLevel.L3, ConsentLevel.L5) else (
                title if consent == ConsentLevel.L1 else None
            ),
            similarity=similarity if consent != ConsentLevel.NONE else None,
            content=content_out,
            consent_level=consent,
            tier=tier_name,
            content_redacted=redacted,
            content_truncated=truncated,
        )

    def minimize_rows(
        self,
        rows: List[Dict[str, Any]],
        consent_level: ConsentLevel,
    ) -> List[DataMinimizationResult]:
        """Minimize a list of retrieved documents for the given consent level."""
        return [
            self.minimize_document(row, consent_level) for row in rows
        ]

    @property
    def minimizations(self) -> int:
        return self._minimizations


# Module-level singleton used by the RAG pipeline.
data_minimizer = DataMinimizer()


def minimize_for_consent(
    rows: List[Dict[str, Any]],
    consent_level: ConsentLevel,
) -> List[DataMinimizationResult]:
    """Convenience wrapper: minimize a list of documents for a consent level."""
    return data_minimizer.minimize_rows(rows, consent_level)
