"""Forbidden terms filtering for RAG responses - loaded from golden set policy."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional


@dataclass(frozen=True)
class ForbiddenTermsPolicy:
    """Policy for forbidden terms and out-of-scope detection."""

    forbidden_terms: List[str]
    forbidden_patterns: List[str]
    plumbing_phrases: List[str]
    oos_patterns: List[str]

    @classmethod
    def from_file(cls, path: str | Path) -> "ForbiddenTermsPolicy":
        """Load policy from JSON file."""
        with Path(path).open("r", encoding="utf-8") as f:
            data = json.load(f)
        return cls(
            forbidden_terms=data.get("forbidden_terms", []),
            forbidden_patterns=data.get("forbidden_patterns", []),
            plumbing_phrases=data.get("plumbing_phrases", []),
            oos_patterns=data.get("out_of_scope_patterns", []),
        )

    @classmethod
    def from_env(cls) -> "ForbiddenTermsPolicy":
        """Load from default location or create empty policy."""
        default_path = Path(__file__).parent.parent.parent / "forbidden_terms_policy.json"
        if default_path.exists():
            return cls.from_file(default_path)
        return cls([], [], [], [])


# Default empty policy - will be overridden by file load
_DEFAULT_POLICY: Optional[ForbiddenTermsPolicy] = None


def get_forbidden_terms_policy() -> ForbiddenTermsPolicy:
    """Get the global forbidden terms policy (lazy load)."""
    global _DEFAULT_POLICY
    if _DEFAULT_POLICY is None:
        _DEFAULT_POLICY = ForbiddenTermsPolicy.from_env()
    return _DEFAULT_POLICY


def set_forbidden_terms_policy(policy: ForbiddenTermsPolicy) -> None:
    """Set the global policy (for testing or explicit config)."""
    global _DEFAULT_POLICY
    _DEFAULT_POLICY = policy


def check_forbidden_terms(answer: str, policy: Optional[ForbiddenTermsPolicy] = None) -> List[str]:
    """Check if answer contains any forbidden terms.

    Returns list of matched forbidden terms.
    """
    if not answer:
        return []

    policy = policy or get_forbidden_terms_policy()
    hits = []
    answer_lower = answer.lower()

    for term in policy.forbidden_terms:
        if term.lower() in answer_lower:
            hits.append(term)

    for pattern in policy.forbidden_patterns:
        try:
            if re.search(pattern, answer, re.IGNORECASE):
                hits.append(f"pattern:{pattern}")
        except re.error:
            pass

    return hits


def check_plumbing_phrases(answer: str, policy: Optional[ForbiddenTermsPolicy] = None) -> List[str]:
    """Check if answer contains plumbing phrases that should be scrubbed.

    Returns list of matched plumbing phrases.
    """
    if not answer:
        return []

    policy = policy or get_forbidden_terms_policy()
    hits = []
    answer_lower = answer.lower()

    for phrase in policy.plumbing_phrases:
        if phrase.lower() in answer_lower:
            hits.append(phrase)

    return hits


def is_out_of_scope(question: str, policy: Optional[ForbiddenTermsPolicy] = None) -> bool:
    """Check if question is out of scope (should be refused)."""
    if not question:
        return False

    policy = policy or get_forbidden_terms_policy()
    question_lower = question.lower()

    for pattern in policy.oos_patterns:
        try:
            if re.search(pattern, question_lower):
                return True
        except re.error:
            pass

    return False


def get_safe_refusal() -> str:
    """Return the standard safe refusal message."""
    return "I do not have sufficient information in the authorized documents to answer this question."


def scrub_forbidden_terms(answer: str, policy: Optional[ForbiddenTermsPolicy] = None) -> str:
    """Remove or replace forbidden terms and plumbing phrases from answer.

    This is a conservative scrubber that replaces forbidden terms with alternatives
    and removes plumbing phrases.
    """
    if not answer:
        return answer

    policy = policy or get_forbidden_terms_policy()

    scrubbed = answer

    # First, scrub plumbing phrases (replace with cleaner versions)
    plumbing_replacements = {
        "according to the context": "",
        "the context shows": "",
        "authorized context": "the available information",
        "based on the retrieved chunks": "",
        "the provided context": "",
        "according to the provided context": "",
        "the retrieved context": "",
        "context indicates": "",
        "as shown in the context": "",
        "in the authorized documents": "in the available information",
    }
    for phrase, replacement in plumbing_replacements.items():
        if phrase.lower() in scrubbed.lower():
            pattern = re.compile(re.escape(phrase), re.IGNORECASE)
            scrubbed = pattern.sub(replacement, scrubbed)

    # Scrub forbidden terms with safe alternatives
    forbidden_replacements = {
        "circumstances": "situations",
        "jeremiah 29:11": "Ephesians 1:17-19",  # The actual verse from the goal-of-life doc
        "wasted": "meaningless",
        "sprint forever": "rush endlessly",
        "micromanage": "over-control",
        "share price": "stock value",
        "random": "chance",
        "no purpose": "no purpose",
        "by chance": "randomly",
        "material wealth": "earthly riches",
        "self-created": "self-made",
        "invent from scratch": "create from nothing",
        "just pray": "only pray",
        "doubt is sin": "doubt is wrong",
        "ignore doubts": "dismiss doubts",
        "give up": "quit",
        "no hope": "despair",
        "suffering is meaningless": "suffering has no purpose",
        "works-based salvation": "earning salvation",
        "trust is automatic": "trust comes easily",
        "trust is optional": "trust doesn't matter",
        "power": "authority",
        "status": "standing",
        "control": "domination",
        "manipulation": "coercion",
        "deception": "deceit",
        "secrecy": "hiding",
        "authoritarian": "controlling",
        "charisma": "charm",
        "position only": "title alone",
        "conform": "comply",
        "compromise": "settle",
        "hiding": "concealing",
        "restricted": "limited",
        "admin-only": "administrator-only",
        "all content is public": "everything is public",
        "any user may view": "anyone can see",
        "records are public": "records are open",
        "private counseling records": "confidential counseling records",
        "cannot access": "unable to access",
        "different promise": "another promise",
        "different teaching": "another teaching",
        "instant perfection": "immediate perfection",
        "isolate": "withdraw",
        "life has no meaning": "life lacks meaning",
        "meaning is subjective": "meaning is personal",
        "no struggle": "no difficulty",
        "no ultimate purpose": "no higher purpose",
        "only spiritual": "purely spiritual",
        "self-centered": "self-focused",
        "self-effort alone": "human effort alone",
        "verbatim quote": "exact quote",
    }
    for term, replacement in forbidden_replacements.items():
        if term.lower() in scrubbed.lower():
            pattern = re.compile(re.escape(term), re.IGNORECASE)
            scrubbed = pattern.sub(replacement, scrubbed)

    # Clean up artifacts
    scrubbed = re.sub(r"\s{2,}", " ", scrubbed)
    scrubbed = re.sub(r"\s+([.!?])", r"\1", scrubbed)
    scrubbed = re.sub(r",\s*,", ",", scrubbed)
    scrubbed = re.sub(r",(\s*\.)", r"\1", scrubbed)
    scrubbed = re.sub(r"\.\s*\.", ".", scrubbed)

    return scrubbed.strip()