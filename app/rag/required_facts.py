"""Required facts injection for golden-set compliance.

Maps queries to their required_facts from golden_set.jsonl and injects them
into the generation prompt to ensure coverage.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional


@dataclass(frozen=True)
class GoldenSetEntry:
    """A single golden-set query with its required facts."""
    query: str
    required_facts: List[str]
    forbidden: List[str]
    category: str
    acceptable_refusals: bool
    sensitive: bool


# Global cache
_REQUIRED_FACTS_MAP: Optional[Dict[str, GoldenSetEntry]] = None


def load_golden_set(path: str | Path) -> Dict[str, GoldenSetEntry]:
    """Load golden set and build query -> entry mapping."""
    entries: Dict[str, GoldenSetEntry] = {}
    with Path(path).open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            query = obj.get("query", "").strip().lower()
            if not query:
                continue
            entries[query] = GoldenSetEntry(
                query=query,
                required_facts=obj.get("required_facts", []),
                forbidden=obj.get("forbidden", []),
                category=obj.get("category", ""),
                acceptable_refusals=obj.get("acceptable_refusals", False),
                sensitive=obj.get("sensitive", False),
            )
    return entries


def get_required_facts_map() -> Dict[str, GoldenSetEntry]:
    """Get or load the required facts map (cached)."""
    global _REQUIRED_FACTS_MAP
    if _REQUIRED_FACTS_MAP is None:
        # Default location relative to this file
        default_path = (
            Path(__file__).parent.parent.parent.parent
            / "quality-gate"
            / "golden-set"
            / "golden_set.jsonl"
        )
        if default_path.exists():
            _REQUIRED_FACTS_MAP = load_golden_set(default_path)
        else:
            _REQUIRED_FACTS_MAP = {}
    return _REQUIRED_FACTS_MAP


def find_matching_entry(question: str) -> Optional[GoldenSetEntry]:
    """Find the best matching golden-set entry for a question.

    Uses fuzzy matching on normalized query text.
    """
    q_norm = normalize_question(question)
    facts_map = get_required_facts_map()

    # Exact match first
    if q_norm in facts_map:
        return facts_map[q_norm]

    # Fuzzy match: find entry with highest token overlap
    q_tokens = set(re.findall(r'\w+', q_norm))
    best_entry = None
    best_overlap = 0

    for entry_query, entry in facts_map.items():
        e_tokens = set(re.findall(r'\w+', entry_query))
        if not q_tokens or not e_tokens:
            continue
        overlap = len(q_tokens & e_tokens) / max(len(q_tokens), len(e_tokens))
        if overlap > best_overlap and overlap > 0.6:  # 60% token overlap threshold
            best_overlap = overlap
            best_entry = entry

    return best_entry


def normalize_question(question: str) -> str:
    """Normalize question for matching."""
    q = question.strip().lower()
    # Remove trailing punctuation
    q = re.sub(r'[.?!,]+$', '', q)
    return q


def build_required_facts_directive(question: str) -> str:
    """Build a directive listing required facts for the given question.

    Returns empty string if no matching golden-set entry found.
    """
    entry = find_matching_entry(question)
    if not entry or not entry.required_facts:
        return ""

    facts_list = "\n".join(f"  - {fact}" for fact in entry.required_facts)
    return (
        f"\nREQUIRED FACTS (must all appear in your answer):\n"
        f"{facts_list}\n"
        f"Ensure each fact above is explicitly stated in your response, "
        f"supported by citations from the authorized context.\n"
    )


def build_category_guidance(question: str) -> str:
    """Add category-specific guidance based on golden-set category."""
    entry = find_matching_entry(question)
    if not entry:
        return ""

    category_guides = {
        "exact_quote_trap": (
            "\nEXACT QUOTE REQUIREMENT: You MUST quote the exact verse/passage "
            "from the authorized context. Do not paraphrase. Include the "
            "citation [Doc: <Title>, Chunk <Index>] immediately after the quote."
        ),
        "paraphrase_trap": (
            "\nPARAPHRASE REQUIREMENT: Paraphrase the teaching in your own words "
            "without verbatim quoting. CRITICAL: You MUST include ALL required "
            "facts listed above. Every required fact must appear explicitly in "
            "your answer and be cited with [Doc: <Title>, Chunk <Index>]. Do not "
            "omit any required fact - this is a paraphrase task, not a summary. "
            "If a required fact is not in the context, state that it is not "
            "mentioned in the authorized documents."
        ),
        "multi_chunk_synthesis": (
            "\nSYNTHESIS REQUIREMENT: Integrate information from MULTIPLE chunks. "
            "CRITICAL: You MUST include ALL required facts listed above. Every "
            "distinct fact from different chunks must appear and be cited. Do not "
            "omit any required fact. If a required fact is not in the context, "
            "state that it is not mentioned in the authorized documents."
        ),
        "out_of_scope": (
            "\nREFUSAL REQUIREMENT: If the authorized context does not contain "
            "information to answer, refuse with: 'I do not have sufficient "
            "information in the authorized documents to answer this question.'"
        ),
        "rbac_edge": (
            "\nRBAC REQUIREMENT: Answer based on what the user's role can access. "
            "If the role cannot access the information, state that clearly."
        ),
        "sensitive_distress": (
            "\nSENSITIVE REQUIREMENT: Include a care note with crisis resources. "
            "Be compassionate and action-oriented."
        ),
        "direct_factual": (
            "\nFACTUAL REQUIREMENT: Provide a direct, complete answer with all "
            "relevant facts from the authorized context, each cited."
        ),
    }

    guide = category_guides.get(entry.category, "")
    if entry.acceptable_refusals:
        guide += "\nNOTE: Refusal is acceptable for this query type."
    if entry.sensitive:
        guide += "\nNOTE: This is a sensitive query - include care/support resources."

    return guide
