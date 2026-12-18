"""
app/rag/context.py
------------------
Context Engineering pipeline for the Zero-Trust Enterprise RAG platform.

Implements the "Context Engineering" discipline — the successor to ad-hoc prompt
templating — as a deterministic, testable pipeline:

    1. ASSEMBLE  — convert authorized retrieval chunks into grounded context text.
    2. CACHE     — build a deterministic static-prefix prompt whose SHA-256 prefix hash
                  enables cross-turn KV prefix-cache hits on OpenAI / Gemini.
    3. COMPACT   — token-bound context compaction when the authorized context exceeds
                  the per-request context budget, keeping the highest-similarity chunks.

All steps are deterministic and offline-testable; no network or LLM calls are made.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict

from agent.guardrails import GroundingGuardrail, TokenCircuitBreaker

logger = logging.getLogger(__name__)


class ContextAssemblyResult(BaseModel):
    """Deterministic outcome of context assembly for a single RAG turn."""

    model_config = ConfigDict(extra="forbid")

    context_chunks: List[Dict[str, Any]]
    context_text: str
    compacted: bool
    context_tokens: int
    prefix_hash: str
    static_prefix_tokens: int
    prompt: str
    citations_required: bool
    quarantined_chunks: int = 0
    secrets_redacted: int = 0


class ContextAssembler:
    """Deterministic context assembly, token-bounded compaction, and prefix-cached prompt builder."""

    DEFAULT_MAX_CONTEXT_TOKENS: int = 4000

    # ------------------------------------------------------------------
    # Step 1 — Assemble & Attention Optimization
    # ------------------------------------------------------------------
    @staticmethod
    def _chunk_trust_tier(chunk: Optional[Dict[str, Any]]) -> str:
        """Extract ingestion provenance trust tier ('verified', 'quarantined', or 'blocked')."""
        if not chunk:
            return "verified"
        meta = chunk.get("metadata") or {}
        prov = meta.get("provenance") if isinstance(meta, dict) else None
        tier = (prov.get("trust_tier") if isinstance(prov, dict) else None) or chunk.get("trust_tier")
        return str(tier or "verified").lower()

    @classmethod
    def chunk_to_line(cls, chunk: Optional[Dict[str, Any]]) -> str:
        if not chunk:
            return ""
        title = str(chunk.get("title") or chunk.get("document_id") or "Document").strip()
        chunk_index = int(chunk.get("chunk_index") or 0)
        content = str(chunk.get("content") or chunk.get("text") or "").strip()
        trust_tier = cls._chunk_trust_tier(chunk)
        from agent.quality_control import PromptInjectionSanitizer, SecretScanner

        redacted = SecretScanner.redact_secrets(content)
        cleaned = PromptInjectionSanitizer.neutralize_exfiltration_markdown(
            PromptInjectionSanitizer.strip_invisible_chars(redacted)
        )
        if trust_tier == "quarantined" or PromptInjectionSanitizer.detect(redacted):
            logger.warning(
                "Quarantined or injection-flagged RAG chunk title=%r chunk=%d tier=%s",
                title,
                chunk_index,
                trust_tier,
            )
            content = PromptInjectionSanitizer.fence_untrusted_text(cleaned, source=f"rag_{title}_c{chunk_index}")
        else:
            content = cleaned
        return f"[Doc: {title}, Chunk {chunk_index}]:\n{content}"

    @classmethod
    def reorder_chunks_extremities(cls, chunks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Reorder ranked chunks to place highest-similarity evidence at the extremities
        (beginning and end) of the prompt to mitigate attention decay ('lost in the middle').
        Pattern: [rank_1, rank_3, rank_5, ..., rank_4, rank_2]
        """
        if len(chunks) <= 2:
            return list(chunks)
        front: List[Dict[str, Any]] = []
        back: List[Dict[str, Any]] = []
        for idx, chunk in enumerate(chunks):
            if idx % 2 == 0:
                front.append(chunk)
            else:
                back.insert(0, chunk)
        return front + back

    @classmethod
    def assemble_context_text(
        cls,
        context_chunks: Optional[List[Dict[str, Any]]],
        optimize_attention: bool = False,
    ) -> str:
        valid_chunks = [c for c in (context_chunks or []) if c]
        if optimize_attention and len(valid_chunks) > 2:
            valid_chunks = cls.reorder_chunks_extremities(valid_chunks)
        lines = [cls.chunk_to_line(c) for c in valid_chunks]
        return "\n\n".join(line for line in lines if line)

    # ------------------------------------------------------------------
    # Step 3 — Compact (deterministic, similarity-ranked, token-bounded)
    # ------------------------------------------------------------------
    @classmethod
    def _compact(cls, context_chunks: List[Dict[str, Any]], max_context_tokens: int) -> List[Dict[str, Any]]:
        kept: List[Dict[str, Any]] = []
        accumulated = ""
        budget = max(1, int(max_context_tokens))
        ordered = sorted(
            (c for c in context_chunks if c),
            key=lambda c: (0 if cls._chunk_trust_tier(c) != "quarantined" else 1, -float(c.get("similarity") or 0.0)),
        )
        for chunk in ordered:
            line = cls.chunk_to_line(chunk)
            candidate = f"{accumulated}\n\n{line}" if accumulated else line
            if kept and TokenCircuitBreaker.estimate_tokens(candidate) > budget:
                break
            accumulated = candidate
            kept.append(chunk)
        return kept

    # ------------------------------------------------------------------
    # Orchestration — ASSEMBLE -> CACHE -> COMPACT
    # ------------------------------------------------------------------
    @classmethod
    def assemble(
        cls,
        context_chunks: Optional[List[Dict[str, Any]]],
        question: str,
        max_context_tokens: Optional[int] = None,
        optimize_attention: bool = False,
        audience_type: Optional[str] = None,
    ) -> ContextAssemblyResult:
        budget = int(max_context_tokens) if max_context_tokens is not None else cls.DEFAULT_MAX_CONTEXT_TOKENS
        kept = [dict(c) for c in (context_chunks or []) if c]
        context_text = cls.assemble_context_text(kept, optimize_attention=optimize_attention)
        compacted = False
        if kept and TokenCircuitBreaker.estimate_tokens(context_text) > budget:
            kept = cls._compact(kept, budget)
            context_text = cls.assemble_context_text(kept, optimize_attention=optimize_attention)
            compacted = True
        context_tokens = TokenCircuitBreaker.estimate_tokens(context_text)
        from agent.quality_control import PromptInjectionSanitizer, SecretScanner

        quarantined_chunks = sum(
            1
            for c in kept
            if cls._chunk_trust_tier(c) == "quarantined"
            or PromptInjectionSanitizer.detect(str(c.get("content") or c.get("text") or ""))
        )
        secrets_redacted = sum(
            1
            for c in kept
            if SecretScanner.redact_secrets(str(c.get("content") or c.get("text") or ""))
            != str(c.get("content") or c.get("text") or "")
        )
        bundle = GroundingGuardrail.build_prefix_cached_prompt(
            context_chunks_text=context_text,
            user_question=question,
            audience_type=audience_type,
        )
        return ContextAssemblyResult(
            context_chunks=kept,
            context_text=context_text,
            compacted=compacted,
            context_tokens=context_tokens,
            prefix_hash=bundle["prefix_hash"],
            static_prefix_tokens=bundle["static_prefix_tokens"],
            prompt=bundle["prompt"],
            citations_required=bool(kept),
            quarantined_chunks=quarantined_chunks,
            secrets_redacted=secrets_redacted,
        )


def assemble_context(
    context_chunks: Optional[List[Dict[str, Any]]],
    question: str,
    max_context_tokens: Optional[int] = None,
    optimize_attention: bool = False,
) -> ContextAssemblyResult:
    """Convenience wrapper for the Context Assembler pipeline."""
    return ContextAssembler.assemble(
        context_chunks,
        question,
        max_context_tokens=max_context_tokens,
        optimize_attention=optimize_attention,
    )
