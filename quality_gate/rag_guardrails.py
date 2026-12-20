"""Deterministic RAG grounding guardrails and RAG Triad evaluation engine.

Vendored from https://github.com/Kenono2000/quality-gate
"""

from __future__ import annotations

import hashlib
import os
import re
from typing import Any, Dict, List, Literal, Optional, Set, Tuple

from pydantic import BaseModel, ConfigDict, Field

from quality_gate.guardrails import TokenCircuitBreaker

COMMON_STOPWORDS: Set[str] = {
    "a",
    "about",
    "above",
    "after",
    "again",
    "against",
    "all",
    "am",
    "an",
    "and",
    "any",
    "are",
    "aren't",
    "as",
    "at",
    "be",
    "because",
    "been",
    "before",
    "being",
    "below",
    "between",
    "both",
    "but",
    "by",
    "can",
    "can't",
    "cannot",
    "could",
    "couldn't",
    "did",
    "didn't",
    "do",
    "does",
    "doesn't",
    "doing",
    "don't",
    "down",
    "during",
    "each",
    "few",
    "for",
    "from",
    "further",
    "had",
    "hadn't",
    "has",
    "hasn't",
    "have",
    "haven't",
    "having",
    "he",
    "he'd",
    "he'll",
    "he's",
    "her",
    "here",
    "here's",
    "hers",
    "herself",
    "him",
    "himself",
    "his",
    "how",
    "how's",
    "i",
    "i'd",
    "i'll",
    "i'm",
    "i've",
    "if",
    "in",
    "into",
    "is",
    "isn't",
    "it",
    "it's",
    "its",
    "itself",
    "let's",
    "me",
    "more",
    "most",
    "mustn't",
    "my",
    "myself",
    "no",
    "nor",
    "not",
    "of",
    "off",
    "on",
    "once",
    "only",
    "or",
    "other",
    "ought",
    "our",
    "ours",
    "ourselves",
    "out",
    "over",
    "own",
    "same",
    "shan't",
    "she",
    "she'd",
    "she'll",
    "she's",
    "should",
    "shouldn't",
    "so",
    "some",
    "such",
    "than",
    "that",
    "that's",
    "the",
    "their",
    "theirs",
    "them",
    "themselves",
    "then",
    "there",
    "there's",
    "these",
    "they",
    "they'd",
    "they'll",
    "they're",
    "they've",
    "this",
    "those",
    "through",
    "to",
    "too",
    "under",
    "until",
    "up",
    "very",
    "was",
    "wasn't",
    "we",
    "we'd",
    "we'll",
    "we're",
    "we've",
    "were",
    "weren't",
    "what",
    "what's",
    "when",
    "when's",
    "where",
    "where's",
    "which",
    "while",
    "who",
    "who's",
    "whom",
    "why",
    "why's",
    "with",
    "won't",
    "would",
    "wouldn't",
    "you",
    "you'd",
    "you'll",
    "you're",
    "you've",
    "your",
    "yours",
    "yourself",
    "yourselves",
    "tell",
    "please",
    "give",
    "show",
}

TOKEN_PATTERN = re.compile(r"[a-zA-Z0-9_\-\.]{2,}")
SENTENCE_SPLIT_PATTERN = re.compile(r"(?<=[.!?])\s+")


def extract_keywords(text: str) -> List[str]:
    """Extract significant lowercase keyword tokens, excluding common English stopwords."""
    if not text:
        return []
    tokens = TOKEN_PATTERN.findall(text.lower())
    return [t for t in tokens if len(t) > 2 and t not in COMMON_STOPWORDS]


def extract_sentences(text: str) -> List[str]:
    """Split text into sentences for sentence-level groundedness verification."""
    if not text:
        return []
    raw = SENTENCE_SPLIT_PATTERN.split(text.strip())
    return [s.strip() for s in raw if s and len(s.strip()) > 3]


def reorder_chunks_extremities(chunks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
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


class GroundingGuardrail:
    """
    Validates LLM-generated responses against strict grounding guardrails:
    - Explicit source citation format: [Doc: <Title>, Chunk <Index>]
    - Mandatory admission of unknown information when context is absent
    - Deterministic prefix-cached prompt assembly for KV cache reuse
    """

    CITATION_PATTERN = re.compile(r"\[Doc:\s*([^,\]]+),\s*Chunk\s*(\d+)\]")
    UNKNOWN_ADMISSION_PHRASES = [
        "i do not have sufficient information in the authorized documents",
        "no authorized documentation found",
        "not mentioned in the provided context",
        "insufficient information",
    ]
    DEFAULT_SYSTEM_PROMPT = (
        "Answer strictly from the authorized context below and cite every claim "
        "using [Doc: <Title>, Chunk <Index>]. If the context is insufficient, state "
        "that you do not have sufficient information in the authorized documents."
    )

    @classmethod
    def assemble_prefix_cached_prompt(
        cls,
        context_chunks_text: str,
        user_question: str,
        system_prefix: Optional[str] = None,
    ) -> dict:
        """
        Assemble a deterministic prefix-first prompt
        (`[STATIC SYSTEM + CONTEXT]` -> `[DYNAMIC TURN]`)
        with a SHA-256 `prefix_hash` for KV prefix-cache reuse.
        """
        prefix = (system_prefix or cls.DEFAULT_SYSTEM_PROMPT).strip()
        static_prefix = f"{prefix}\n\nAUTHORIZED CONTEXT:\n{context_chunks_text}"
        prefix_hash = hashlib.sha256(static_prefix.encode("utf-8")).hexdigest()[:16]
        full_prompt = f"{static_prefix}\n\nUSER QUESTION: {user_question}\nANSWER:"
        return {
            "prompt": full_prompt,
            "prefix_hash": prefix_hash,
            "static_prefix_tokens": TokenCircuitBreaker.estimate_tokens(static_prefix),
        }

    @classmethod
    def validate_response(cls, answer: str, context_chunks: List[dict]) -> dict:
        """Validate whether the response satisfies anti-hallucination and grounding rules."""
        lower = answer.lower()
        admitted_unknown = any(phrase in lower for phrase in cls.UNKNOWN_ADMISSION_PHRASES)
        citations = cls.CITATION_PATTERN.findall(answer)
        violations: List[str] = []

        if not admitted_unknown and not citations:
            violations.append(
                "Response lacks mandatory source citations [Doc: <Title>, Chunk <Index>] "
                "and did not admit unknown information."
            )

        available_titles = {
            c.get("title", "").strip().lower() for c in context_chunks if c.get("title")
        }
        if available_titles:
            for doc_title, _chunk_idx in citations:
                if doc_title.strip().lower() not in available_titles:
                    violations.append(
                        f"Cited document '{doc_title}' was not found in authorized context chunks."
                    )

        return {
            "grounded": len(violations) == 0,
            "admitted_unknown": admitted_unknown,
            "citations_found": citations,
            "violations": violations,
        }


class RAGTriadScore(BaseModel):
    """Structured evaluation scorecard across the core RAG Triad dimensions."""

    model_config = ConfigDict(extra="forbid")

    context_relevance: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description=(
            "Signal-to-noise ratio: fraction of query intent supported by "
            "retrieved chunks."
        ),
    )
    faithfulness: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Groundedness: fraction of claims verifiable against authorized context.",
    )
    answer_relevance: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Directness and specificity of the response relative to the prompt.",
    )
    composite_score: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Weighted composite index across all three triad metrics.",
    )
    status: Literal["PASS", "WARNING", "FAIL"] = Field(
        ...,
        description="Evaluation status (composite >= 0.70 and faithfulness >= 0.70 = PASS).",
    )
    diagnostics: List[str] = Field(
        default_factory=list,
        description="Diagnostic explanations, hallucination alerts, or tuning recommendations.",
    )


class RAGTriadEvaluator:
    """
    Deterministic RAG Triad evaluation engine.
    Computes Context Relevance, Faithfulness (Groundedness), and Answer Relevance.
    """

    PASS_THRESHOLD: float = 0.70
    WARNING_THRESHOLD: float = 0.45
    SAFE_REFUSAL_TEXT: str = (
        "I do not have sufficient information in the authorized documents to answer this question."
    )

    @classmethod
    def evaluate_context_relevance(
        cls,
        question: str,
        context_chunks: Optional[List[Dict[str, Any]]],
    ) -> Tuple[float, List[str]]:
        """Evaluate whether retrieved chunks contain the concepts needed to answer the question."""
        diagnostics: List[str] = []
        if not context_chunks:
            return 0.0, ["Zero authorized context chunks retrieved (empty context)."]

        q_terms = extract_keywords(question)
        if not q_terms:
            return 1.0, []

        q_term_set = set(q_terms)
        chunk_texts = [
            f"{c.get('title', '')} {c.get('content', '') or c.get('text', '')}".lower()
            for c in context_chunks
            if c
        ]
        combined_context = " ".join(chunk_texts)
        if not combined_context.strip():
            return 0.0, ["Retrieved chunks contained empty text."]

        matched_terms = {t for t in q_term_set if t in combined_context}
        term_coverage = len(matched_terms) / len(q_term_set)

        similarities = [
            float(c.get("similarity", 0.0))
            for c in context_chunks
            if c and c.get("similarity") is not None
        ]
        avg_sim = (sum(similarities) / len(similarities)) if similarities else 0.80

        raw_score = 0.70 * term_coverage + 0.30 * min(1.0, max(0.0, avg_sim))
        score = round(min(1.0, max(0.0, raw_score)), 3)

        if score < cls.WARNING_THRESHOLD:
            missing = sorted(q_term_set - matched_terms)
            diagnostics.append(
                (
                    f"Low Context Relevance ({score:.2f}): Query concepts missing from "
                    f"retrieved chunks: {missing[:5]}"
                )
            )
        elif score < cls.PASS_THRESHOLD:
            diagnostics.append(f"Moderate Context Relevance ({score:.2f}): Partial query coverage.")

        return score, diagnostics

    @classmethod
    def evaluate_faithfulness(
        cls,
        answer: str,
        context_chunks: Optional[List[Dict[str, Any]]],
    ) -> Tuple[float, List[str]]:
        """Evaluate whether every factual claim in the answer is grounded in retrieved context."""
        diagnostics: List[str] = []
        clean_answer = (answer or "").strip()
        if not clean_answer:
            return 0.0, ["Empty answer generated."]

        lower_ans = clean_answer.lower()
        is_refusal = any(
            phrase in lower_ans for phrase in GroundingGuardrail.UNKNOWN_ADMISSION_PHRASES
        )

        if not context_chunks:
            if is_refusal:
                return 1.0, [
                    (
                        "Faithful graceful refusal: model correctly declined to answer "
                        "ungrounded prompt."
                    )
                ]
            return 0.0, ["Hallucination risk: model answered without authorized context chunks."]

        if is_refusal:
            return 1.0, [
                "Model recognized authorized context does not contain sufficient information."
            ]

        citations = GroundingGuardrail.CITATION_PATTERN.findall(clean_answer)
        valid_pairs = {
            (str(c.get("title", "")).strip().lower(), str(c.get("chunk_index", 0)))
            for c in context_chunks
            if c
        }
        chunk_texts = [
            f"{c.get('title', '')} {c.get('content', '') or c.get('text', '')}".lower()
            for c in context_chunks
            if c
        ]
        combined_context = " ".join(chunk_texts)
        context_tokens = set(extract_keywords(combined_context))

        if not citations:
            citation_factor = 0.30
            diagnostics.append(
                "Missing explicit citations in format [Doc: <Title>, Chunk <Index>]."
            )
        else:
            valid_citations = [
                (title, idx)
                for title, idx in citations
                if (title.strip().lower(), str(idx).strip()) in valid_pairs
            ]
            citation_factor = (len(valid_citations) / len(citations)) if citations else 0.0
            if len(valid_citations) < len(citations):
                diagnostics.append(
                    (
                        "Hallucinated citation (title, chunk_index) pairs detected not "
                        "present in retrieved context."
                    )
                )

        sentences = extract_sentences(clean_answer)
        if not sentences:
            sentence_support = 1.0
        else:
            supported_sentences = 0
            for sent in sentences:
                sent_terms = extract_keywords(sent)
                if not sent_terms:
                    supported_sentences += 1
                    continue
                overlap = sum(1 for t in sent_terms if t in context_tokens)
                ratio = overlap / len(sent_terms)
                if ratio >= 0.40:
                    supported_sentences += 1
                else:
                    diagnostics.append(f"Potentially ungrounded claim: '{sent[:80]}...'")
            sentence_support = supported_sentences / len(sentences)

        raw_score = 0.40 * citation_factor + 0.60 * sentence_support
        score = round(min(1.0, max(0.0, raw_score)), 3)

        if score < cls.WARNING_THRESHOLD:
            diagnostics.append(
                f"High Hallucination Risk ({score:.2f}): Answer contains ungrounded claims."
            )
        elif score < cls.PASS_THRESHOLD:
            diagnostics.append(f"Moderate Faithfulness ({score:.2f}): Partial context grounding.")

        return score, diagnostics

    @classmethod
    def evaluate_answer_relevance(
        cls,
        question: str,
        answer: str,
        context_chunks: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[float, List[str]]:
        """Evaluate whether the answer directly addresses the user's prompt without drift."""
        diagnostics: List[str] = []
        clean_ans = (answer or "").strip()
        if not clean_ans:
            return 0.0, ["Empty answer generated."]

        lower_ans = clean_ans.lower()
        is_refusal = any(
            phrase in lower_ans for phrase in GroundingGuardrail.UNKNOWN_ADMISSION_PHRASES
        )

        if is_refusal and (not context_chunks or len(context_chunks) == 0):
            return 1.0, []

        q_terms = extract_keywords(question)
        if not q_terms:
            return 1.0, []

        a_terms = set(extract_keywords(clean_ans))
        matched = sum(1 for t in q_terms if t in a_terms)
        term_overlap = matched / len(q_terms)

        length_penalty = 1.0
        if len(clean_ans) < 15 and not is_refusal:
            length_penalty = 0.5
            diagnostics.append("Answer is too brief to address query adequately.")

        raw_score = 0.80 * term_overlap + 0.20 * length_penalty
        score = round(min(1.0, max(0.0, raw_score)), 3)

        if score < cls.WARNING_THRESHOLD:
            diagnostics.append(
                f"Low Answer Relevance ({score:.2f}): Answer drifts off-topic from question."
            )
        elif score < cls.PASS_THRESHOLD:
            diagnostics.append(f"Moderate Answer Relevance ({score:.2f}).")

        return score, diagnostics

    @classmethod
    def evaluate_triad(
        cls,
        question: str,
        answer: str,
        context_chunks: Optional[List[Dict[str, Any]]],
    ) -> RAGTriadScore:
        """Execute full RAG Triad evaluation and derive composite score and status."""
        cr_score, cr_diag = cls.evaluate_context_relevance(question, context_chunks)
        faith_score, faith_diag = cls.evaluate_faithfulness(answer, context_chunks)
        ar_score, ar_diag = cls.evaluate_answer_relevance(question, answer, context_chunks)

        all_diagnostics = cr_diag + faith_diag + ar_diag
        weighted_sum = (cr_score * 1.0) + (faith_score * 1.5) + (ar_score * 1.0)
        composite = round(weighted_sum / 3.5, 3)

        if composite >= cls.PASS_THRESHOLD and faith_score >= cls.PASS_THRESHOLD:
            status: Literal["PASS", "WARNING", "FAIL"] = "PASS"
        elif composite >= cls.WARNING_THRESHOLD and faith_score >= cls.WARNING_THRESHOLD:
            status = "WARNING"
        else:
            status = "FAIL"

        return RAGTriadScore(
            context_relevance=cr_score,
            faithfulness=faith_score,
            answer_relevance=ar_score,
            composite_score=composite,
            status=status,
            diagnostics=all_diagnostics,
        )

    @classmethod
    def enforce_grounding_gate(
        cls,
        question: str,
        answer: str,
        context_chunks: Optional[List[Dict[str, Any]]],
        strict: Optional[bool] = None,
        min_context_similarity: Optional[float] = None,
    ) -> Tuple[str, RAGTriadScore, bool]:
        """
        Application-layer grounding guardrail: evaluates the RAG Triad and, when `strict`
        (or `RAG_STRICT_GROUNDING_GATE=true`) is active, refuses ungrounded outputs.
        """
        triad = cls.evaluate_triad(question, answer, context_chunks)
        strict_mode = (
            strict
            if strict is not None
            else os.getenv("RAG_STRICT_GROUNDING_GATE", "true").lower() != "false"
        )
        sim_floor = (
            float(min_context_similarity)
            if min_context_similarity is not None
            else float(os.getenv("RAG_MIN_CONTEXT_SIMILARITY", "0.0") or "0.0")
        )
        low_confidence_retrieval = False
        if sim_floor > 0.0 and context_chunks:
            sims = [
                float(c["similarity"])
                for c in context_chunks
                if c and c.get("similarity") is not None
            ]
            if not sims:
                low_confidence_retrieval = True
                triad.diagnostics.append(
                    (
                        f"Application-layer confidence gate: chunks missing similarity "
                        f"scores (floor {sim_floor:.3f}, fail-closed)."
                    )
                )
            elif max(sims) < sim_floor:
                low_confidence_retrieval = True
                triad.diagnostics.append(
                    (
                        f"Application-layer confidence gate: max chunk similarity "
                        f"{max(sims):.3f} < floor {sim_floor:.3f}."
                    )
                )

        if strict_mode and (triad.status == "FAIL" or low_confidence_retrieval):
            return cls.SAFE_REFUSAL_TEXT, triad, True
        return answer, triad, False
