"""
app/rag/evaluator.py
--------------------
Quantitative RAG Triad Evaluation and Hallucination Diagnostic Engine.

Re-exports the deterministic RAG Triad evaluator from `quality_gate.rag_guardrails`.
"""

from __future__ import annotations

from quality_gate.rag_guardrails import (
    COMMON_STOPWORDS,
    SENTENCE_SPLIT_PATTERN,
    TOKEN_PATTERN,
    RAGTriadEvaluator,
    RAGTriadScore,
    extract_keywords,
    extract_sentences,
)

__all__ = [
    "COMMON_STOPWORDS",
    "RAGTriadEvaluator",
    "RAGTriadScore",
    "SENTENCE_SPLIT_PATTERN",
    "TOKEN_PATTERN",
    "extract_keywords",
    "extract_sentences",
]
