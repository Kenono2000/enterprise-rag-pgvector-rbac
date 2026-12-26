"""
app/rag package
Consolidates Context Engineering primitives for Zero-Trust RAG retrieval.
"""

from app.rag.answer_improver import ImproveResult, improve_answer, improve_answer_to_threshold
from app.rag.context import ContextAssembler, ContextAssemblyResult, assemble_context
from app.rag.evaluator import RAGTriadEvaluator, RAGTriadScore
from app.rag.scripture import build_faith_scripture_tail

__all__ = [
    "ContextAssemblyResult",
    "ContextAssembler",
    "assemble_context",
    "build_faith_scripture_tail",
    "improve_answer",
    "improve_answer_to_threshold",
    "ImproveResult",
    "RAGTriadScore",
    "RAGTriadEvaluator",
]
