"""
app/rag package
Consolidates Context Engineering primitives for Zero-Trust RAG retrieval.
"""

from app.rag.context import ContextAssembler, ContextAssemblyResult, assemble_context
from app.rag.evaluator import RAGTriadEvaluator, RAGTriadScore

__all__ = [
    "ContextAssemblyResult",
    "ContextAssembler",
    "assemble_context",
    "RAGTriadScore",
    "RAGTriadEvaluator",
]
