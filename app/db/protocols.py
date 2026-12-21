"""
app/db/protocols.py
-------------------
Re-exports the structural subtyping protocol from the shared `quality-gate`
library so `enterprise-rag-pgvector-rbac` does not maintain a duplicate
definition.

See quality_gate/ai_governance/contracts.py for the canonical
@runtime_checkable VectorSearchProvider protocol (PEP 544).
"""
from __future__ import annotations

from quality_gate.ai_governance.contracts import VectorSearchProvider  # noqa: F401

__all__ = ["VectorSearchProvider"]
