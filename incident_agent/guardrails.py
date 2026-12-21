"""
incident_agent/guardrails.py
----------------------------
Step 7 of the roadmap: deployment guardrails.

Before any run reaches production traffic the agent is bounded by:

- **Step caps**        — hard ceiling on reason-act-observe iterations.
- **Time budget**      — wall-clock deadline per investigation.
- **Cost/token budget** — cumulative token ceiling (reuses the repository's
  TokenCircuitBreaker discipline).
- **Least-privilege tools** — the deployed toolset is read-only; remediation is
  a separate, approval-gated action, never a default tool.
- **Human approval gate** — any proposed remediation (rollback, flag flip)
  must pass an ApprovalCard gate before execution.
- **Tracing**          — every run emits a structured trace record.
- **Tool-output fencing** — all tool output is wrapped in delimiters so it is
  treated as data, never as instructions.

The core guardrail engine (RunBudgets, ApprovalCard, RemediationRequest,
RemediationDecision, InvestigationGuardrails, fence_tool_output) is now
provided by the shared `quality_gate.ai_governance.human_in_the_loop`
module. This file retains the RAG-specific read-only toolset and re-exports
the shared types for backward compatibility.
"""
from __future__ import annotations

from quality_gate.ai_governance.human_in_the_loop import (
    ApprovalCard,
    InvestigationGuardrails,
    RemediationDecision,
    RemediationRequest,
    RunBudgets,
    fence_tool_output,
)

# RAG-specific read-only least-privilege toolset deployed to the investigator.
READ_ONLY_TOOLS = [
    "incident.get",
    "incident.list",
    "logs.query",
    "metrics.query",
    "changes.list",
    "memory.recall_similar",
]

__all__ = [
    "ApprovalCard",
    "DEFAULT_STEP_CAP",
    "DEFAULT_TIME_BUDGET_SECONDS",
    "DEFAULT_TOKEN_BUDGET",
    "InvestigationGuardrails",
    "READ_ONLY_TOOLS",
    "RemediationDecision",
    "RemediationRequest",
    "RunBudgets",
    "fence_tool_output",
]

# Backward-compatible module-level constants.
DEFAULT_STEP_CAP = 12
DEFAULT_TIME_BUDGET_SECONDS = 120.0
DEFAULT_TOKEN_BUDGET = 40000
