"""Reusable human-in-the-loop (HITL) and agent runtime guardrails.

Operationalizes NIST AI RMF (Manage/Govern) and ISO/IEC 42001 AIMS lifecycle
controls: step caps, time/token budgets, least-privilege toolsets, and a
human approval gate for remediation actions (rollback, feature-flag flip,
scale).

Downstream projects inject their own approvers, read-only tool lists, and
budget defaults; this module provides the canonical gate engine.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

DEFAULT_STEP_CAP = 12
DEFAULT_TIME_BUDGET_SECONDS = 120.0
DEFAULT_TOKEN_BUDGET = 40000
DEFAULT_APPROVED_CALLERS = ("oncall-lead",)


class RunBudgets(BaseModel):
    """Per-run resource budgets (step cap, time, tokens)."""

    model_config = ConfigDict(extra="forbid")

    max_steps: int = Field(default=DEFAULT_STEP_CAP, ge=1, le=50)
    time_budget_seconds: float = Field(default=DEFAULT_TIME_BUDGET_SECONDS, gt=0)
    token_budget: int = Field(default=DEFAULT_TOKEN_BUDGET, ge=1)


class ApprovalCard(BaseModel):
    """Human-in-the-loop gate for any remediation action."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    proposed_action: str  # rollback | flag_flip | scale
    target_change_id: Optional[str] = None
    risk_tier: str = "high_risk"
    requires_human_approval: bool = True
    status: str = "pending_human_approval"
    reason: str = ""


class RemediationRequest(BaseModel):
    """A proposed remediation that MUST pass the approval gate."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    action: str  # rollback | flag_flip | scale
    change_id: Optional[str] = None
    rationale: str = ""


class RemediationDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str
    approved: bool
    decided_by: str
    reason: str


@dataclass
class InvestigationGuardrails:
    """
    Runtime guardrails applied to every investigation run: budgets, least
    privilege, approval gating, and tracing.

    Parameters
    ----------
    budgets:
        Per-run resource budgets. Defaults to a 12-step, 120-second,
        40000-token budget.
    token_breaker:
        Optional token circuit breaker (reuses quality-gate's
        ``TokenCircuitBreaker`` if available).
    approved_callers:
        Callers authorized to approve remediation. Defaults to ``("oncall-lead",)``.
    read_only_tools:
        Deployed least-privilege toolset. Anything not in this set requires a
        separate approval-gated action.
    """

    def __init__(
        self,
        *,
        budgets: Optional[RunBudgets] = None,
        token_breaker: Optional[Any] = None,
        approved_callers: Optional[List[str]] = None,
        read_only_tools: Optional[List[str]] = None,
    ) -> None:
        self.budgets = budgets or RunBudgets()
        self.token_breaker = token_breaker
        self.approved_callers = list(approved_callers or list(DEFAULT_APPROVED_CALLERS))
        self.read_only_tools = list(
            read_only_tools
            or [
                "incident.get",
                "incident.list",
                "logs.query",
                "metrics.query",
                "changes.list",
                "memory.recall_similar",
            ]
        )
        self._run_started_at: Optional[float] = None
        self._trace: List[Dict[str, Any]] = []
        self._tokens_used: Dict[str, int] = {}

    # -- budgets ------------------------------------------------------------

    def start_run(self) -> None:
        self._run_started_at = time.monotonic()
        self._trace = []
        self._tokens_used = {}

    def time_remaining_seconds(self) -> float:
        if self._run_started_at is None:
            return self.budgets.time_budget_seconds
        elapsed = time.monotonic() - self._run_started_at
        return max(0.0, self.budgets.time_budget_seconds - elapsed)

    def time_budget_exceeded(self) -> bool:
        return self.time_remaining_seconds() <= 0

    def step_cap_exceeded(self, steps_used: int) -> bool:
        return steps_used >= self.budgets.max_steps

    def consume_tokens(self, caller_key: str, estimated_tokens: int) -> bool:
        if self.token_breaker is not None:
            allowed, _remaining, _reason = self.token_breaker.check_and_consume(
                caller_key, estimated_tokens
            )
            return allowed
        used = self._tokens_used.get(caller_key, 0)
        requested = max(0, estimated_tokens)
        if used + requested > self.budgets.token_budget:
            return False
        self._tokens_used[caller_key] = used + requested
        return True

    # -- least privilege ----------------------------------------------------

    def is_tool_allowed(self, tool_name: str) -> bool:
        """Deployed investigator toolset is read-only by default."""
        return tool_name in self.read_only_tools

    def assert_read_only(self, tool_name: str) -> None:
        if not self.is_tool_allowed(tool_name):
            raise PermissionError(
                f"Tool '{tool_name}' is outside the read-only investigator "
                f"toolset ({self.read_only_tools}). Remediation requires a "
                "separate approval-gated action."
            )

    # -- approval gate ------------------------------------------------------

    def gate_remediation(
        self, request: RemediationRequest, approver: Optional[str] = None
    ) -> RemediationDecision:
        """
        Human approval gate: remediation (rollback / flag flip / scale) is never
        executed autonomously. It requires an explicit approver from the
        approved-callers list.
        """
        if approver is None or approver not in self.approved_callers:
            return RemediationDecision(
                incident_id=request.incident_id,
                approved=False,
                decided_by=approver or "none",
                reason=(
                    f"Remediation '{request.action}' blocked: no approved human "
                    f"sign-off. Approved callers: {self.approved_callers}."
                ),
            )
        return RemediationDecision(
            incident_id=request.incident_id,
            approved=True,
            decided_by=approver,
            reason=f"Remediation '{request.action}' approved by {approver}.",
        )

    # -- tracing ------------------------------------------------------------

    def record_trace(self, event: str, detail: Dict[str, Any]) -> None:
        self._trace.append(
            {"ts": time.time(), "event": event, "detail": detail}
        )

    def trace(self) -> List[Dict[str, Any]]:
        return list(self._trace)


def fence_tool_output(
    output: str,
    *,
    start_token: str = "<<<TOOL_OUTPUT>>>",  # noqa: S107 - delimiter, not a credential
    end_token: str = "<<<END_TOOL_OUTPUT>>>",  # noqa: S107 - delimiter, not a credential
) -> str:
    """
    Fence tool output with delimiters so it is unambiguously treated as data
    and never parsed as instructions (prompt-injection control).
    """
    return f"{start_token}\n{output}\n{end_token}"


__all__ = [
    "ApprovalCard",
    "DEFAULT_APPROVED_CALLERS",
    "DEFAULT_STEP_CAP",
    "DEFAULT_TIME_BUDGET_SECONDS",
    "DEFAULT_TOKEN_BUDGET",
    "InvestigationGuardrails",
    "RemediationDecision",
    "RemediationRequest",
    "RunBudgets",
    "fence_tool_output",
]
