"""
app/rag/triage_report.py
------------------------
Findings-first report mode (TriageGuard pattern) (§D-4 / Batch 4 #16).

Produces structured, findings-first reports from triage results — the
most important findings (failures, violations, high-risk items) are
surfaced first, before supporting context. This is the pattern used by
TriageGuard for security incident triage: responders see the most
critical findings immediately, without hunting through verbose output.

Design
------
* ``TriageReport`` assembles findings-first reports from triage results,
  guardrail violations, and model-promotion decisions.
* Findings are sorted by severity (blocking > warning > info) and then
  by recency.
* Each report includes a summary header, prioritized findings list,
  and supporting context (metrics, trends, recommendations).
* All output is deterministic — same inputs always produce the same
  report, making it CI-safe and suitable for automated triage workflows.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class Finding:
    """A single finding in a findings-first report."""

    rule_id: str
    severity: str  # "blocking", "warning", "info"
    message: str
    path: Optional[str] = None
    line: Optional[int] = None
    detail: Optional[str] = None
    timestamp: float = 0.0


@dataclass(frozen=True)
class TriageReport:
    """Findings-first report assembled from triage results."""

    title: str
    generated_at: float
    summary: str
    total_findings: int
    blocking_count: int
    warning_count: int
    info_count: int
    findings: List[Finding] = field(default_factory=list)
    supporting_context: Dict[str, Any] = field(default_factory=dict)
    recommendations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "generated_at": self.generated_at,
            "summary": self.summary,
            "total_findings": self.total_findings,
            "blocking_count": self.blocking_count,
            "warning_count": self.warning_count,
            "info_count": self.info_count,
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "message": f.message,
                    "path": f.path,
                    "line": f.line,
                    "detail": f.detail,
                    "timestamp": f.timestamp,
                }
                for f in self.findings
            ],
            "supporting_context": self.supporting_context,
            "recommendations": self.recommendations,
        }


class TriageReportBuilder:
    """
    Builds findings-first reports from triage results.

    Findings are sorted by severity (blocking first, then warning, then
    info) and then by timestamp (most recent first). This ensures the
    most critical findings are always surfaced first.
    """

    SEVERITY_ORDER = {"blocking": 0, "warning": 1, "info": 2}

    def __init__(self, title: str = "Triage Report") -> None:
        self.title = title
        self._findings: List[Finding] = []
        self._supporting_context: Dict[str, Any] = {}
        self._recommendations: List[str] = []

    # ------------------------------------------------------------------
    # Adding findings
    # ------------------------------------------------------------------

    def add_finding(
        self,
        rule_id: str,
        severity: str,
        message: str,
        path: Optional[str] = None,
        line: Optional[int] = None,
        detail: Optional[str] = None,
        timestamp: Optional[float] = None,
    ) -> None:
        """Add a finding to the report."""
        self._findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                message=message,
                path=path,
                line=line,
                detail=detail,
                timestamp=timestamp if timestamp is not None else 0.0,
            )
        )

    def add_blocking(
        self,
        rule_id: str,
        message: str,
        path: Optional[str] = None,
        line: Optional[int] = None,
        detail: Optional[str] = None,
        timestamp: Optional[float] = None,
    ) -> None:
        """Add a blocking finding."""
        self.add_finding(rule_id, "blocking", message, path, line, detail, timestamp)

    def add_warning(
        self,
        rule_id: str,
        message: str,
        path: Optional[str] = None,
        line: Optional[int] = None,
        detail: Optional[str] = None,
        timestamp: Optional[float] = None,
    ) -> None:
        """Add a warning finding."""
        self.add_finding(rule_id, "warning", message, path, line, detail, timestamp)

    def add_info(
        self,
        rule_id: str,
        message: str,
        path: Optional[str] = None,
        line: Optional[int] = None,
        detail: Optional[str] = None,
        timestamp: Optional[float] = None,
    ) -> None:
        """Add an info finding."""
        self.add_finding(rule_id, "info", message, path, line, detail, timestamp)

    # ------------------------------------------------------------------
    # Context and recommendations
    # ------------------------------------------------------------------

    def add_context(self, key: str, value: Any) -> None:
        """Add supporting context to the report."""
        self._supporting_context[key] = value

    def add_recommendation(self, recommendation: str) -> None:
        """Add a recommendation to the report."""
        self._recommendations.append(recommendation)

    # ------------------------------------------------------------------
    # Building the report
    # ------------------------------------------------------------------

    def build(self) -> TriageReport:
        """Build the final findings-first report.

        Findings are sorted by severity (blocking > warning > info) and
        then by timestamp (most recent first).
        """
        sorted_findings = sorted(
            self._findings,
            key=lambda f: (
                self.SEVERITY_ORDER.get(f.severity, 99),
                -(f.timestamp or 0),
            ),
        )

        blocking_count = sum(1 for f in self._findings if f.severity == "blocking")
        warning_count = sum(1 for f in self._findings if f.severity == "warning")
        info_count = sum(1 for f in self._findings if f.severity == "info")

        summary = self._build_summary(blocking_count, warning_count, info_count)

        return TriageReport(
            title=self.title,
            generated_at=self._latest_timestamp(),
            summary=summary,
            total_findings=len(self._findings),
            blocking_count=blocking_count,
            warning_count=warning_count,
            info_count=info_count,
            findings=sorted_findings,
            supporting_context=dict(self._supporting_context),
            recommendations=list(self._recommendations),
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _build_summary(
        self, blocking_count: int, warning_count: int, info_count: int
    ) -> str:
        if blocking_count > 0:
            return (
                f"{blocking_count} blocking finding(s) require immediate attention. "
                f"{warning_count} warning(s) and {info_count} info item(s) also recorded."
            )
        if warning_count > 0:
            return (
                f"{warning_count} warning(s) require attention. "
                f"{info_count} info item(s) also recorded."
            )
        if info_count > 0:
            return f"{info_count} info item(s) recorded. No blockers or warnings."
        return "No findings. All checks passed."

    def _latest_timestamp(self) -> float:
        timestamps = [f.timestamp for f in self._findings if f.timestamp > 0]
        return max(timestamps) if timestamps else 0.0


__all__ = [
    "Finding",
    "TriageReport",
    "TriageReportBuilder",
]
