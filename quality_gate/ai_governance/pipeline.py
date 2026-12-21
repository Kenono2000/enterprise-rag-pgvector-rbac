"""Integration hooks into the quality-gate pipeline and CLI.

Runs all AI governance rules (NIST AI RMF / ISO 42001 / EU CRA) against a
target project root so the operationalization acts as a global quality gate.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from quality_gate.ai_governance.contracts import VectorSearchProvider
from quality_gate.ai_governance.rules import evaluate_all, RULE_REGISTRY
from quality_gate.ai_governance.validators import scan_directory


def run_governance_gate(
    target_root: Path,
    adapters: List[Any] = None,
    models: List[Any] = None,
    protocol: Any = None,
) -> Dict[str, Any]:
    """Run all AI governance rules against a target project root.

    Parameters
    ----------
    target_root:
        Directory to statically scan for banned dynamic execution.
    adapters:
        Retrieval adapters to check against the VectorSearchProvider protocol.
    models:
        Pydantic model instances to check for extra="forbid".
    protocol:
        Protocol class for isinstance checks. Defaults to
        :class:`quality_gate.ai_governance.contracts.VectorSearchProvider`.

    Returns
    -------
    dict
        ``{"passed": bool, "results": [...], "ast_findings": [...]}`` suitable
        for CLI output or CI/CD gating.
    """
    adapters = adapters or []
    models = models or []
    protocol = protocol or VectorSearchProvider

    results: List[Dict[str, Any]] = []

    # Build a reusable context for rule evaluation.
    context: Dict[str, Any] = {}

    # Evaluate per-adapter rules.
    for adapter in adapters:
        context["adapter"] = adapter
        context["protocol"] = protocol
        for rule_id, passed, detail in evaluate_all(context):
            results.append(
                {
                    "rule": rule_id,
                    "passed": passed,
                    "detail": detail,
                    "target": type(adapter).__name__,
                    "target_type": "adapter",
                }
            )

    # Evaluate per-model rules.
    for model in models:
        context["model_instance"] = model
        for rule_id, passed, detail in evaluate_all(context):
            results.append(
                {
                    "rule": rule_id,
                    "passed": passed,
                    "detail": detail,
                    "target": type(model).__name__,
                    "target_type": "model",
                }
            )

    # Static AST scan for banned dynamic execution.
    ast_findings = scan_directory(target_root)

    passed = all(r["passed"] for r in results) and not ast_findings

    return {
        "passed": passed,
        "results": results,
        "ast_findings": [
            {"file": str(p), "line": ln, "construct": c, "detail": d}
            for p, ln, c, d in ast_findings
        ],
    }


def format_governance_report(report: Dict[str, Any]) -> str:
    """Human-readable summary of a governance gate report."""
    lines: List[str] = []
    status = "PASSED" if report["passed"] else "FAILED"
    lines.append(f"[ai-governance] {status}")
    lines.append(f"  rules_evaluated={len(report['results'])}")
    lines.append(f"  ast_findings={len(report['ast_findings'])}")

    for r in report["results"]:
        flag = "OK" if r["passed"] else "FAIL"
        lines.append(f"  [{flag}] {r['rule']} ({r['target_type']}:{r['target']}) -> {r['detail']}")

    for f in report["ast_findings"]:
        lines.append(f"  [AST] {f['file']}:{f['line']} -> {f['detail']}")

    return "\n".join(lines)
