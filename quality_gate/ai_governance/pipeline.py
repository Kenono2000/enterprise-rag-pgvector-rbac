"""Integration hooks into the quality-gate pipeline and CLI.

Runs all AI governance rules (NIST AI RMF / ISO 42001 / EU CRA / SOC-2 /
HIPAA) against a target project root so the operationalization acts as a
global quality gate.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from quality_gate.ai_governance.contracts import VectorSearchProvider
from quality_gate.ai_governance.rules import evaluate_all
from quality_gate.ai_governance.soc2_hipaa import evaluate_all as evaluate_soc2_hipaa_all
from quality_gate.ai_governance.validators import scan_directory


def run_governance_gate(
    target_root: Path,
    adapters: List[Any] = None,
    models: List[Any] = None,
    protocol: Any = None,
    # SOC-2 / HIPAA control context (optional; rules skip silently if inputs
    # are missing, matching the existing evaluate_all pattern).
    session_idle_seconds: Optional[int] = None,
    max_session_idle_seconds: int = 900,
    caller_id: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
    empty_roles_short_circuit: bool = True,
    endpoint_urls: Optional[List[str]] = None,
    audit_events: Optional[List[Dict[str, Any]]] = None,
    provenance_events: Optional[List[Dict[str, Any]]] = None,
    expected_patch_sha256: Optional[str] = None,
    actual_patch_sha256: Optional[str] = None,
    webhook_urls: Optional[List[str]] = None,
    text_for_phi_pii_check: Optional[str] = None,
    require_redacted: bool = True,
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
    session_idle_seconds:
        Configured session idle timeout in seconds (SOC-2 CC6.1 /
        HIPAA 164.312(a)(2)(iii) automatic logoff).
    max_session_idle_seconds:
        Maximum allowed session idle timeout (default 900s / 15 min).
    caller_id:
        Unique caller identifier (HIPAA 164.312(a)(2)(i)).
    user_roles:
        Resolved caller roles for fail-closed access check (SOC-2 CC6.1).
    empty_roles_short_circuit:
        Whether empty roles should short-circuit to fail-closed access
        (SOC-2 CC6.1 / HIPAA 164.312(a)(1)). Default True.
    endpoint_urls:
        External endpoint URLs for TLS enforcement (SOC-2 CC6.6 /
        HIPAA 164.312(e)).
    audit_events:
        Audit log events for tamper-evidence validation (SOC-2 CC7.1 /
        HIPAA 164.312(b)).
    provenance_events:
        RAG retrieval provenance events for monitoring (SOC-2 CC7.1).
    expected_patch_sha256:
        Human-approved patch digest for integrity pinning (SOC-2 CC8.1).
    actual_patch_sha256:
        Actual checkpointed patch digest for comparison.
    webhook_urls:
        Webhook target URLs for SSRF/exfiltration screening
        (SOC-2 CC6.6 / HIPAA 164.312(e)).
    text_for_phi_pii_check:
        Text to scan for unredacted PHI/PII (HIPAA 164.312(c)).
    require_redacted:
        Whether unredacted PHI/PII patterns cause the control to fail
        (HIPAA 164.312(c)(2)). Default True.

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

    # Evaluate per-adapter rules (NIST / ISO / EU CRA).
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

    # Evaluate per-model rules (NIST / ISO / EU CRA).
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

    # Evaluate SOC-2 / HIPAA control rules.
    soc2_hipaa_context: Dict[str, Any] = {}
    if session_idle_seconds is not None:
        soc2_hipaa_context["session_idle_seconds"] = session_idle_seconds
        soc2_hipaa_context["max_allowed_seconds"] = max_session_idle_seconds
    if caller_id is not None:
        soc2_hipaa_context["caller_id"] = caller_id
        soc2_hipaa_context["require_non_empty"] = True
    if user_roles is not None:
        soc2_hipaa_context["user_roles"] = user_roles
        soc2_hipaa_context["empty_roles_short_circuit"] = empty_roles_short_circuit
    if endpoint_urls is not None:
        soc2_hipaa_context["endpoint_urls"] = endpoint_urls
    if audit_events is not None:
        soc2_hipaa_context["audit_events"] = audit_events
        soc2_hipaa_context["require_hash_chain"] = True
    if provenance_events is not None:
        soc2_hipaa_context["provenance_events"] = provenance_events
    if expected_patch_sha256 is not None and actual_patch_sha256 is not None:
        soc2_hipaa_context["expected_sha256"] = expected_patch_sha256
        soc2_hipaa_context["actual_sha256"] = actual_patch_sha256
    if webhook_urls is not None:
        soc2_hipaa_context["webhook_urls"] = webhook_urls
    if text_for_phi_pii_check is not None:
        soc2_hipaa_context["text"] = text_for_phi_pii_check
        soc2_hipaa_context["require_redacted"] = require_redacted

    for rule_id, passed, detail in evaluate_soc2_hipaa_all(soc2_hipaa_context):
        results.append(
            {
                "rule": rule_id,
                "passed": passed,
                "detail": detail,
                "target": "soc2_hipaa_control",
                "target_type": "control",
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
