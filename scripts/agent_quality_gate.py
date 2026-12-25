"""
scripts/agent_quality_gate.py
-----------------------------
CI/CD & manual-commit CLI runner for `agent.quality_control`.
Supports inspecting explicit paths, `--staged` git changes, or `--commit <ref>`,
and emits a verifiable `QualityProofAttestation` with `--prove <path>`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from quality_gate.ai_governance.pipeline import run_governance_gate

from agent.quality_control import (
    QualityControlPipeline,
    QualityFinding,
    QualityProofAttestation,
    RuffStandardsGate,
    ScopeGuard,
    Severity,
)


def collect_files(paths: List[str]) -> Dict[str, str]:
    collected: Dict[str, str] = {}
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            collected[p.as_posix()] = p.read_text(encoding="utf-8", errors="replace")
        elif p.is_dir():
            for child in p.rglob("*.py"):
                if ".venv" in child.parts or "__pycache__" in child.parts:
                    continue
                collected[child.as_posix()] = child.read_text(encoding="utf-8", errors="replace")
    return collected


def git_changed_files(staged: bool = False, commit: str | None = None) -> List[str]:
    if staged:
        cmd = ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"]
    elif commit:
        cmd = ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", commit]
    else:
        return []
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def check_markdown_mermaid(files: Dict[str, str]) -> List[str]:
    """Validate Mermaid blocks and code fences in Markdown files."""
    errors: List[str] = []
    for path, content in files.items():
        if not path.lower().endswith(".md"):
            continue
        in_mermaid = False
        in_fence = False
        for lineno, line in enumerate(content.splitlines(), 1):
            stripped = line.strip()
            if not in_fence and stripped.startswith("```"):
                info = stripped[3:].strip()
                if info == "mermaid":
                    in_mermaid = True
                elif " " in info or "──" in info or "->" in info:
                    errors.append(
                        f"{path}:{lineno}: Suspicious code fence info string '{info}' "
                        "(text on opening ``` line creates an empty code block)"
                    )
                in_fence = True
                continue
            if in_fence and stripped == "```":
                in_fence = False
                in_mermaid = False
                continue
            if in_mermaid:
                if line.rstrip().endswith("`"):
                    errors.append(f"{path}:{lineno}: Stray trailing backtick in Mermaid block")
                if "-->|" in line and '-->|"' not in line:
                    errors.append(
                        f"{path}:{lineno}: Unquoted Mermaid edge label (use -->|\"Label\"|)"
                    )
    return errors


def load_quality_gate_policy(policy_path: Path | None) -> Dict[str, Any]:
    """Load declarative .quality-gate.yaml policy if present."""
    target = policy_path if policy_path is not None else Path(".quality-gate.yaml")
    if not target.exists():
        if policy_path is not None:
            raise FileNotFoundError(f"Policy file not found: {policy_path}")
        return {}
    import yaml

    data = yaml.safe_load(target.read_text(encoding="utf-8"))
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"Policy file must be a YAML mapping: {target}")
    return data


def format_detailed_report(report: Any, files: Dict[str, str]) -> str:
    """Format all findings with severity, file:line, source snippet, and fix suggestion."""
    if not report.findings:
        return report.to_agent_feedback()
    header = (
        f"QUALITY_GATE_PASSED (audit_id={report.audit_id}, files={report.checked_files}, "
        f"warnings={report.warning_count}):"
        if report.passed
        else (
            f"QUALITY_GATE_FAILED (audit_id={report.audit_id}, blocking={report.blocking_count}, "
            f"warnings={report.warning_count}):"
        )
    )
    lines = [header]
    for f in report.findings:
        sev = f.severity.value.upper()
        loc = f"{f.file_path}:{f.line}" if f.line else f.file_path
        fix = getattr(f, "remediation", None) or getattr(f, "fix", None)
        fix_str = f" | Fix: {fix}" if fix else ""
        lines.append(f"- [{sev}] [{f.rule_id}] {loc}: {f.message}{fix_str}")
        if f.line and f.file_path in files:
            src_lines = files[f.file_path].splitlines()
            if 1 <= f.line <= len(src_lines):
                lines.append(f"    -> {src_lines[f.line - 1].rstrip()}")
    return "\n".join(lines)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run AI Code Agent & Manual Commit Quality Control Gate."
    )
    parser.add_argument("paths", nargs="*", help="Files or directories to inspect.")
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Inspect git staged changes for manual commit proving."
    )
    parser.add_argument(
        "--commit",
        default=None,
        help="Inspect files changed in a specific git commit."
    )
    parser.add_argument(
        "--allow-prefix",
        action="append",
        default=[],
        help="Restrict edits to allowed path prefixes."
    )
    parser.add_argument(
        "--policy",
        default=None,
        help="Path to declarative .quality-gate.yaml policy file."
    )
    parser.add_argument(
        "--no-ruff",
        action="store_true",
        help="Skip Ruff PEP 8/format standards check."
    )
    parser.add_argument(
        "--prove",
        default=None,
        help="Write verifiable QualityProofAttestation JSON to this path."
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    def log(msg: str) -> None:
        if not args.json:
            print(msg)

    policy_file = Path(args.policy) if args.policy else Path(".quality-gate.yaml")
    log(f"[STEP] Loading policy ({policy_file if policy_file.exists() else 'default'})")
    policy = load_quality_gate_policy(Path(args.policy) if args.policy else None)

    target_paths = list(args.paths)
    if args.staged or args.commit:
        target_paths.extend(git_changed_files(staged=args.staged, commit=args.commit))

    if not target_paths:
        print("No target files specified or staged.")
        return 0

    log(f"[STEP] Collecting target files from {len(target_paths)} path(s)")
    files = collect_files(target_paths)
    log(f"[EVENT] Collected {len(files)} file(s): {', '.join(sorted(files.keys()))}")
    allowed_prefixes = args.allow_prefix or policy.get("allowed_prefixes") or None
    forbidden_prefixes = policy.get("forbidden_prefixes")
    max_lines = int(policy.get("max_lines_per_file", 800))
    scope = ScopeGuard(
        allowed_prefixes=allowed_prefixes,
        forbidden_prefixes=forbidden_prefixes,
        max_lines_per_file=max_lines,
    )
    log("[STEP] Running QualityControlPipeline (ScopeGuard + quality/security gates)")
    pipeline = QualityControlPipeline(scope_guard=scope)
    report = pipeline.evaluate_files(files)
    log(
        f"[EVENT] QualityControlPipeline completed -> "
        f"risk_tier={report.risk_tier}, findings={len(report.findings)}"
    )

    rules_cfg = policy.get("rules") or {}
    ruff_enabled = not (
        args.no_ruff or bool(policy.get("no_ruff", False)) or rules_cfg.get("RUFF") is False
    )
    if ruff_enabled:
        log("[STEP] Running RuffStandardsGate")
        ruff_findings = RuffStandardsGate().inspect_paths(list(files.keys()))
        report.findings.extend(ruff_findings)
        log(f"[EVENT] RuffStandardsGate completed -> {len(ruff_findings)} finding(s)")
    else:
        log("[SKIP] RuffStandardsGate disabled")

    disabled_rules = {str(k) for k, v in rules_cfg.items() if v is False}
    if disabled_rules:
        report.findings = [f for f in report.findings if f.rule_id not in disabled_rules]
        log(f"[EVENT] Filtered disabled rules: {', '.join(sorted(disabled_rules))}")

    # ------------------------------------------------------------------
    # SOC-2 / HIPAA control gate over changed code.
    # Validates access control, transmission security, audit controls,
    # integrity, and PHI/PII redaction against the changed files and policy.
    # ------------------------------------------------------------------
    log("[STEP] Running SOC-2 / HIPAA control gate over changed files")
    # Concatenate all changed file text for PHI/PII scanning.
    all_file_text = "\n".join(files.values()) if files else ""
    # Build SOC-2/HIPAA context from policy defaults and environment.
    soc2_hipaa_ctx: Dict[str, Any] = {}
    if "session_idle_seconds" in policy:
        soc2_hipaa_ctx["session_idle_seconds"] = int(policy["session_idle_seconds"])
    soc2_hipaa_ctx["max_session_idle_seconds"] = int(
        policy.get("max_session_idle_seconds", 900)
    )
    if policy.get("caller_id"):
        soc2_hipaa_ctx["caller_id"] = str(policy["caller_id"])
    if policy.get("user_roles"):
        soc2_hipaa_ctx["user_roles"] = list(policy["user_roles"])
        soc2_hipaa_ctx["empty_roles_short_circuit"] = True
    if policy.get("endpoint_urls"):
        soc2_hipaa_ctx["endpoint_urls"] = list(policy["endpoint_urls"])
    if policy.get("webhook_urls"):
        soc2_hipaa_ctx["webhook_urls"] = list(policy["webhook_urls"])
    if policy.get("expected_patch_sha256") and policy.get("actual_patch_sha256"):
        soc2_hipaa_ctx["expected_patch_sha256"] = str(policy["expected_patch_sha256"])
        soc2_hipaa_ctx["actual_patch_sha256"] = str(policy["actual_patch_sha256"])
    if all_file_text:
        soc2_hipaa_ctx["text_for_phi_pii_check"] = all_file_text
        soc2_hipaa_ctx["require_redacted"] = True
    # Optional audit/provenance event files referenced by policy.
    if policy.get("audit_events_file"):
        try:
            soc2_hipaa_ctx["audit_events"] = json.loads(
                Path(policy["audit_events_file"]).read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError) as exc:
            log(f"[WARN] Could not load audit_events_file: {exc}")
    if policy.get("provenance_events_file"):
        try:
            soc2_hipaa_ctx["provenance_events"] = json.loads(
                Path(policy["provenance_events_file"]).read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError) as exc:
            log(f"[WARN] Could not load provenance_events_file: {exc}")

    soc2_report = run_governance_gate(
        target_root=Path.cwd(),
        adapters=[],
        models=[],
        **soc2_hipaa_ctx,
    )
    soc2_blocking = 0
    for r in soc2_report["results"]:
        if not r["passed"]:
            soc2_blocking += 1
            report.findings.append(
                QualityFinding(
                    rule_id=r["rule"],
                    gate="soc2_hipaa",
                    severity=Severity.BLOCKING,
                    message=r["detail"],
                    file_path=None,
                    line=None,
                    remediation_hint="Review SOC-2 / HIPAA control: " + r["rule"],
                )
            )
    log(
        f"[EVENT] SOC-2 / HIPAA gate completed -> "
        f"rules_evaluated={len(soc2_report['results'])}, blocking={soc2_blocking}"
    )
    report.blocking_count = (
        sum(1 for f in report.findings if f.severity.value == "blocking")
        + soc2_blocking
    )
    report.warning_count = sum(1 for f in report.findings if f.severity.value == "warning")
    report.passed = report.blocking_count == 0
    log(
        f"[EVENT] Gate summary -> blocking={report.blocking_count}, "
        f"warning={report.warning_count}, passed={report.passed}"
    )

    if args.prove:
        log(f"[STEP] Writing QualityProofAttestation to {args.prove}")
        diff_hash = hashlib.sha256(
            "".join(f"{k}:{v}" for k, v in sorted(files.items())).encode("utf-8")
        ).hexdigest()
        proof = QualityProofAttestation(
            audit_id=report.audit_id,
            passed=report.passed,
            risk_tier=report.risk_tier,
            target_ref="staged" if args.staged else (args.commit or "workspace"),
            diff_sha256=diff_hash,
            checked_files=report.checked_files,
            blocking_count=report.blocking_count,
            warning_count=report.warning_count,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
        )
        prove_path = Path(args.prove)
        prove_path.parent.mkdir(parents=True, exist_ok=True)
        prove_path.write_text(proof.model_dump_json(indent=2), encoding="utf-8")
        log(f"[EVENT] QualityProofAttestation written -> {args.prove}")

    log("[STEP] Checking Markdown/Mermaid fences")
    md_errors = check_markdown_mermaid(files)
    log(f"[EVENT] Markdown/Mermaid check completed -> {len(md_errors)} error(s)")

    if args.json:
        print(report.model_dump_json(indent=2))
    else:
        print(format_detailed_report(report, files))

    if md_errors:
        for err in md_errors:
            print(f"[BLOCKING] {err}", file=sys.stderr)
        return 1

    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
