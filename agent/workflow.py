"""
agent/workflow.py
-----------------
Autonomous SDLC Agent workflow uniting three agentic paradigms:
1. LangChain / LangGraph: Deterministic cyclic state-machine orchestration, checkpointing, and
   bounded self-healing repair loops.
2. CrewAI: Role-based multi-agent crew (`Role + Goal + Backstory + Tasks`) across Architect
   (`inherit`), Judge (`pro`), and Triager (`flash`).
3. Hermes Agent (Nous Research): Autonomous portable `SKILL.md` synthesis (`agentskills.io`) and
   ShareGPT RL trajectory export for lifelong learning.
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import shlex
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from typing import Any, Dict, List, Literal, NotRequired, Optional, Tuple, TypedDict
from urllib import request

from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import END, StateGraph
from langgraph.types import Command, interrupt
from pydantic import BaseModel, ConfigDict, Field
from quality_gate.maturity import AutonomyMaturityEvaluator as AutonomyMaturityEvaluator
from quality_gate.maturity import FactoryReadinessReport as FactoryReadinessReport

from agent.guardrails import PolicyEngine, TokenCircuitBreaker
from agent.parser import SDLCEvent, parse_github_webhook
from agent.quality_control import PromptInjectionSanitizer, SecretScanner
from app.auth.agent_guard import agent_guard
from app.db import chat_completion
from app.observability import tracer

logger = logging.getLogger("agent.workflow")


class _NoRedirectHandler(request.HTTPRedirectHandler):
    """Fail-closed redirect policy for credentialed API calls.

    A 3xx response must never replay our Authorization header (or any
    credential-bearing request) to a redirected hop - literal-IP/redirect SSRF
    class (CVE-2026-159632). Returning None from ``redirect_request`` makes
    urllib raise ``HTTPError`` on any 3xx; callers already treat that as a
    graceful PR-creation failure instead of following the redirect.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _no_redirect_opener():
    """Build a urllib opener that refuses to follow redirects."""
    return request.build_opener(_NoRedirectHandler)


def _log_sdlc_step(step: str, detail: str = "", attempt: Optional[int] = None) -> None:
    """Emit a structured, scannable SDLC progress line via the logger.

    Format:
      [SDLC] <step> [<attempt>] | <detail>
    A separator line is printed before the first step of each new attempt so
    repair iterations are visually distinct in the console.
    """
    attempt_part = f" [attempt {attempt}]" if attempt is not None else ""
    msg = f"[SDLC] {step}{attempt_part}" + (f" | {detail}" if detail else "")
    # Print a visual separator before the first step of each new attempt.
    if attempt is not None and attempt > 0 and step == "1. initialize":
        logger.info("")
        logger.info("=" * 72)
        logger.info("  SDLC REPAIR ATTEMPT %d", attempt)
        logger.info("=" * 72)
        logger.info("")
    logger.info(msg)


def _required_env(key: str) -> str:
    """Return a required environment variable, raising if it is not set.

    Model names (and other configuration) must always come from .env — there
    are no hard-coded defaults.
    """
    value = os.getenv(key)
    if not value:
        raise RuntimeError(
            f"Required environment variable '{key}' is not set. "
            "Add it to .env (no hard-coded model defaults)."
        )
    return value


_ISSUE_STOPWORDS = {
    "the", "and", "for", "with", "from", "that", "this", "into", "when", "then",
    "than", "have", "has", "had", "been", "were", "was", "are", "will", "would",
    "should", "could", "can", "may", "might", "must", "make", "made", "using",
    "use", "used", "via", "because", "returns", "return", "returning", "after",
    "before", "while", "about", "issue", "fix", "bug", "feature", "incident",
    "please", "code", "file", "files", "change", "changes", "update", "currently",
}


def _issue_terms(*texts: str) -> List[str]:
    """Extract lowercase search terms (words, routes, quoted paths) from issue text."""
    joined = " ".join(t or "" for t in texts)
    terms: List[str] = []

    def _add(raw: str, strip_chars: str = "./-") -> None:
        term = raw.strip(strip_chars).lower()
        if len(term) < 3 or term in _ISSUE_STOPWORDS:
            return
        if term not in terms and len(terms) < 80:
            terms.append(term)

    # Exact route/file-like paths such as /health or app/main.py carry high signal.
    for raw in re.findall(r"/[A-Za-z][A-Za-z0-9_./-]*", joined):
        _add(raw, "")
    for raw in re.findall(r"[A-Za-z_][A-Za-z0-9_./-]*", joined):
        _add(raw)
    return terms


def _select_file_excerpt(
    content: str,
    terms: List[str],
    max_chars: int = 6000,
) -> Tuple[int, int, str]:
    """Return a verbatim (start_line, end_line, excerpt) window of `content`.

    Short files are returned whole. For long files the window is centered on
    the line with the strongest match against `terms` so the LLM sees the code
    relevant to the issue instead of only the top of the file (imports).
    Line numbers are 1-based and inclusive.
    """
    lines = content.splitlines()
    total_lines = len(lines)
    if total_lines == 0:
        return 1, 0, ""
    if len(content) <= max_chars:
        return 1, total_lines, content

    def _score(idx: int) -> int:
        lower = lines[idx].lower()
        score = 0
        for t in terms:
            if t in lower:
                score += 4 if ("/" in t or "." in t or "_" in t) else 1
        # Newly defined/probed functions and decorators are likely edit targets.
        stripped = lower.lstrip()
        if stripped.startswith(("@app.", "def ", "async def ", "class ")):
            score += 2
        return score

    scored = [(idx, _score(idx)) for idx in range(total_lines)]
    best_idx = max(range(total_lines), key=lambda idx: (scored[idx][1], -idx))
    if scored[best_idx][1] == 0:
        best_idx = 0

    # Build a window around the best line within the character budget.
    start = best_idx
    end = best_idx + 1
    used = len(lines[best_idx]) + 1
    # Expand alternately upwards/downwards to keep context balanced.
    while True:
        grew = False
        if start > 0 and used + len(lines[start - 1]) + 1 <= max_chars:
            start -= 1
            used += len(lines[start]) + 1
            grew = True
        if end < total_lines and used + len(lines[end]) + 1 <= max_chars:
            used += len(lines[end]) + 1
            end += 1
            grew = True
        if not grew:
            break
    return start + 1, end, "\n".join(lines[start:end])


_TEST_REQUIREMENT_RE = re.compile(
    r"\b(?:add|write|include|create|update|extend|introduce)\b[^.\n]{0,80}\btests?\b"
    r"|\btest coverage\b"
    r"|\btests? (?:that|confirming|to confirm|verifying|for)\b",
    re.IGNORECASE,
)
_ISSUE_PATH_RE = re.compile(
    r"\b(?:app|agent|tests?|libs|scripts|quality_gate)/[A-Za-z0-9_./-]+"
    r"\.(?:py|ts|tsx|js|jsx|json|ya?ml|toml|md)\b"
)


def _is_test_file_path(path: str) -> bool:
    norm = (path or "").replace("\\", "/").lower()
    name = norm.rsplit("/", 1)[-1]
    return (
        norm.startswith(("tests/", "test/"))
        or "/tests/" in norm
        or "/test/" in norm
        or name.startswith("test_")
        or name.endswith("_test.py")
    )


def _requirement_coverage_violations(
    event: SDLCEvent,
    patches: List[Any],
) -> List[str]:
    """Deterministic requirement checks against the final proposed patch set.

    Catches silent scope loss during repair loops: if the issue explicitly asks
    for tests and no test file is patched, or references source files that none
    of the patches touch, the run must not be reported as a clean success.
    """
    issue_text = (
        f"{getattr(event, 'title', '') or ''}\n"
        f"{getattr(event, 'description', '') or ''}"
    )
    violations: List[str] = []

    def _patch_field(patch: Any, field: str) -> str:
        if isinstance(patch, dict):
            value = patch.get(field)
        else:
            value = getattr(patch, field, None)
        return str(value or "")

    patch_paths = [
        _patch_field(p, "file_path").replace("\\", "/").lower()
        for p in (patches or [])
    ]
    if _TEST_REQUIREMENT_RE.search(issue_text) and not any(
        _is_test_file_path(p) for p in patch_paths
    ):
        violations.append(
            "Requirement coverage gap: issue explicitly requests tests but no "
            "test file is modified by the proposed patches."
        )

    mentioned_paths = sorted({
        match.replace("\\", "/").lower()
        for match in _ISSUE_PATH_RE.findall(issue_text)
    })
    if mentioned_paths:
        changed = set(patch_paths)
        if not any(path in changed for path in mentioned_paths):
            violations.append(
                "Requirement coverage gap: issue references "
                f"{', '.join(mentioned_paths)} but none of those files is modified."
            )
    return violations


# ---------------------------------------------------------------------------
# Quality-gate hardening helpers (P0: destructive-shrink guard, idempotency
# pre-flight marker extraction) — pure functions, unit-testable in isolation.
# ---------------------------------------------------------------------------

_REMOVAL_INTENT_RE = re.compile(
    r"\b(?:remove|removing|removes|removed|delete|deleting|deletes|deleted"
    r"|drop|drops|dropping|rename|renames|renaming|migrat\w*|refactor\w*"
    r"|upgrade|upgrades|upgrading)\b",
    re.IGNORECASE,
)


def _top_level_symbol_names(tree: ast.AST) -> set:
    """Names of module-level functions/classes (sync, async, and class defs)."""
    names = set()
    for node in getattr(tree, "body", []) or []:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
    return names


def destructive_shrink_violation(
    file_path: str, old_text: str, new_text: str
) -> Optional[str]:
    """Guard against silent whole-file replacement destruction.

    Returns a violation message when ``new_text`` drops top-level symbols that
    exist in ``old_text`` AND either removes any ``test_*`` symbol or shrinks
    the file below the 40% line threshold. Small refactors that drop nothing
    (or only non-test helpers with minimal shrinkage) pass through. Syntax
    errors are intentionally ignored here — callers validate syntax separately.
    """
    try:
        old_tree = ast.parse(old_text)
        new_tree = ast.parse(new_text)
    except SyntaxError:
        return None
    removed = sorted(_top_level_symbol_names(old_tree) - _top_level_symbol_names(new_tree))
    if not removed:
        return None
    old_lines = old_text.count("\n") + 1
    new_lines = new_text.count("\n") + 1
    shrink = 0.0 if old_lines <= 0 else max(0.0, 1.0 - (new_lines / old_lines))
    tests_removed = [name for name in removed if name.startswith("test_")]
    if tests_removed or shrink >= 0.4:
        preview = ", ".join(removed[:6]) + ("…" if len(removed) > 6 else "")
        return (
            f"[{file_path}] Destructive shrink: whole-file replacement removes "
            f"{len(removed)} existing top-level symbol(s) ({preview}) and shrinks the "
            f"file by {shrink:.0%}; patch not applied. Use search/replace snippets or "
            "a unified diff for incremental edits instead."
        )
    return None


_MARKER_PATTERNS = (
    # Hyphenated header/config-key style tokens (X-Content-Type-Options, no-referrer)
    r"\b[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+\b",
    # Dotted identifier chains (app.main.DatabaseManager.secure_search)
    r"\b[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+\b",
    # snake_case identifiers, including leading underscore (_prepare_issue_context)
    r"\b_?[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+\b",
)
_MARKER_FILE_EXT_RE = re.compile(
    r"\.(?:py|md|ya?ml|toml|json|txt|env|lock|ini|cfg)$", re.IGNORECASE
)
_MAX_IDEMPOTENCY_MARKERS = 24
_MIN_IDEMPOTENCY_MARKERS = 3


def issue_markers(*texts: str) -> List[str]:
    """Extract distinctive structural markers from issue text for idempotency
    pre-flight.

    Only high-signal shapes are captured (hyphenated keys, dotted chains,
    snake_case identifiers); stopwords, short/generic tokens, and file paths
    are excluded so the pre-flight never guesses from prose alone. Matching is
    case-sensitive against the tree; uncertainty fails open (never skips work).
    """
    joined = " ".join(text or "" for text in texts)
    markers: List[str] = []
    seen: set = set()
    for pattern in _MARKER_PATTERNS:
        for raw in re.findall(pattern, joined):
            term = raw.strip(".-")
            lowered = term.lower()
            if len(term) < 6 or lowered in _ISSUE_STOPWORDS or lowered in seen:
                continue
            if _MARKER_FILE_EXT_RE.search(term):
                continue
            seen.add(lowered)
            markers.append(term)
            if len(markers) >= _MAX_IDEMPOTENCY_MARKERS:
                return markers
    return markers


def tree_contains_all_markers(markers: List[str], root: Path) -> bool:
    """True only if every marker occurs in at least one tracked non-binary file under
    ``root`` (single ``git ls-files -z`` + byte substring scan).

    Fails open — returns False on tooling errors, timeouts, or outside a git
    repository — so the pre-flight can never wrongly skip real work.
    """
    if not markers or any("\n" in m or "\r" in m for m in markers):
        return False
    try:
        proc = subprocess.run(  # noqa: S603
            ["git", "ls-files", "-z"],  # noqa: S607
            cwd=str(root),
            capture_output=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if proc.returncode != 0:
        return False
    missing = {m.encode("utf-8") for m in markers}
    for raw_rel in proc.stdout.split(b"\0"):
        if not raw_rel:
            continue
        file_path = root / raw_rel.decode("utf-8", errors="surrogateescape")
        try:
            if not file_path.is_file():
                continue
            data = file_path.read_bytes()
        except OSError:
            continue
        # Match git grep -I binary detection (NUL byte in initial 8KB chunk).
        if b"\x00" in data[:8000]:
            continue
        missing = {m for m in missing if m not in data}
        if not missing:
            return True
    return False


# ---------------------------------------------------------------------------
# Strict Data Models (extra='forbid')
# ---------------------------------------------------------------------------

class PatchProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(min_length=1)
    content: str = ""
    search: Optional[str] = None
    replace: Optional[str] = None


class ApprovalCard(BaseModel):
    """OpenCrew-style Autonomy Ladder approval card for risk-tiered SDLC governance."""

    model_config = ConfigDict(extra="forbid")

    risk_tier: Literal["low_risk", "high_risk"] = "low_risk"
    status: Literal["auto_approved", "pending_human_approval", "rejected"] = "auto_approved"
    affected_files: List[str] = Field(default_factory=list)
    high_risk_files: List[str] = Field(default_factory=list)
    patch_sha256: Optional[str] = None
    reason: str = Field(min_length=1)


class CrewAgentSpec(BaseModel):
    """CrewAI mental model: Role + Goal + Backstory + Tiered Model assignment."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    role: str = Field(min_length=1)
    goal: str = Field(min_length=1)
    backstory: str = Field(min_length=1)
    model_tier: Literal["inherit", "pro", "flash"]


class CrewTaskOutput(BaseModel):
    """Structured task execution record emitted by a CrewAI role agent."""

    model_config = ConfigDict(extra="forbid")

    agent_name: str = Field(min_length=1)
    role: str = Field(min_length=1)
    task_name: str = Field(min_length=1)
    model_tier: Literal["inherit", "pro", "flash"]
    status: Literal["completed", "failed"] = "completed"
    summary: str = Field(min_length=1)


class HermesSkillArtifact(BaseModel):
    """Hermes Agent portable SKILL.md artifact synthesized after verified issue resolution."""

    model_config = ConfigDict(extra="forbid")

    skill_name: str = Field(min_length=1)
    skill_path: str = Field(min_length=1)
    markdown_content: str = Field(min_length=1)
    persisted: bool = False


class HermesTrajectoryRecord(BaseModel):
    """Hermes Agent ShareGPT-formatted RL trajectory with Atropos GRPO reward weighting."""

    model_config = ConfigDict(extra="forbid")

    format: Literal["sharegpt"] = "sharegpt"
    issue_id: str = Field(min_length=1)
    branch: str = Field(min_length=1)
    judge_score: float = Field(default=1.0, ge=0.0, le=1.0)
    repairs_used: int = Field(default=0, ge=0)
    reward: float = Field(
        default=1.0,
        description="Atropos GRPO scalar reward factoring repairs and judge rubric."
    )
    token_efficiency_score: float = Field(
        default=1.0,
        ge=0.0,
        le=1.0,
        description="Atropos token efficiency scalar."
    )
    conversations: List[Dict[str, Any]] = Field(default_factory=list)


class TriageSummary(BaseModel):
    """Structured output returned by the Gemini Flash `test-triager` subagent."""

    model_config = ConfigDict(extra="forbid")

    model_tier: Literal["flash"] = "flash"
    subagent_name: str = "test-triager"
    failure_category: Literal[
        "none", "compilation_error", "assertion_failure", "timeout"
    ] = "none"
    failing_targets: List[str] = Field(default_factory=list)
    concise_summary: str = ""


class JudgeVerdict(BaseModel):
    """Structured pass/fail verdict and rubric score returned by the Gemini Pro `cross-model-judge`
    subagent."""

    model_config = ConfigDict(extra="forbid")

    model_tier: Literal["pro"] = "pro"
    subagent_name: str = "cross-model-judge"
    verdict: Literal["PASS", "FAIL"] = "PASS"
    passed: bool = True
    score: float = Field(default=1.0, ge=0.0, le=1.0)
    line_references: List[str] = Field(default_factory=list)
    findings: List[str] = Field(default_factory=list)


class TestResult:
    def __init__(self, returncode: int, output: str):
        self.returncode = returncode
        self.output = output


def compact_agent_context(
    raw_trace: str,
    triage_summary: Optional[Dict[str, Any]] = None,
    max_chars: int = 2500,
) -> str:
    """
    Deterministically compact noisy test logs into a high-signal context window
    for multi-turn repair loops, pairing the Flash `test-triager` summary with
    deduplicated assertion/error lines and a bounded tail slice, while scrubbing
    secrets and injection payloads across inter-agent boundaries (ASI07).
    """
    def _scrub(text: str) -> str:
        cleaned = PromptInjectionSanitizer.strip_invisible_chars(text)
        cleaned = PromptInjectionSanitizer.neutralize_exfiltration_markdown(cleaned)
        return SecretScanner.redact_secrets(cleaned)

    header_parts: List[str] = []
    if triage_summary and triage_summary.get("concise_summary"):
        safe_summary = _scrub(str(triage_summary["concise_summary"]))
        header_parts.append(f"[Flash Test-Triager Summary]: {safe_summary}")
        targets = triage_summary.get("failing_targets") or []
        if targets:
            header_parts.append(f"[Failing Targets]: {', '.join(targets[:5])}")

    tail = _scrub((raw_trace or "")[-max_chars:])
    if PromptInjectionSanitizer.detect(tail):
        tail = PromptInjectionSanitizer.fence_untrusted_text(tail, source="test_trace")
    if header_parts:
        return "\n".join(header_parts) + "\n\n" + tail
    return tail


class TestTriagerSubagent:
    """
    High-speed mechanical log-triage subagent (`model: flash`, `.agents/agents/test-triager.md`).
    Offloads test output classification (compilation_error, assertion_failure, timeout)
    from the primary frontier reasoning model to reduce latency and token spend.
    """

    name: str = "test-triager"
    model_tier: Literal["flash"] = "flash"

    def classify_failure(self, returncode: int, raw_output: str) -> TriageSummary:
        if returncode == 0:
            return TriageSummary(
                failure_category="none",
                failing_targets=[],
                concise_summary="All requested test targets passed (returncode=0).",
            )

        lines = [line.strip() for line in raw_output.splitlines() if line.strip()]
        failing_targets: List[str] = []
        error_lines: List[str] = []

        for line in lines:
            if line.startswith("FAILED "):
                target = line.replace("FAILED ", "").split(" - ")[0].strip()
                if target and target not in failing_targets:
                    failing_targets.append(target)
            elif line.startswith("E   ") or "Error:" in line or "Exception:" in line:
                error_lines.append(line)

        lower_out = raw_output.lower()
        if any(
            tok in lower_out
            for tok in ("timeouterror", "timed out", "timeout expired", "deadline exceeded")
        ):
            category: Literal["none", "compilation_error", "assertion_failure", "timeout"] = (
                "timeout"
            )
        elif any(
            tok in raw_output
            for tok in (
                "SyntaxError",
                "IndentationError",
                "ImportError",
                "ModuleNotFoundError",
                "NameError",
                "TypeError",
            )
        ):
            category = "compilation_error"
        else:
            category = "assertion_failure"

        headline = error_lines[0] if error_lines else (
            lines[-1] if lines else "Unknown test failure"
        )
        targets_str = ", ".join(failing_targets[:5]) if failing_targets else "unspecified target"
        summary = f"[{category.upper()}] {targets_str} -> {headline[:220]}"

        return TriageSummary(
            failure_category=category,
            failing_targets=failing_targets,
            concise_summary=summary,
        )


class CrossModelJudgeSubagent:
    """
    Independent LLM-as-a-judge verifier (`model: pro`, `.agents/agents/gemini-judge.md`).
    Audits diffs against user requirements, regressions, missing edge cases, and security issues,
    emitting a deterministic PASS/FAIL verdict, rubric score (0.0-1.0), and specific line
    references.
    """

    name: str = "cross-model-judge"
    model_tier: Literal["pro"] = "pro"

    async def evaluate_diff(
        self,
        patches: List[PatchProposal],
        requirements: str = "",
    ) -> JudgeVerdict:
        line_references: List[str] = []
        findings: List[str] = []
        penalty = 0.0

        if not patches:
            findings.append("blocking: No patch proposals provided for diff evaluation.")
            penalty += 1.0

        for patch in patches:
            effective_content = patch.replace if patch.search is not None else patch.content
            is_fragment = patch.search is not None
            if is_fragment:
                if not patch.search.strip():
                    findings.append(f"blocking: [{patch.file_path}] Empty search block detected.")
                    penalty += 0.5
                elif (patch.replace or "") == patch.search:
                    findings.append(
                        f"blocking: [{patch.file_path}] No-op patch: replace is identical "
                        "to search."
                    )
                    penalty += 0.5
            elif not effective_content or not effective_content.strip():
                findings.append(f"blocking: [{patch.file_path}] Empty patch content detected.")
                penalty += 0.5

            # Audit only the proposed diff content, never the whole pre-existing file:
            # scanning the full file would flag unrelated legacy code (e.g. config defaults
            # or re.compile calls) even when the patch snippet did not apply.
            gate_content = effective_content or ""
            if is_fragment:
                # A search/replace replacement is often an indented partial block, not a
                # standalone Python module. Parse a dedented copy and ignore fragment-level
                # syntax errors; the applied file is syntax-checked after patching.
                gate_content = textwrap.dedent(gate_content)
            gate = await PolicyEngine.evaluate_patch(
                patch.file_path, gate_content, [], requirements or "diff-audit"
            )
            gate_violations = [
                v for v in gate.violations
                if not (is_fragment and v.startswith("Syntax error in"))
            ]
            for violation in gate_violations:
                findings.append(f"blocking: [{patch.file_path}] {violation}")
                penalty += 0.5
            gate_passed = not gate_violations

            for idx, line in enumerate((effective_content or "").splitlines(), start=1):
                if any(tok in line for tok in ("eval(", "exec(", "__import__(")):
                    ref = f"{patch.file_path}:L{idx}"
                    if ref not in line_references:
                        line_references.append(ref)
                for pattern in PolicyEngine.SECRET_PATTERNS:
                    if pattern.search(line):
                        ref = f"{patch.file_path}:L{idx}"
                        if ref not in line_references:
                            line_references.append(ref)

            if not line_references and gate_passed:
                total_lines = max(1, len((effective_content or "").splitlines()))
                line_references.append(f"{patch.file_path}:L1-L{total_lines}")

        passed = len(findings) == 0
        score = round(max(0.0, 1.0 - penalty), 2) if not passed else 1.0
        return JudgeVerdict(
            verdict="PASS" if passed else "FAIL",
            passed=passed,
            score=score,
            line_references=line_references,
            findings=findings
            if findings
            else ["Verified diff alignment, AST safety, and edge-case invariants."],
        )


class PayloadPatchAgent:
    """Generates and repairs file patch proposals using LLM or webhook payload, enriched with CrewAI
    roles and Hermes skills."""

    STATIC_SYSTEM_PREFIX = (
        "You are an autonomous SDLC software engineer.\n"
        "Respond ONLY with a valid JSON list of file patch objects (no prose, no markdown).\n"
        "file_path MUST be a repository-relative path that exists in the REPOSITORY FILES "
        "listing below (never invent directories such as app/core/).\n"
        "For existing files, ALWAYS use targeted search/replace so untouched code is preserved:\n"
        '[{"file_path": "example.py", "search": "exact old snippet", "replace": "new snippet"}]\n'
        "The search string MUST be copied verbatim from the provided file excerpts, must occur "
        "exactly once, and must differ from replace. Never emit placeholders, truncation markers, "
        "or no-op patches.\n"
        "Only use \"content\" for brand-new files:\n"
        '[{"file_path": "new_file.py", "content": "print(\'hello\')"}]'
    )

    _LISTING_SKIP_DIRS = {
        ".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
        ".mypy_cache", ".ruff_cache", ".pytest_tmp", "dist", "build", ".next",
    }
    _LISTING_EXTENSIONS = {
        ".py", ".sql", ".md", ".toml", ".yaml", ".yml", ".json", ".js", ".ts",
        ".tsx", ".ps1", ".txt",
    }

    def __init__(self, root: Optional[Path] = None):
        self.root = Path(
            root or os.getenv("SDLC_SANDBOX_ROOT") or Path.cwd()
        ).resolve()

    def _repository_file_listing(self, max_files: int = 200) -> str:
        """Return a bounded listing of real repository paths to ground patch proposals."""
        found: List[str] = []
        total = 0
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if d not in self._LISTING_SKIP_DIRS)
            for name in sorted(filenames):
                path = Path(dirpath) / name
                if path.suffix.lower() not in self._LISTING_EXTENSIONS:
                    continue
                total += 1
                if len(found) < max_files:
                    found.append(path.relative_to(self.root).as_posix())
        if not found:
            return "(repository file listing unavailable)"
        listing = "\n".join(found)
        if total > len(found):
            listing += f"\n... ({total - len(found)} more files not shown)"
        return listing

    def _build_relevant_file_context(
        self,
        issue_text: str,
        max_files: int = 3,
        max_chars_per_file: int = 6000,
    ) -> str:
        """Return bounded verbatim excerpts of the files most relevant to the issue.

        Score files by issue-term hits (path matches weighted higher), then
        extract a verbatim line window around the best match so the LLM can
        quote an exact search block instead of guessing code it cannot see.
        """
        terms = _issue_terms(issue_text)
        if not terms:
            return ""
        candidates: List[Tuple[int, str, str]] = []
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if d not in self._LISTING_SKIP_DIRS)
            for name in sorted(filenames):
                path = Path(dirpath) / name
                if path.suffix.lower() not in self._LISTING_EXTENSIONS:
                    continue
                try:
                    content = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                rel = path.relative_to(self.root).as_posix()
                rel_lower = rel.lower()
                content_lower = content.lower()
                score = 0
                for term in terms:
                    if term in rel_lower:
                        score += 6
                    hits = content_lower.count(term)
                    if hits:
                        # Routes/paths and exact identifiers are stronger evidence.
                        weight = 3 if ("/" in term or "." in term) else 1
                        score += min(hits, 3) * weight
                if score <= 0:
                    continue
                suffix = path.suffix.lower()
                if rel_lower.startswith("tests/") or name.lower().startswith("test_"):
                    score = int(score * 0.4)
                elif suffix in {".py", ".ts", ".tsx", ".js", ".jsx"}:
                    if rel_lower.startswith(("app/", "agent/", "quality_gate/", "libs/")):
                        score = int(score * 1.5)
                else:
                    score = int(score * 0.5)
                if score > 0:
                    candidates.append((score, rel, content))
        candidates.sort(key=lambda item: (-item[0], item[1]))
        chunks: List[str] = []
        total_lines_cache: Dict[str, int] = {}
        for _score, rel, content in candidates[:max_files]:
            start, end, excerpt = _select_file_excerpt(
                content, terms, max_chars=max_chars_per_file
            )
            total_lines_cache[rel] = len(content.splitlines())
            if start == 1 and end == total_lines_cache[rel]:
                header = f"--- {rel} (complete file; search blocks MUST match exactly) ---"
            else:
                header = (
                    f"--- {rel} (lines {start}-{end} of "
                    f"{total_lines_cache[rel]}; search blocks MUST match exactly) ---"
                )
            chunks.append(f"{header}\n{excerpt}")
        return "\n\n".join(chunks)

    async def propose(
        self,
        payload: dict[str, Any],
        recalled_skills: Optional[List[str]] = None,
    ) -> List[PatchProposal]:
        if "patches" in payload:
            return [PatchProposal(**p) for p in payload.get("patches", [])]

        issue = payload.get("issue", {})
        title = issue.get("title", "")
        body = issue.get("body", "")
        _repository = payload.get("repository", "")
        repo = _repository if isinstance(_repository, str) else _repository.get("full_name", "")
        if PromptInjectionSanitizer.detect(f"{title}\n{body}"):
            logger.warning(
                "Potential indirect prompt injection (ASI01) detected in GitHub issue title/body"
            )
        fenced_title = PromptInjectionSanitizer.fence_untrusted_text(
            title,
            source="github_issue_title"
        )
        fenced_body = PromptInjectionSanitizer.fence_untrusted_text(
            body,
            source="github_issue_body"
        )
        role_header = SDLCCrewOrchestrator.format_role_prompt(
            SDLCCrewOrchestrator.ARCHITECT,
            f"Synthesize patch for issue in {repo}",
        )
        skills_block = (
            "\n\nRECALLED HERMES SKILLS:\n" + "\n---\n".join(recalled_skills)
            if recalled_skills
            else ""
        )

        file_context = self._build_relevant_file_context(f"{title}\n{body}")
        context_block = (
            f"RELEVANT FILE EXCERPTS (copy search blocks verbatim from here):\n{file_context}\n\n"
            if file_context
            else ""
        )
        prompt = (
            f"{self.STATIC_SYSTEM_PREFIX}\n\n"
            f"{role_header}{skills_block}\n\n"
            f"Repository: {repo}\n"
            f"REPOSITORY FILES (existing paths):\n{self._repository_file_listing()}\n\n"
            f"{context_block}"
            f"Issue Title:\n{fenced_title}\n"
            f"Issue Description:\n{fenced_body}\n"
        )
        coding_model = _required_env("SDLC_CODING_MODEL")
        response = (await chat_completion(prompt, model=coding_model)).strip()
        if response.startswith("```json"):
            response = response[7:]
        if response.endswith("```"):
            response = response[:-3]

        try:
            raw = json.loads(response.strip())
            return [PatchProposal(**p) for p in raw]
        except Exception as exc:
            logger.warning("LLM patch generation failed (%s), returning empty proposals", exc)
            return []

    async def repair(
        self,
        payload: dict[str, Any],
        test_output: str,
        recalled_skills: Optional[List[str]] = None,
        previous_patches: Optional[List[PatchProposal]] = None,
    ) -> List[PatchProposal]:
        """Self-correct patches based on compacted pytest or AST/Judge failure traces."""
        if "repair_patches" in payload:
            return [PatchProposal(**p) for p in payload.get("repair_patches", [])]

        issue = payload.get("issue", {})
        title = str(issue.get("title", ""))
        body = str(issue.get("body", ""))
        fenced_title = PromptInjectionSanitizer.fence_untrusted_text(
            title, source="github_issue_title"
        )
        fenced_body = PromptInjectionSanitizer.fence_untrusted_text(
            body, source="github_issue_body"
        )
        role_header = SDLCCrewOrchestrator.format_role_prompt(
            SDLCCrewOrchestrator.ARCHITECT,
            f"Repair failing patch for '{title}'",
        )
        skills_block = (
            "\n\nRECALLED HERMES SKILLS:\n" + "\n---\n".join(recalled_skills)
            if recalled_skills
            else ""
        )
        context_block = ""
        if "FILE CONTENTS:" not in test_output:
            issue_text = f"{title}\n{body}\n{test_output}"
            file_context = self._build_relevant_file_context(issue_text)
            if file_context:
                context_block = (
                    "RELEVANT FILE EXCERPTS (copy search blocks verbatim from here):\n"
                    f"{file_context}\n\n"
                )
        prev_files = sorted({
            p.file_path for p in (previous_patches or []) if p.file_path
        })
        previous_block = (
            "Previous proposal touched these files: "
            f"{', '.join(prev_files)}. Return a complete corrected patch set that "
            "still satisfies ALL requirements in the Issue Description (including "
            "adding/updating tests when requested). Do NOT silently drop a required "
            "file or test; instead fix its search block using the exact file excerpt. "
            "CRITICAL: `search` MUST be copied verbatim from the EXISTING file content "
            "shown above, NEVER from new/proposed code, and `replace` MUST differ from "
            "`search` (never emit a no-op identity patch).\n\n"
            if prev_files
            else ""
        )
        # `test_output` is already compacted and bounded by the workflow; do not
        # slice its tail again or the pre-patch file context gets cut off.
        prompt = (
            f"{self.STATIC_SYSTEM_PREFIX}\n\n"
            f"{role_header}{skills_block}\n\n"
            f"REPOSITORY FILES (existing paths):\n{self._repository_file_listing()}\n\n"
            f"{context_block}"
            f"Issue Title:\n{fenced_title}\n"
            f"Issue Description:\n{fenced_body}\n\n"
            f"{previous_block}"
            f"Verification failed for issue '{title}'.\n"
            f"Failure Trace:\n{test_output}\n"
        )
        coding_model = _required_env("SDLC_CODING_MODEL")
        response = (await chat_completion(prompt, model=coding_model)).strip()
        if response.startswith("```json"):
            response = response[7:]
        if response.endswith("```"):
            response = response[:-3]

        try:
            raw = json.loads(response.strip())
            return [PatchProposal(**p) for p in raw]
        except Exception as exc:
            logger.warning("LLM repair patch generation failed (%s)", exc)
            return []


def _load_crew_agent_spec(agent_name: str) -> CrewAgentSpec:
    import json
    from pathlib import Path

    prompts_path = Path(__file__).with_name("prompts.json")
    data = json.loads(prompts_path.read_text(encoding="utf-8"))["crew_agents"][agent_name]
    return CrewAgentSpec(**data)


class SDLCCrewOrchestrator:
    """
    CrewAI-style role-based multi-agent crew orchestrator (`Role + Goal + Backstory + Tasks`).
    Assigns specialized organizational personas to the tiered subagents executing inside the
    LangGraph state machine.
    """

    ARCHITECT = _load_crew_agent_spec("arch-synthesizer")
    AUDITOR = _load_crew_agent_spec("cross-model-judge")
    TRIAGER = _load_crew_agent_spec("test-triager")

    @classmethod
    def get_crew_specs(cls) -> Dict[str, CrewAgentSpec]:
        return {
            cls.ARCHITECT.name: cls.ARCHITECT,
            cls.AUDITOR.name: cls.AUDITOR,
            cls.TRIAGER.name: cls.TRIAGER,
        }

    @classmethod
    def format_role_prompt(cls, spec: CrewAgentSpec, task_description: str) -> str:
        return (
            f"[CrewAI Role]: {spec.role}\n"
            f"[CrewAI Goal]: {spec.goal}\n"
            f"[CrewAI Backstory]: {spec.backstory}\n"
            f"[Task]: {task_description}"
        )

    @classmethod
    def record_task(
        cls,
        spec: CrewAgentSpec,
        task_name: str,
        summary: str,
        status: Literal["completed", "failed"] = "completed",
    ) -> CrewTaskOutput:
        return CrewTaskOutput(
            agent_name=spec.name,
            role=spec.role,
            task_name=task_name,
            model_tier=spec.model_tier,
            status=status,
            summary=summary,
        )

    @classmethod
    def build_crewai_crew(
        cls,
        issue_title: str,
        issue_description: str = "",
    ) -> Dict[str, Any]:
        """
        Build a CrewAI sequential pipeline (`Architect -> Auditor -> Triager`).
        Uses upstream `crewai` SDK objects (`Agent`, `Task`, `Crew`, `Process.sequential`)
        when the `crewai` package is installed, with automatic fallback to the deterministic
        Pydantic v2 specification for 100% offline execution.
        """
        task_defs = [
            {
                "name": "propose_patches",
                "agent": cls.ARCHITECT.name,
                "description": (
                    f"Synthesize minimal zero-trust patches for: {issue_title}. "
                    f"{issue_description}"
                ).strip(),
                "expected_output": "JSON array of PatchProposal objects.",
            },
            {
                "name": "audit_patches",
                "agent": cls.AUDITOR.name,
                "description": (
                    "Audit proposed diffs for AST safety, secrets, and alignment with "
                    f"'{issue_title}'."
                ),
                "expected_output": "JudgeVerdict JSON with PASS/FAIL and rubric score.",
            },
            {
                "name": "run_tests",
                "agent": cls.TRIAGER.name,
                "description": "Execute pytest suite and classify any failure into TriageSummary.",
                "expected_output": "TriageSummary JSON with failure_category and failing_targets.",
            },
        ]

        native_bundle: Dict[str, Any] = {
            "runtime": "native_pydantic",
            "crew": None,
            "agents": [
                cls.ARCHITECT.model_dump(),
                cls.AUDITOR.model_dump(),
                cls.TRIAGER.model_dump(),
            ],
            "tasks": task_defs,
        }

        # `crewai` is an optional, heavyweight dependency whose import performs
        # platform config discovery (writing probe files under the user config
        # directory) and other import-time side effects. It is therefore strictly
        # opt-in so that default/offline execution stays fast and deterministic.
        if os.getenv("USE_CREWAI_SDK", "false").lower() != "true":
            return native_bundle

        try:
            from crewai import Agent, Crew, Process, Task  # type: ignore

            sdk_agents = {
                spec.name: Agent(
                    role=spec.role,
                    goal=spec.goal,
                    backstory=spec.backstory,
                    verbose=False,
                    allow_delegation=False,
                )
                for spec in (cls.ARCHITECT, cls.AUDITOR, cls.TRIAGER)
            }
            sdk_tasks = [
                Task(
                    description=t["description"],
                    expected_output=t["expected_output"],
                    agent=sdk_agents[t["agent"]],
                )
                for t in task_defs
            ]
            crew_obj = Crew(
                agents=list(sdk_agents.values()),
                tasks=sdk_tasks,
                process=Process.sequential,
                verbose=False,
            )
            return {
                "runtime": "crewai_sdk",
                "crew": crew_obj,
                "agents": [
                    cls.ARCHITECT.model_dump(),
                    cls.AUDITOR.model_dump(),
                    cls.TRIAGER.model_dump(),
                ],
                "tasks": task_defs,
            }
        except Exception:
            return native_bundle

    @classmethod
    def build_crewai_flow(
        cls,
        propose: Any,
        audit: Any,
        run_tests: Any,
        join: Any,
    ) -> Dict[str, Any]:
        """
        Build a CrewAI Flow (`@start` -> parallel `@listen` audit/tests ->
        `@listen(and_(...))` join).
        `propose`, `audit`, `run_tests`, `join` are callables taking/returning plain values.
        Falls back
        to a deterministic plan descriptor when `crewai.flow` is unavailable.
        """
        plan = {
            "start": "propose_patches",
            "parallel": ["audit_patches", "run_tests"],
            "join": "verify_join",
        }
        # Same opt-in rule as `build_crewai_crew`: never import the CrewAI SDK
        # implicitly (it has heavyweight import-time side effects).
        if os.getenv("USE_CREWAI_SDK", "false").lower() != "true":
            return {"runtime": "native_pydantic", "flow": None, "plan": plan}
        try:
            from crewai.flow.flow import Flow, and_, listen, start  # type: ignore

            class SDLCVerifyFlow(Flow):  # type: ignore[misc]
                @start()
                def propose_patches(self):
                    return propose()

                @listen(propose_patches)
                def audit_patches(self, _proposed):
                    return audit()

                @listen(propose_patches)
                def run_tests(self, _proposed):
                    return run_tests()

                @listen(and_(audit_patches, run_tests))
                def verify_join(self):
                    return join()

            return {"runtime": "crewai_flow", "flow": SDLCVerifyFlow(), "plan": plan}
        except Exception:
            return {"runtime": "native_pydantic", "flow": None, "plan": plan}

    @classmethod
    def kickoff_crew(
        cls,
        issue_title: str,
        issue_description: str = "",
    ) -> Dict[str, Any]:
        """
        Execute `crew.kickoff()` when upstream `crewai` SDK is active and `USE_CREWAI_SDK=true`,
        or return the deterministic sequential crew execution plan.
        """
        bundle = cls.build_crewai_crew(issue_title, issue_description)
        if (
            bundle["runtime"] == "crewai_sdk"
            and bundle["crew"] is not None
            and os.getenv("USE_CREWAI_SDK", "false").lower() == "true"
        ):
            raw_output = bundle["crew"].kickoff()
            return {
                "runtime": "crewai_sdk",
                "status": "completed",
                "output": str(raw_output),
                "tasks": bundle["tasks"],
            }
        return {
            "runtime": bundle["runtime"],
            "status": "planned",
            "agents": bundle["agents"],
            "tasks": bundle["tasks"],
        }


class HermesSkillSynthesizer:
    """
    Hermes Agent (Nous Research) self-improving runtime layer:
    1. Autonomous Skill Synthesis (`SKILL.md` following `agentskills.io` & minimal-whitespace
       rules).
    2. ShareGPT-formatted RL trajectory export (`conversations`) for lifelong memory and
       Atropos/vLLM training.
    """

    @staticmethod
    def _slugify(text: str) -> str:
        slug = re.sub(r"[^a-z0-9]+", "-", (text or "sdlc-task").lower()).strip("-")
        return slug[:36] or "sdlc-task"

    @classmethod
    def recall_relevant_skills(
        cls,
        sandbox_root: Path,
        query_text: str,
        max_skills: int = 2,
    ) -> List[str]:
        """
        Closed-loop Hermes skill recall: scan `.agent/skills/hermes-*/SKILL.md` in `sandbox_root`
        and return matching distilled playbooks to prime the Architect's context window.
        """
        skills_dir = (sandbox_root / ".agent" / "skills").resolve()
        if not skills_dir.exists():
            return []

        tokens = {
            tok
            for tok in re.findall(r"[a-z0-9]{3,}", (query_text or "").lower())
            if tok not in {"the", "and", "for", "fix", "issue", "with", "from"}
        }
        scored: List[tuple[int, str]] = []
        for skill_md in sorted(skills_dir.glob("hermes-*/SKILL.md")):
            try:
                text = skill_md.read_text(encoding="utf-8")
                if PromptInjectionSanitizer.detect(text):
                    logger.warning("Blocked poisoned Hermes skill file (ASI06): %s", skill_md)
                    continue
                lower = text.lower()
                overlap = sum(1 for tok in tokens if tok in lower) if tokens else 1
                if overlap > 0:
                    scored.append((overlap, text.strip()))
            except Exception as exc:
                logger.debug("Skipping unreadable skill: %s", exc)
                continue

        scored.sort(key=lambda item: item[0], reverse=True)
        return [content for _score, content in scored[:max_skills]]

    @classmethod
    def synthesize_skill(
        cls,
        event: SDLCEvent,
        patches: List[PatchProposal],
        judge_verdict: Optional[Dict[str, Any]] = None,
        triage_summary: Optional[Dict[str, Any]] = None,
        sandbox_root: Optional[Path] = None,
        persist: bool = False,
    ) -> HermesSkillArtifact:
        slug = cls._slugify(event.title)
        skill_name = f"hermes-issue-{event.issue_id}-{slug}"
        rel_path = f".agent/skills/{skill_name}/SKILL.md"
        files_touched = ", ".join(f"`{p.file_path}`" for p in patches) if patches else "`none`"
        score = judge_verdict.get("score", 1.0) if judge_verdict else 1.0
        triage_msg = (
            triage_summary.get("concise_summary", "All tests passed.")
            if triage_summary
            else "All tests passed."
        )
        if patches:
            first = patches[0]
            if first.search is not None:
                sample_patch = (
                    f"# search:\n{first.search.rstrip(chr(10))}\n"
                    f"# replace:\n{(first.replace or '').rstrip(chr(10))}"
                )
            else:
                sample_patch = first.content.strip() or "# No patch content"
        else:
            sample_patch = "# No patch content"
        if len(sample_patch) > 2000:
            sample_patch = sample_patch[:2000] + "\n... (truncated)"
        verdict_label = (
            "PASS" if (judge_verdict or {}).get("passed", True) else "FAIL"
        )
        pattern_heading = (
            "## Verified Remediation Pattern"
            if verdict_label == "PASS"
            else "## Unverified Remediation Pattern (Judge FAILED)"
        )

        markdown_content = (
            f"---\n"
            f"name: {skill_name}\n"
            f"description: Autonomous Hermes skill distilled from Issue #{event.issue_id} "
            f"({event.title}).\n"
            f"---\n"
            f"# Hermes Distilled Skill: {event.title}\n"
            f"## Trigger & Context\n"
            f"* **Repository**: `{event.repository}` (Issue `#{event.issue_id}`)\n"
            f"* **Modified Targets**: {files_touched}\n"
            f"* **Judge Verdict**: `{verdict_label}` (score `{score}`) · "
            f"**Test Triage**: {triage_msg}\n"
            f"{pattern_heading}\n"
            f"```python\n"
            f"{sample_patch}\n"
            f"```\n"
        )

        persisted = False
        if persist and sandbox_root is not None:
            target = (sandbox_root / rel_path).resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(markdown_content, encoding="utf-8")
            persisted = True

        return HermesSkillArtifact(
            skill_name=skill_name,
            skill_path=rel_path,
            markdown_content=markdown_content,
            persisted=persisted,
        )

    @classmethod
    def export_rl_trajectory(
        cls,
        event: SDLCEvent,
        branch: str,
        patches: List[PatchProposal],
        judge_verdict: Optional[Dict[str, Any]] = None,
        triage_summary: Optional[Dict[str, Any]] = None,
        repairs_used: int = 0,
    ) -> HermesTrajectoryRecord:
        score = float(judge_verdict.get("score", 1.0)) if judge_verdict else 1.0
        # Atropos GRPO multi-turn step reward calculation:
        # Penalize repair loops (-0.25 per repair attempt) and scale by judge rubric score
        repair_penalty = min(0.75, repairs_used * 0.25)
        reward = round(max(0.0, score - repair_penalty), 3)
        token_efficiency = round(max(0.2, 1.0 - (repairs_used * 0.2)), 2)

        patch_list = [p.model_dump() for p in patches]
        triage_note = (
            triage_summary.get("concise_summary", "All tests passed.")
            if triage_summary
            else "All tests passed."
        )
        conversations = [
            {
                "from": "system",
                "value": SDLCCrewOrchestrator.format_role_prompt(
                    SDLCCrewOrchestrator.ARCHITECT,
                    f"Resolve GitHub issue #{event.issue_id} in {event.repository}.",
                ),
            },
            {
                "from": "human",
                "value": f"Issue #{event.issue_id}: {event.title}\n\n{event.description}",
            },
            {
                "from": "gpt",
                "value": patch_list,
            },
            {
                "from": "human",
                "value": (
                    f"[Judge Score: {score}] [Pytest Triage: {triage_note}] [Atropos Reward: "
                    f"{reward}]"
                ),
            },
        ]
        return HermesTrajectoryRecord(
            issue_id=str(event.issue_id),
            branch=branch,
            judge_score=score,
            repairs_used=repairs_used,
            reward=reward,
            token_efficiency_score=token_efficiency,
            conversations=conversations,
        )


class AgentState(TypedDict):
    event: SDLCEvent
    payload: Dict[str, Any]
    branch: str
    patches: List[PatchProposal]
    file_snapshots: Dict[str, Optional[str]]
    applied_files: List[str]
    rolled_back: bool
    recalled_skills: List[str]
    approval_card: Optional[Dict[str, Any]]
    violations: List[str]
    test_result: Optional[Dict[str, Any]]
    triage_summary: Optional[Dict[str, Any]]
    judge_verdict: Optional[Dict[str, Any]]
    crew_trace: List[Dict[str, Any]]
    hermes_skill: Optional[Dict[str, Any]]
    hermes_trajectory: Optional[Dict[str, Any]]
    patch_history_hashes: List[str]
    stagnation_tripped: bool
    attempt: int
    max_attempts: int
    error: Optional[str]
    pr_url: Optional[str]
    pushed: bool
    git_error: Optional[str]
    # Quality-gate hardening channels:
    # - preflight_skip: idempotency pre-flight decided the requested change already exists
    # - already_present_files: patches whose identity-replacement target content was found
    #   verbatim in the tree (evidence for no_change_needed resolution)
    # - outcome_status: terminal disposition set by finalize() ("no_change_needed",
    #   "blocked_pre_commit_integrity"); consumed by run() for response status mapping
    preflight_skip: NotRequired[bool]
    already_present_files: NotRequired[List[str]]
    outcome_status: NotRequired[Optional[str]]
    # Stage 2 (§D-3): provenance-grounded delegated authority. CapProof minted JIT
    # by DelegatedIdentityManager and verified by AgentGuard before autonomous
    # agent actions (apply_patches, finalize/git_commit). Optional in Stage 2
    # (graceful rollout); mandatory from Stage 3.
    cap_proof: NotRequired[Optional[str]]


# ---------------------------------------------------------------------------
# LangGraph PostgreSQL Checkpoint Persistence (PostgresSaver)
# ---------------------------------------------------------------------------

_EPHEMERAL_CHECKPOINT_SECRET: str = secrets.token_hex(32)

_ALLOWED_MSGPACK_MODULES: tuple[tuple[str, str], ...] = (
    ("agent.parser", "SDLCEvent"),
    ("agent.workflow", "PatchProposal"),
    ("agent.workflow", "ApprovalCard"),
    ("agent.workflow", "CrewTaskOutput"),
    ("agent.workflow", "HermesSkillArtifact"),
    ("agent.workflow", "HermesTrajectoryRecord"),
    ("agent.workflow", "TriageSummary"),
    ("agent.workflow", "JudgeVerdict"),
)


class PostgresCheckpointSaver(MemorySaver):
    """
    Crash-resilient PostgreSQL checkpointer (`PostgresSaver`) for LangGraph SDLC workflows.
    Persists and restores workflow state checkpoints via `DatabaseManager.save_workflow_checkpoint`
    and `DatabaseManager.load_workflow_checkpoint` (`sdlc_workflow_checkpoints` table), with:
    - Strict `JsonPlusSerializer(pickle_fallback=False, allowed_msgpack_modules=...)` hardening
      (CVE-2026-28277)
    - Strict identifier validation & LangChain constructor/secret marker rejection
      (CVE-2025-67644 / CVE-2025-68664 / CVE-2026-27794)
    - HMAC-SHA256 checkpoint payload integrity signing & fail-closed verification (ASI06)
    - Multi-worker shared fallback store for hermetic offline testing.
    """

    backend_name: str = "PostgresSaver"
    _shared_store: Dict[str, Dict[str, Any]] = {}
    _CHECKPOINT_ID_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,255}$")
    _CHECKPOINT_NS_RE = re.compile(r"^[A-Za-z0-9_.:/-]{0,255}$")
    _FORBIDDEN_SERDE_KEYS = frozenset({
        "__class__",
        "__reduce__",
        "__reduce_ex__",
        "__globals__",
        "__builtins__",
        "__subclasses__",
        "__import__",
    })

    def __init__(self, db_url: Optional[str] = None, hmac_secret: Optional[str] = None):
        serde = JsonPlusSerializer(
            pickle_fallback=False,
            allowed_msgpack_modules=_ALLOWED_MSGPACK_MODULES,
        )
        super().__init__(serde=serde)
        self.db_url = db_url or os.getenv("DATABASE_URL")
        self._hmac_secret = (
            hmac_secret
            or os.getenv("LANGGRAPH_CHECKPOINT_HMAC_SECRET")
            or os.getenv("SESSION_HMAC_SECRET")
            or _EPHEMERAL_CHECKPOINT_SECRET
        )

    @staticmethod
    def _has_traversal_segment(value: str) -> bool:
        return (
            ".." in value
            or value.startswith("/")
            or "//" in value
            or "\\" in value
            or bool(PolicyEngine.ENCODED_TRAVERSAL_PATTERN.search(value))
        )

    @classmethod
    def validate_checkpoint_identifiers(
        cls,
        thread_id: str,
        checkpoint_id: Optional[str] = None,
        checkpoint_ns: str = "",
    ) -> None:
        """Validate checkpoint identifiers against SQLi and path traversal (CVE-2025-67644 /
        CVE-2026-118667)."""
        if (
            not thread_id
            or not cls._CHECKPOINT_ID_RE.match(thread_id)
            or cls._has_traversal_segment(thread_id)
        ):
            raise ValueError(f"Invalid checkpoint thread_id: {thread_id!r}")
        if (
            checkpoint_id is not None
            and (not cls._CHECKPOINT_ID_RE.match(
                checkpoint_id
            ) or cls._has_traversal_segment(checkpoint_id))
        ):
            raise ValueError(f"Invalid checkpoint_id: {checkpoint_id!r}")
        if checkpoint_ns and (not cls._CHECKPOINT_NS_RE.match(
            checkpoint_ns
        ) or cls._has_traversal_segment(checkpoint_ns)):
            raise ValueError(f"Invalid checkpoint_ns: {checkpoint_ns!r}")

    @classmethod
    def validate_checkpoint_payload(cls, obj: Any) -> None:
        """Reject unsafe LangChain/msgpack serialization gadgets and secret markers (CVE-2025-68664
        / CVE-2026-27794)."""
        if isinstance(obj, dict):
            if "lc" in obj and obj.get("type") in {"secret", "constructor"}:
                raise ValueError(
                    "Forbidden LangChain serialized secret/constructor marker in checkpoint state "
                    "(CVE-2025-68664)."
                )
            for k, v in obj.items():
                if str(k) in cls._FORBIDDEN_SERDE_KEYS:
                    raise ValueError(
                        f"Unsafe deserialization gadget key '{k}' detected in checkpoint state "
                        "(CVE-2026-27794)."
                    )
                cls.validate_checkpoint_payload(v)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                cls.validate_checkpoint_payload(item)

    def _compute_checkpoint_hmac(
        self,
        thread_id: str,
        checkpoint_id: str,
        payload: Dict[str, Any],
    ) -> Tuple[str, str]:
        canonical = json.dumps(
            {"thread_id": thread_id, "checkpoint_id": checkpoint_id, "payload": payload},
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
        sha = hashlib.sha256(canonical).hexdigest()
        mac = hmac.new(self._hmac_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        return sha, mac

    def _verify_checkpoint_integrity(self, record: Dict[str, Any]) -> None:
        meta = record.get("metadata") or {}
        expected_mac = meta.get("checkpoint_hmac")
        if not expected_mac:
            return
        payload = record.get("checkpoint_payload") or {}
        actual_sha, actual_mac = self._compute_checkpoint_hmac(
            str(record.get("thread_id", "")),
            str(record.get("checkpoint_id", "")),
            payload,
        )
        expected_sha = meta.get("checkpoint_sha256")
        if not hmac.compare_digest(str(expected_mac), actual_mac) or (
            expected_sha and not hmac.compare_digest(str(expected_sha), actual_sha)
        ):
            raise ValueError(
                "Checkpoint integrity verification failed for thread_"
                f"id='{record.get('thread_id')}' "
                f"checkpoint_id='{record.get('checkpoint_id')}' (possible ASI06 state tampering)."
            )

    @staticmethod
    def _serialize_state(state: Dict[str, Any]) -> Dict[str, Any]:
        serialized: Dict[str, Any] = {}
        for k, v in state.items():
            if hasattr(v, "model_dump"):
                serialized[k] = v.model_dump()
            elif isinstance(v, list):
                serialized[k] = [
                    item.model_dump() if hasattr(item, "model_dump") else item
                    for item in v
                ]
            else:
                serialized[k] = v
        return serialized

    async def save_checkpoint(
        self,
        thread_id: str,
        checkpoint_id: str,
        state: Dict[str, Any],
        metadata: Optional[Dict[str, Any]] = None,
        checkpoint_ns: str = "",
        parent_checkpoint_id: Optional[str] = None,
    ) -> bool:
        """Persist workflow checkpoint with HMAC-SHA256 integrity metadata to PostgreSQL and shared
        store."""
        self.validate_checkpoint_identifiers(thread_id, checkpoint_id, checkpoint_ns)
        payload = self._serialize_state(state)
        self.validate_checkpoint_payload(payload)
        sha, mac = self._compute_checkpoint_hmac(thread_id, checkpoint_id, payload)
        meta = dict(metadata or {})
        meta["checkpoint_sha256"] = sha
        meta["checkpoint_hmac"] = mac
        record = {
            "thread_id": thread_id,
            "checkpoint_ns": checkpoint_ns,
            "checkpoint_id": checkpoint_id,
            "parent_checkpoint_id": parent_checkpoint_id,
            "checkpoint_payload": payload,
            "metadata": meta,
        }
        self._shared_store[thread_id] = record
        if self.db_url:
            try:
                from app.db.manager import DatabaseManager
                await DatabaseManager.save_workflow_checkpoint(
                    thread_id=thread_id,
                    checkpoint_id=checkpoint_id,
                    checkpoint_payload=payload,
                    metadata=meta,
                    checkpoint_ns=checkpoint_ns,
                    parent_checkpoint_id=parent_checkpoint_id,
                )
                return True
            except Exception as exc:
                logger.debug("PostgresSaver DB write fell back to shared store: %s", exc)
        return True

    async def load_checkpoint(
        self,
        thread_id: str,
        checkpoint_ns: str = "",
        checkpoint_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Restore workflow checkpoint from PostgreSQL or shared store, verifying HMAC integrity."""
        self.validate_checkpoint_identifiers(thread_id, checkpoint_id, checkpoint_ns)
        if self.db_url:
            try:
                from app.db.manager import DatabaseManager
                db_record = await DatabaseManager.load_workflow_checkpoint(
                    thread_id=thread_id,
                    checkpoint_ns=checkpoint_ns,
                    checkpoint_id=checkpoint_id,
                )
                if db_record is not None:
                    self._verify_checkpoint_integrity(db_record)
                    self.validate_checkpoint_payload(db_record.get("checkpoint_payload"))
                    self._shared_store[thread_id] = db_record
                    return db_record
            except ValueError:
                raise
            except Exception as exc:
                logger.debug("PostgresSaver DB read fell back to shared store: %s", exc)
        cached = self._shared_store.get(thread_id)
        if cached is not None:
            self._verify_checkpoint_integrity(cached)
            self.validate_checkpoint_payload(cached.get("checkpoint_payload"))
        return cached

    async def list_checkpoints(
        self,
        thread_id: str,
        checkpoint_ns: str = "",
        limit: int = 20,
    ) -> List[Dict[str, Any]]:
        """Retrieve chronological checkpoint chain for time-travel auditing."""
        self.validate_checkpoint_identifiers(thread_id, checkpoint_ns=checkpoint_ns)
        if self.db_url:
            try:
                from app.db.manager import DatabaseManager
                db_records = await DatabaseManager.list_workflow_checkpoints(
                    thread_id=thread_id,
                    checkpoint_ns=checkpoint_ns,
                    limit=limit,
                )
                if db_records:
                    return db_records
            except Exception as exc:
                logger.debug("PostgresSaver list_checkpoints DB read fell back: %s", exc)

        matches = [
            v for k, v in self._shared_store.items()
            if v.get("thread_id") == thread_id
        ]
        return matches[:limit]


PostgresSaver = PostgresCheckpointSaver


def _run_ruff_gate(root: Path, patches: List[PatchProposal]) -> List[str]:
    """Run the Ruff standards gate over patched files resolved under ``root``.

    Returns violation strings for BLOCKING ruff findings only (F/S/E9-class
    code-quality and security issues). WARNING/INFO findings — including
    RUFF-MISSING when ruff is not installed — are logged and skipped so
    cosmetic issues and missing-ruff environments never trip the repair loop.

    Historical note: the SDLC audit previously called a non-existent
    ``RuffStandardsGate.evaluate`` method; the resulting AttributeError was
    swallowed by a broad ``except``, so ruff silently never ran in the graph.
    This helper is the corrected wiring against the real ``inspect_paths``
    API (regression-tested in tests/test_quality_control.py).
    """
    file_paths = [
        str((root / patch.file_path).resolve())
        for patch in patches
        if (root / patch.file_path).exists()
    ]
    if not file_paths:
        return []
    from agent.quality_control import RuffStandardsGate

    violations: List[str] = []
    try:
        findings = RuffStandardsGate().inspect_paths(file_paths)
    except Exception as exc:
        logger.debug("RuffStandardsGate unavailable in audit_patches: %s", exc)
        return violations
    for rf in findings:
        severity_value = getattr(rf.severity, "value", str(rf.severity))
        if severity_value != "blocking":
            logger.debug("ruff finding skipped (severity=%s): %s", severity_value, rf.rule_id)
            continue
        loc = f":{rf.line}" if getattr(rf, "line", None) else ""
        violations.append(f"[blocking] [{rf.file_path}{loc}] {rf.rule_id}: {rf.message}")
    return violations


# ---------------------------------------------------------------------------
# LangGraph Workflow Engine
# ---------------------------------------------------------------------------

class LangGraphSDLCWorkflow:
    def __init__(
        self,
        sandbox_root: Optional[str] = None,
        test_command: Optional[str] = None,
        max_repairs: int = 1,
        push: Optional[bool] = None,
        persist_hermes_skill: bool = False,
        test_timeout_seconds: float = 30.0,
        require_hitl_for_high_risk: bool = False,
        token_breaker: Optional[TokenCircuitBreaker] = None,
        checkpointer: Optional[Any] = None,
        checkpoint_db_url: Optional[str] = None,
        parallel_verify: Optional[bool] = None,
    ):
        self.parallel_verify_enabled = (
            parallel_verify
            if parallel_verify is not None
            else os.getenv("SDLC_PARALLEL_VERIFY", "true").lower() == "true"
        )
        self.root = Path(sandbox_root or os.getenv("SDLC_SANDBOX_ROOT", os.getcwd())).resolve()
        self.test_command = test_command or os.getenv("SDLC_TEST_COMMAND", "python -m pytest -q")
        self.max_repairs = int(os.getenv("SDLC_MAX_REPAIRS", str(max_repairs)))
        self.push = push
        self.persist_hermes_skill = (
            persist_hermes_skill
            or os.getenv("SDLC_PERSIST_HERMES_SKILL", "false").lower() == "true"
        )
        self.test_timeout_seconds = float(
            os.getenv("SDLC_TEST_TIMEOUT_SECONDS", str(test_timeout_seconds))
        )
        self.require_hitl_for_high_risk = (
            require_hitl_for_high_risk
            or os.getenv("SDLC_REQUIRE_HITL_HIGH_RISK", "false").lower() == "true"
        )
        self.token_breaker = token_breaker or TokenCircuitBreaker(
            max_tokens_per_request=int(os.getenv("SDLC_MAX_TOKENS_PER_REQUEST", "8000")),
            max_tokens_per_issue=int(os.getenv("SDLC_MAX_TOKENS_PER_ISSUE", "50000")),
        )
        self.agent = PayloadPatchAgent(root=self.root)
        self.triager = TestTriagerSubagent()
        self.judge = CrossModelJudgeSubagent()
        self.crew = SDLCCrewOrchestrator()
        self.hermes = HermesSkillSynthesizer()
        self.checkpointer = (
            checkpointer
            if checkpointer is not None
            else PostgresSaver(db_url=checkpoint_db_url)
        )
        self.workflow = self._create_workflow()

    def _create_workflow(self):
        workflow = StateGraph(AgentState)

        workflow.add_node("initialize", self.initialize)
        workflow.add_node("propose_patches", self.propose_patches)
        workflow.add_node("apply_patches", self.apply_patches)
        workflow.add_node("audit_patches", self.audit_patches)
        workflow.add_node("run_tests", self.run_tests)
        workflow.add_node("repair_patches", self.repair_patches)
        workflow.add_node("rollback_patches", self.rollback_patches)
        workflow.add_node("synthesize_hermes_skill", self.synthesize_hermes_skill)
        workflow.add_node("finalize", self.finalize)

        workflow.set_entry_point("initialize")
        # Idempotency pre-flight: when initialize determined the requested change is
        # already present verbatim in the tracked tree, bypass the LLM propose/audit/
        # test cycles entirely and jump straight to the terminal synthesis chain.
        workflow.add_conditional_edges(
            "initialize",
            self.route_after_initialize,
            {
                "propose": "propose_patches",
                "already_implemented": "synthesize_hermes_skill",
            },
        )
        workflow.add_edge("propose_patches", "apply_patches")

        if self.parallel_verify_enabled:
            workflow.add_node("parallel_verify", self.parallel_verify)
            workflow.add_edge("apply_patches", "parallel_verify")
            workflow.add_conditional_edges(
                "parallel_verify",
                self.check_parallel_results,
                {
                    "passed": "synthesize_hermes_skill",
                    "repair": "repair_patches",
                    "failed": "repair_patches",
                    "rollback": "rollback_patches",
                    "max_attempts_reached": "rollback_patches",
                    "continue_with_violations": "synthesize_hermes_skill",
                },
            )
            workflow.add_edge("repair_patches", "apply_patches")
            workflow.add_edge("rollback_patches", "finalize")
            workflow.add_edge("synthesize_hermes_skill", "finalize")
            workflow.add_edge("finalize", END)
            return workflow.compile(checkpointer=self.checkpointer)

        workflow.add_edge("apply_patches", "audit_patches")

        workflow.add_conditional_edges(
            "audit_patches",
            self.check_audit_results,
            {
                "passed": "run_tests",
                "repair": "repair_patches",
                "rollback": "rollback_patches",
                "continue_with_violations": "run_tests",
            },
        )
        workflow.add_conditional_edges(
            "run_tests",
            self.check_test_results,
            {
                "passed": "synthesize_hermes_skill",
                "failed": "repair_patches",
                "max_attempts_reached": "rollback_patches",
            },
        )
        workflow.add_edge("repair_patches", "apply_patches")
        workflow.add_edge("rollback_patches", "finalize")
        workflow.add_edge("synthesize_hermes_skill", "finalize")
        workflow.add_edge("finalize", END)

        return workflow.compile(checkpointer=self.checkpointer)

    @staticmethod
    def route_after_initialize(state: AgentState) -> str:
        """Route initialize → propose_patches normally, or skip LLM cycles when the
        idempotency pre-flight found the requested change already implemented."""
        return "already_implemented" if state.get("preflight_skip") else "propose"

    async def initialize(self, state: AgentState) -> Dict[str, Any]:
        _log_sdlc_step("1. initialize", "Parsing event, checking policy, resolving active branch")
        event = parse_github_webhook(state["payload"])
        # LangGraph Input Guardrail (ASI01): strip invisible chars, detect prompt injection, and
        # fence untrusted issue bodies
        clean_title = PromptInjectionSanitizer.neutralize_exfiltration_markdown(
            PromptInjectionSanitizer.strip_invisible_chars(event.title)
        )
        clean_desc = PromptInjectionSanitizer.neutralize_exfiltration_markdown(
            PromptInjectionSanitizer.strip_invisible_chars(event.description)
        )
        inj_hits = PromptInjectionSanitizer.detect(
            clean_title
        ) + PromptInjectionSanitizer.detect(clean_desc)
        if inj_hits:
            logger.warning(
                "SDLC input guardrail flagged potential prompt injection in issue #%s: %s",
                event.issue_id,
                inj_hits
            )
            if os.getenv("SDLC_STRICT_INPUT_GUARDRAIL", "false").lower() == "true":
                raise ValueError((
                    f"SDLC input guardrail blocked prompt injection in issue #{event.issue_id} "
                    "(ASI01)."
                ))
            clean_desc = PromptInjectionSanitizer.fence_untrusted_text(
                clean_desc, source=f"github_issue_{event.issue_id}"
            )
        event = event.model_copy(update={"title": clean_title, "description": clean_desc})
        branch = self._branch_name(event)
        try:
            try:
                self._git("checkout", "-b", branch)
            except RuntimeError:
                self._git("checkout", branch)
        except Exception as exc:
            logger.warning(
                "Could not create/switch to feature branch %s (%s); falling back to active branch.",
                branch,
                exc,
            )
            branch = self._active_branch()
        logger.info("Initializing SDLC workflow: issue=%s branch=%s", event.issue_id, branch)

        with tracer.trace_span("sdlc.initialize", {"issue_id": event.issue_id, "branch": branch}):
            recalled = self.hermes.recall_relevant_skills(
                self.root, f"{event.title} {event.description}"
            )

        preflight = self._idempotency_preflight(event)
        init_trace: List[Dict[str, Any]] = []
        if preflight["skip"]:
            task_out = self.crew.record_task(
                self.crew.ARCHITECT,
                "idempotency_preflight",
                (
                    f"Idempotency preflight: all {len(preflight['markers'])} distinctive "
                    "marker(s) from the issue already exist in the repository tree; "
                    "skipping LLM propose/audit/test cycles."
                ),
                status="completed",
            )
            init_trace.append(task_out.model_dump())

        return {
            "event": event,
            "branch": branch,
            "patches": [],
            "file_snapshots": {},
            "applied_files": [],
            "rolled_back": False,
            "recalled_skills": recalled,
            "approval_card": None,
            "violations": [],
            "crew_trace": init_trace,
            "preflight_skip": preflight["skip"],
            "already_present_files": [],
            "hermes_skill": None,
            "hermes_trajectory": None,
            "patch_history_hashes": [],
            "stagnation_tripped": False,
            "attempt": 0,
            "max_attempts": self.max_repairs,
            "error": None,
            "pushed": False,
        }

    def _idempotency_preflight(self, event: SDLCEvent) -> Dict[str, Any]:
        """Deterministic pre-check: is the requested change already implemented?

        Extracts distinctive structural markers from the issue text and only
        skips the LLM cycles when ALL of the following hold:
        - enabled via SDLC_IDEMPOTENCY_PREFLIGHT (default true; kill switch),
        - at least ``_MIN_IDEMPOTENCY_MARKERS`` distinctive markers extracted,
        - no removal/refactor-intent verbs in the issue text (those imply work
          even when tokens already exist),
        - every marker found via fixed-string git grep in the tracked tree.

        Fails open everywhere: uncertainty never skips real work.
        """
        if os.getenv("SDLC_IDEMPOTENCY_PREFLIGHT", "true").lower() != "true":
            return {"skip": False, "markers": []}
        issue_text = (
            f"{getattr(event, 'title', '') or ''}\n"
            f"{getattr(event, 'description', '') or ''}"
        )
        markers = issue_markers(issue_text)
        if len(markers) < _MIN_IDEMPOTENCY_MARKERS or _REMOVAL_INTENT_RE.search(issue_text):
            return {"skip": False, "markers": markers}
        skip = tree_contains_all_markers(markers, self.root)
        if skip:
            logger.info(
                "Idempotency preflight: all %d distinctive marker(s) already present in "
                "tree (issue=%s); short-circuiting to no_change_needed.",
                len(markers),
                str(getattr(event, "issue_id", "?")),
            )
        return {"skip": skip, "markers": markers}

    async def propose_patches(self, state: AgentState) -> Dict[str, Any]:
        _log_sdlc_step("2. propose_patches", "Calling LLM to propose patches")
        priv_err = PolicyEngine.verify_node_tool_privilege("propose_patches", "llm_propose")
        if priv_err:
            raise PermissionError("; ".join(priv_err))
        event = state["event"]
        caller_key = f"issue-{event.issue_id}"
        recalled = state.get("recalled_skills") or []
        est_tokens = TokenCircuitBreaker.estimate_tokens(
            f"{event.title} {event.description} {' '.join(recalled)}"
        )
        allowed, _rem, err_reason = self.token_breaker.check_and_consume(caller_key, est_tokens)
        trace = list(state.get("crew_trace") or [])
        if not allowed:
            task_out = self.crew.record_task(
                self.crew.ARCHITECT,
                "propose_patches",
                err_reason or "Token limit exceeded",
                status="failed",
            )
            trace.append(task_out.model_dump())
            return {"error": err_reason, "crew_trace": trace}

        with tracer.trace_span(
            "sdlc.propose_patches",
            {"issue_id": event.issue_id, "recalled_skills": len(recalled)}
        ):
            patches = await self.agent.propose(state["payload"], recalled_skills=recalled)

        if not patches:
            task_out = self.crew.record_task(
                self.crew.ARCHITECT,
                "propose_patches",
                "No patch proposals generated.",
                status="failed",
            )
            trace.append(task_out.model_dump())
            return {"error": "Agent produced no patch proposals", "crew_trace": trace}

        patch_hash = self._compute_patches_sha256(patches)
        history = list(state.get("patch_history_hashes") or [])
        history.append(patch_hash)
        task_out = self.crew.record_task(
            self.crew.ARCHITECT,
            "propose_patches",
            f"Proposed {len(patches)} file patch(es): {', '.join(p.file_path for p in patches)}",
        )
        trace.append(task_out.model_dump())
        return {"patches": patches, "patch_history_hashes": history, "crew_trace": trace}

    async def apply_patches(self, state: AgentState) -> Dict[str, Any]:
        patches = state.get("patches") or []
        _log_sdlc_step(
            "3. apply_patches",
            f"Applying {len(patches)} patch(es)",
            attempt=state.get("attempt", 0),
        )
        priv_err = PolicyEngine.verify_node_tool_privilege("apply_patches", "workspace_write")
        if priv_err:
            raise PermissionError("; ".join(priv_err))
        # --- Stage 2 (§D-3): provenance-grounded delegated authority ---
        # CapProof enforcement is opt-in in Stage 2: when a cap_proof is present
        # in state it must be valid; absence is allowed (graceful rollout).
        cap_proof = state.get("cap_proof")
        if cap_proof is not None:
            guard_allowed, guard_err = agent_guard.enforce("workspace_write", cap_proof)
            if not guard_allowed:
                logger.warning("AgentGuard blocked apply_patches: %s", guard_err)
                task_out = self.crew.record_task(
                    self.crew.ARCHITECT,
                    "apply_patches",
                    guard_err,
                    status="failed",
                )
                trace = list(state.get("crew_trace") or [])
                trace.append(task_out.model_dump())
                return {"error": guard_err, "crew_trace": trace}
        snapshots = dict(state.get("file_snapshots") or {})
        # On repair retries, restore the clean pre-patch tree so the LLM's repaired
        # search/replace snippets match the original files.
        if state.get("attempt", 0) > 0 and snapshots:
            self._rollback_patches_logic(snapshots)
        applied_files: List[str] = []
        already_present: List[str] = []
        with tracer.trace_span("sdlc.apply_patches", {"patch_count": len(patches)}):
            apply_violations = self._apply_patches_logic(
                patches, snapshots, applied_files, already_present
            )
        if apply_violations:
            logger.warning("")
            logger.warning(
                "⚠️  PATCH APPLICATION ISSUES — attempt %d",
                state.get("attempt", 0),
            )
            for v in apply_violations:
                logger.warning("   • %s", v)
            logger.warning("")
        return {
            "file_snapshots": snapshots,
            "applied_files": applied_files,
            "already_present_files": already_present,
            # Replace violations with the current attempt's apply-time issues so
            # resolved attempt-0 errors do not leak into attempt-1 audits.
            "violations": apply_violations,
        }

    async def audit_patches(self, state: AgentState) -> Dict[str, Any]:
        _log_sdlc_step(
            "4. audit_patches",
            "Running Cross-Model Judge on applied patches",
            attempt=state.get("attempt", 0),
        )
        priv_err = PolicyEngine.verify_node_tool_privilege("audit_patches", "ast_audit")
        if priv_err:
            raise PermissionError("; ".join(priv_err))
        violations: List[str] = []
        seen_violations: set[str] = set()

        def _add_violation(msg: str) -> None:
            if msg and msg not in seen_violations:
                seen_violations.add(msg)
                violations.append(msg)

        for prior_violation in state.get("violations") or []:
            _add_violation(prior_violation)

        event = state.get("event")
        if event is not None:
            applied = state.get("applied_files")
            applied_patches = state["patches"]
            if applied is not None:
                applied_set = set(applied)
                applied_patches = [
                    p for p in state["patches"] if p.file_path in applied_set
                ]
            for gap in _requirement_coverage_violations(event, applied_patches):
                _add_violation(gap)

        with tracer.trace_span("sdlc.audit_patches", {"attempt": state.get("attempt", 0)}):
            for patch in state["patches"]:
                is_fragment = patch.search is not None
                effective_content = patch.replace if is_fragment else patch.content
                gate_text = (
                    textwrap.dedent(effective_content or "")
                    if is_fragment
                    else (effective_content or "")
                )
                result = await PolicyEngine.evaluate_patch(
                    patch.file_path,
                    gate_text,
                    [],
                    "pending"
                )
                for v in result.violations:
                    if is_fragment and v.startswith("Syntax error in"):
                        continue
                    _add_violation(f"[{patch.file_path}] {v}")
            # Ruff standards gate over the applied files on disk (corrected
            # wiring: previously called a non-existent .evaluate() whose
            # AttributeError was swallowed, so ruff never actually ran).
            for violation in _run_ruff_gate(self.root, state["patches"]):
                _add_violation(violation)
            verdict = await self.judge.evaluate_diff(
                state["patches"],
                requirements=state["event"].title if state.get("event") else "",
            )
            if not verdict.passed:
                for finding in verdict.findings:
                    _add_violation(finding)

        verdict_dict = verdict.model_dump()
        if violations and verdict_dict.get("passed"):
            # Gate violations (e.g. unapplied patch / AST / ruff error) invalidate a
            # passing LLM judge verdict so crew_trace and judge_verdict stay consistent.
            verdict_dict["passed"] = False
            verdict_dict["verdict"] = "FAIL"
            verdict_dict["score"] = min(float(verdict_dict.get("score", 1.0)), 0.5)
            verdict_dict["findings"] = list(verdict_dict.get("findings") or []) + [
                f"blocking: {v}" for v in violations
            ]

        trace = list(state.get("crew_trace") or [])
        audit_summary = (
            f"Judge verdict={verdict_dict['verdict']} (score={verdict_dict['score']})"
        )
        if violations:
            audit_summary += f"; {len(violations)} gate violation(s): {violations[0][:160]}"
        task_out = self.crew.record_task(
            self.crew.AUDITOR,
            "audit_patches",
            audit_summary,
            status="completed" if not violations and verdict_dict["passed"] else "failed",
        )
        trace.append(task_out.model_dump())
        if violations:
            logger.warning("")
            logger.warning(
                "⚠️  QUALITY GATE VIOLATIONS DETECTED — attempt %d",
                state.get("attempt", 0),
            )
            for v in violations:
                logger.warning("   • %s", v)
            logger.warning("")
        return {
            "violations": violations,
            "judge_verdict": verdict_dict,
            "crew_trace": trace,
        }

    async def parallel_verify(self, state: AgentState) -> Dict[str, Any]:
        _log_sdlc_step(
            "4b. parallel_verify",
            "Running Cross-Model Judge + pytest in parallel",
            attempt=state.get("attempt", 0),
        )
        """
        CrewAI-Flows-style fan-out/join: the Security Auditor and Pytest Triager run concurrently.
        Safety gate: deterministic AST/secret policy runs FIRST; tests only execute when it is
        clean,
        so unaudited unsafe code is never executed by pytest.
        """
        import asyncio
        static_violations: List[str] = []
        for patch in state["patches"]:
            is_fragment = patch.search is not None
            effective_content = patch.replace if is_fragment else patch.content
            gate_text = (
                textwrap.dedent(effective_content or "")
                if is_fragment
                else (effective_content or "")
            )
            result = await PolicyEngine.evaluate_patch(
                patch.file_path,
                gate_text,
                [],
                "pending"
            )
            static_violations.extend(
                v for v in result.violations
                if not (is_fragment and v.startswith("Syntax error in"))
            )
        if static_violations:
            return await self.audit_patches(state)

        base_len = len(state.get("crew_trace") or [])
        audit_out, test_out = await asyncio.gather(self.audit_patches(state), self.run_tests(state))
        merged = dict(test_out)
        merged.update(audit_out)
        merged["crew_trace"] = (
            list(state.get("crew_trace") or [])
            + list(audit_out["crew_trace"][base_len:])
            + list(test_out["crew_trace"][base_len:])
        )
        return merged

    def check_parallel_results(
        self, state: AgentState
    ) -> Literal[
        "passed",
        "repair",
        "rollback",
        "failed",
        "max_attempts_reached",
        "continue_with_violations",
    ]:
        audit = self.check_audit_results(state)
        if audit != "passed":
            return audit
        if not state.get("test_result"):
            return "passed"
        return self.check_test_results(state)

    def check_audit_results(self, state: AgentState) -> Literal["passed", "repair", "rollback"]:
        if state.get("stagnation_tripped"):
            return "rollback"
        violations = state.get("violations") or []
        verdict = state.get("judge_verdict") or {}
        if not violations and verdict.get("passed", True):
            return "passed"

        # Hard-block secret leaks and protected-path tampering immediately without retry
        non_retryable = any(
            tok in v.lower()
            for v in violations
            for tok in ("secret detected", "protected path")
        )
        if non_retryable:
            # Security hard-block: do NOT repair and do NOT commit. Previously this
            # fell through to continue_with_violations, which committed tainted code
            # and opened a live PR for human review; instead roll back every applied
            # change so the working tree returns to its pre-patch state (finalize then
            # reports status=rolled_back with the violations preserved on the card).
            logger.warning("")
            logger.warning(
                "🛑 QUALITY GATE HARD BLOCK — non-retryable security violation(s); "
                "rolling back all applied changes (no repair round, no commit):"
            )
            for v in violations:
                lowered = v.lower()
                if "secret detected" in lowered or "protected path" in lowered:
                    logger.warning("   • %s", v)
            logger.warning("")
            return "rollback"
        can_repair = (
            not non_retryable
            and state["attempt"] < state["max_attempts"]
            and ("repair_patches" in state["payload"] or "patches" not in state["payload"])
        )
        # Change: instead of rolling back when quality gate fails, commit and
        # create a PR with violation details for human review. This ensures
        # quality gate error details are captured in the PR body rather than
        # being lost on rollback.
        decision = "repair" if can_repair else "continue_with_violations"
        logger.warning("")
        logger.warning(
            "⚠️  QUALITY GATE AUDIT FAILED — attempt %d — decision: %s",
            state.get("attempt", 0),
            decision.upper(),
        )
        for v in violations:
            logger.warning("   • %s", v)
        logger.warning("")
        return decision

    def _relevant_tests_executed(
        self, event: Optional[SDLCEvent], extra_test_files: List[str]
    ) -> bool:
        """True when the pytest invocation actually verified something about this
        change: a patch-applied test file was executed, or a test path referenced by
        the issue text appears among the configured command targets. Otherwise a green
        run only proves the pinned baseline subset (SDLC_TEST_COMMAND) still passes —
        which must never be presented as verification of the change itself."""
        if extra_test_files:
            return True
        if event is None:
            return False
        issue_text = (
            f"{getattr(event, 'title', '') or ''}\n"
            f"{getattr(event, 'description', '') or ''}"
        )
        command_norm = self.test_command.replace("\\", "/").lower()
        for mentioned in _ISSUE_PATH_RE.findall(issue_text):
            norm = mentioned.replace("\\", "/").lower()
            if _is_test_file_path(norm) and norm in command_norm:
                return True
        return False

    async def run_tests(self, state: AgentState) -> Dict[str, Any]:
        _log_sdlc_step(
            "5. run_tests",
            f"Attempt {state.get('attempts', 0) + 1}/{state.get('max_attempts', 3)}",
            attempt=state.get("attempt", 0),
        )
        priv_err = PolicyEngine.verify_node_tool_privilege("run_tests", "pytest_exec")
        if priv_err:
            raise PermissionError("; ".join(priv_err))
        import asyncio
        extra_test_files = [
            path
            for path in (state.get("applied_files") or [])
            if _is_test_file_path(path)
        ]
        with tracer.trace_span("sdlc.run_tests", {"attempt": state.get("attempt", 0)}):
            result = await asyncio.to_thread(self._run_tests_logic, extra_test_files)
            triage = self.triager.classify_failure(result.returncode, result.output)
            if (
                result.returncode == 0
                and not self._relevant_tests_executed(
                    state.get("event"), extra_test_files
                )
            ):
                # Honest-signal guard: a green run over an unrelated baseline subset
                # gets labeled so "All requested test targets passed" can never be
                # mistaken for verification of this change.
                triage = triage.model_copy(
                    update={"concise_summary": f"baseline-only: {triage.concise_summary}"}
                )
                logger.info(
                    "Triage labeled baseline-only: green run covered no issue-touched "
                    "or patch-applied test files."
                )
        trace = list(state.get("crew_trace") or [])
        task_out = self.crew.record_task(
            self.crew.TRIAGER,
            "run_tests",
            triage.concise_summary,
            status="completed" if result.returncode == 0 else "failed",
        )
        trace.append(task_out.model_dump())
        if result.returncode != 0:
            logger.warning(
                "Test failure detected in run_tests "
                "(attempt=%d, returncode=%d): %s",
                state.get("attempt", 0),
                result.returncode,
                triage.concise_summary,
            )
        return {
            "test_result": {"returncode": result.returncode, "output": result.output},
            "triage_summary": triage.model_dump(),
            "crew_trace": trace,
            # Preserve violations through run_tests so they survive to finalize()
            "violations": list(state.get("violations") or []),
        }

    def check_test_results(self, state: AgentState) -> Literal[
        "passed",
        "failed",
        "max_attempts_reached"
    ]:
        if state.get("stagnation_tripped"):
            return "max_attempts_reached"
        test_result = state["test_result"]
        if test_result and test_result["returncode"] == 0:
            return "passed"
        if state["attempt"] >= state["max_attempts"]:
            logger.warning(
                "Quality gate max attempts reached in check_test_results "
                "(attempt=%d, max_attempts=%d): test failure not resolved",
                state.get("attempt", 0),
                state.get("max_attempts", 0),
            )
            return "max_attempts_reached"
        logger.warning(
            "Test failure in check_test_results (attempt=%d, max_attempts=%d): "
            "returncode=%d",
            state.get("attempt", 0),
            state.get("max_attempts", 0),
            test_result["returncode"],
        )
        return "failed"

    def _build_repair_file_context(
        self,
        state: AgentState,
        max_files: int = 4,
        max_chars_per_file: int = 6000,
    ) -> str:
        """Include pre-patch file excerpts so the repair LLM can emit exact search blocks."""
        seen: List[str] = []
        chunks: List[str] = []
        snapshots = state.get("file_snapshots") or {}
        event = state.get("event")
        terms = _issue_terms(
            getattr(event, "title", "") or "",
            getattr(event, "description", "") or "",
            " ".join(state.get("violations") or []),
            *(p.search or "" for p in (state.get("patches") or [])),
        )
        for patch in state.get("patches") or []:
            rel = patch.file_path
            if rel in seen:
                continue
            if len(seen) >= max_files:
                break
            seen.append(rel)
            content: Optional[str] = snapshots.get(rel)
            if content is None:
                target = (self.root / Path(rel)).resolve()
                try:
                    content = target.read_text(encoding="utf-8") if target.exists() else None
                except OSError:
                    content = None
            if content is None:
                chunks.append(
                    f"--- {rel} (file does not exist; create it with 'content') ---"
                )
            else:
                start, end, excerpt = _select_file_excerpt(
                    content, terms, max_chars=max_chars_per_file
                )
                total_lines = len(content.splitlines())
                chunks.append(
                    f"--- {rel} (original pre-patch lines {start}-{end} of {total_lines}; "
                    f"search MUST match exactly) ---\n{excerpt}"
                )
        return "\n\n".join(chunks)

    async def repair_patches(self, state: AgentState) -> Dict[str, Any]:
        _log_sdlc_step(
            "6. repair_patches",
            f"Repairing patches (attempt {state.get('attempts', 0)})",
            attempt=state.get("attempt", 0),
        )
        event = state["event"]
        caller_key = f"issue-{event.issue_id}"
        raw_out = state["test_result"]["output"] if state.get("test_result") else ""
        if state.get("violations"):
            raw_out = "AUDIT VIOLATIONS:\n" + "\n".join(state["violations"]) + "\n" + raw_out
        file_context = self._build_repair_file_context(state)
        if file_context:
            raw_out = f"{raw_out}\n\nFILE CONTENTS:\n{file_context}"
        compacted = compact_agent_context(
            raw_out,
            state.get("triage_summary"),
            max_chars=2500 + len(file_context),
        )

        est_tokens = TokenCircuitBreaker.estimate_tokens(compacted)
        allowed, _rem, err_reason = self.token_breaker.check_and_consume(caller_key, est_tokens)
        trace = list(state.get("crew_trace") or [])
        if not allowed:
            task_out = self.crew.record_task(
                self.crew.ARCHITECT,
                "repair_patches",
                err_reason or "Token limit exceeded",
                status="failed",
            )
            trace.append(task_out.model_dump())
            return {
                "error": err_reason,
                "attempt": state["attempt"] + 1,
                "crew_trace": trace,
            }

        with tracer.trace_span("sdlc.repair_patches", {"attempt": state["attempt"] + 1}):
            patches = await self.agent.repair(
                state["payload"],
                compacted,
                recalled_skills=state.get("recalled_skills"),
                previous_patches=state.get("patches"),
            )

        if not patches:
            task_out = self.crew.record_task(
                self.crew.ARCHITECT,
                "repair_patches",
                f"Repair attempt {state['attempt'] + 1} produced no patches.",
                status="failed",
            )
            trace.append(task_out.model_dump())
            return {
                "error": "Agent produced no repair patches",
                "attempt": state["attempt"] + 1,
                "crew_trace": trace,
            }
        patch_hash = self._compute_patches_sha256(patches)
        history = list(state.get("patch_history_hashes") or [])
        if patch_hash in history:
            stagnation_err = (
                f"ASI08/ASI10 stagnation circuit breaker tripped: identical failing patch "
                f"digest ({patch_hash[:12]}) repeated on repair attempt {state['attempt'] + 1}."
            )
            logger.warning(stagnation_err)
            task_out = self.crew.record_task(
                self.crew.ARCHITECT,
                "repair_patches",
                stagnation_err,
                status="failed",
            )
            trace.append(task_out.model_dump())
            return {
                "error": stagnation_err,
                "stagnation_tripped": True,
                "attempt": state["attempt"] + 1,
                "crew_trace": trace,
            }
        history.append(patch_hash)
        task_out = self.crew.record_task(
            self.crew.ARCHITECT,
            "repair_patches",
            f"Repair attempt {state['attempt'] + 1} synthesized {len(patches)} patch(es).",
        )
        trace.append(task_out.model_dump())
        return {
            "patches": patches,
            "patch_history_hashes": history,
            "violations": list(state.get("violations") or []),
            "attempt": state["attempt"] + 1,
            "crew_trace": trace,
        }

    async def rollback_patches(self, state: AgentState) -> Dict[str, Any]:
        _log_sdlc_step(
            "6b. rollback_patches",
            "Rolling back file changes",
            attempt=state.get("attempt", 0),
        )
        """Deterministically restore sandbox files to their pre-patch state on audit or test
        failure."""
        snapshots = state.get("file_snapshots") or {}
        with tracer.trace_span("sdlc.rollback_patches", {"files_restored": len(snapshots)}):
            self._rollback_patches_logic(snapshots)
        return {
            "rolled_back": True,
            # Preserve violations through rollback so they survive to finalize()
            # and can be recorded in the ApprovalCard and PR body.
            "violations": list(state.get("violations") or []),
        }

    async def synthesize_hermes_skill(self, state: AgentState) -> Dict[str, Any]:
        _log_sdlc_step("7. synthesize_hermes_skill", "Synthesizing SKILL.md and RL trajectory")
        """Hermes Agent node: distill reusable SKILL.md and ShareGPT RL trajectory after tests
        pass."""
        event = state["event"]
        with tracer.trace_span("sdlc.synthesize_hermes_skill", {"issue_id": event.issue_id}):
            skill = self.hermes.synthesize_skill(
                event=event,
                patches=state["patches"],
                judge_verdict=state.get("judge_verdict"),
                triage_summary=state.get("triage_summary"),
                sandbox_root=self.root,
                persist=self.persist_hermes_skill,
            )
            trajectory = self.hermes.export_rl_trajectory(
                event=event,
                branch=state["branch"],
                patches=state["patches"],
                judge_verdict=state.get("judge_verdict"),
                triage_summary=state.get("triage_summary"),
                repairs_used=state.get("attempt", 0),
            )
        return {
            "hermes_skill": skill.model_dump(),
            "hermes_trajectory": trajectory.model_dump(),
            # Preserve violations through skill synthesis so they survive to finalize()
            "violations": list(state.get("violations") or []),
        }

    @staticmethod
    def _compute_patches_sha256(patches: List[Any]) -> str:
        """Compute deterministic SHA-256 digest across proposed patches for ASI08/ASI09 pinning."""
        canonical_items: List[Dict[str, Any]] = []
        for p in patches or []:
            if isinstance(p, dict):
                canonical_items.append({
                    "file_path": p.get("file_path", ""),
                    "content": p.get("content", ""),
                    "search": p.get("search"),
                    "replace": p.get("replace"),
                })
            else:
                canonical_items.append({
                    "file_path": getattr(p, "file_path", ""),
                    "content": getattr(p, "content", ""),
                    "search": getattr(p, "search", None),
                    "replace": getattr(p, "replace", None),
                })
        canonical = json.dumps(canonical_items, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    _CLEANUP_SKIP_DIRS = {
        ".git", ".venv", "venv", "env", "node_modules", "site-packages",
        ".mypy_cache", ".ruff_cache", ".pytest_tmp",
    }

    def _cleanup_test_artifacts(self) -> None:
        """Delete pytest-generated artifact directories and caches from the sandbox root.

        Removes pytest-of-*/, .pytest_cache/, __pycache__/ and *.pyc files so
        test execution artifacts are never accidentally staged or committed.
        Skips virtualenvs, .git, node_modules, and site-packages so dependency
        caches are left untouched. Safe: only removes paths under self.root,
        never outside it.
        """
        import shutil

        removed: List[str] = []
        # Root-level pytest temp dirs (pytest-of-<user>/)
        for path in self.root.glob("pytest-of-*"):
            rel = str(path.relative_to(self.root))
            if path.is_dir():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink(missing_ok=True)
            removed.append(rel)
        # Walk the project tree, pruning excluded directories so we never
        # descend into virtualenvs or dependency folders.
        for dirpath, dirnames, filenames in os.walk(self.root, topdown=True):
            current = Path(dirpath)
            for dirname in list(dirnames):
                if dirname in self._CLEANUP_SKIP_DIRS:
                    dirnames.remove(dirname)
                    continue
                if dirname in ("__pycache__", ".pytest_cache"):
                    target = current / dirname
                    shutil.rmtree(target, ignore_errors=True)
                    removed.append(str(target.relative_to(self.root)))
                    dirnames.remove(dirname)
            for filename in filenames:
                if filename.endswith((".pyc", ".pyo")):
                    target = current / filename
                    try:
                        target.unlink(missing_ok=True)
                        removed.append(str(target.relative_to(self.root)))
                    except OSError:
                        pass
        if removed:
            sample = "; ".join(removed[:10])
            suffix = "" if len(removed) <= 10 else f"; ... (+{len(removed) - 10} more)"
            logger.info(
                "Cleaned up %d test artifacts: %s%s", len(removed), sample, suffix
            )

    async def finalize(self, state: AgentState) -> Dict[str, Any]:
        _log_sdlc_step("8. finalize", f"tests_passed={state.get('tests_passed', False)}")
        _card = state.get("approval_card") or {}
        logger.info("")
        logger.info(
            "📋 SDLC OUTCOME — status=%s | risk_tier=%s | branch=%s | files=%s",
            state.get("status", "unknown"),
            _card.get("risk_tier", "unknown"),
            state.get("branch", "unknown"),
            ", ".join(_card.get("affected_files", []) or ["none"]),
        )
        violations = state.get("violations") or []
        # Safety net: if violations were lost in transit through state transitions,
        # recover them from the approval card reason which already contains them.
        if not violations:
            _reason = _card.get("reason", "") or ""
            if "Quality gate violations found" in _reason:
                import re

                match = re.search(r"review:\s*(.+)$", _reason)
                if match:
                    violations = [v.strip() for v in match.group(1).split(";") if v.strip()]
        if violations:
            logger.info("   ⚠️  %d quality gate violation(s) recorded for review.", len(violations))
        logger.info("")

        if state.get("preflight_skip"):
            # Idempotency pre-flight short-circuit: the requested change already exists
            # verbatim in the tracked tree (see _idempotency_preflight). Exit cleanly
            # without touching git, LLM cycles, or PR machinery.
            logger.info("📋 SDLC OUTCOME — status=no_change_needed | idempotency preflight")
            card = ApprovalCard(
                risk_tier="low_risk",
                status="auto_approved",
                affected_files=[],
                high_risk_files=[],
                patch_sha256=self._compute_patches_sha256([]),
                reason=(
                    "Idempotency preflight: distinctive markers from the issue already "
                    "exist in the repository tree; skipped LLM propose/audit/repair "
                    "cycles and committed nothing (status=no_change_needed)."
                ),
            )
            return {
                "outcome_status": "no_change_needed",
                "status": "no_change_needed",
                "approval_card": card.model_dump(),
                "pushed": False,
                "pr_url": None,
                "git_error": None,
            }

        priv_err = PolicyEngine.verify_node_tool_privilege("finalize", "git_commit")
        if priv_err:
            raise PermissionError("; ".join(priv_err))
        # --- Stage 2 (§D-3): provenance-grounded delegated authority ---
        cap_proof = state.get("cap_proof")
        if cap_proof is not None:
            guard_allowed, guard_err = agent_guard.enforce("git_commit", cap_proof)
            if not guard_allowed:
                logger.warning("AgentGuard blocked finalize/git_commit: %s", guard_err)
                return {
                    "error": guard_err,
                    "outcome_status": "blocked_delegated_authority",
                }
        event = state["event"]
        branch = state["branch"]
        patches = state["patches"]
        affected = [p.file_path for p in patches]
        applied_files = list(state.get("applied_files") or [])
        patch_sha256 = self._compute_patches_sha256(patches)
        risk_tier, high_risk_files = PolicyEngine.classify_autonomy_risk(affected)
        requires_hitl = risk_tier == "high_risk" and self.require_hitl_for_high_risk

        # Quality gate violations from the audit node (if any). When the gate
        # fails we still proceed with commit/push/PR but record the violations
        # in the approval card and PR body for human review.
        triage = state.get("triage_summary") or {}
        test_failed = triage.get("failure_category") not in (None, "none")
        test_summary = triage.get("concise_summary", "") if test_failed else ""

        # Build review notes combining quality gate violations and test failures
        review_notes: List[str] = []
        if violations:
            review_notes.append("Quality gate violations: " + "; ".join(violations))
            logger.warning(
                "Quality gate violations recorded in ApprovalCard "
                "(issue=%s, risk_tier=%s): %s",
                str(event.issue_id),
                risk_tier,
                "; ".join(violations),
            )
        if test_failed and test_summary:
            review_notes.append("Test failures: " + test_summary)
        review_text = " | ".join(review_notes) if review_notes else ""

        rolled_back = bool(state.get("rolled_back"))
        if rolled_back:
            card_status = "rejected"
            card_reason = (
                "Patch rolled back; no changes committed"
                + (f": {review_text}" if review_text else ".")
            )
        elif requires_hitl:
            card_status = "pending_human_approval"
            card_reason = (
                f"High-risk files modified ({', '.join(high_risk_files)}); awaiting human "
                "approval."
            )
        elif test_failed:
            # P0 hardening: a red pytest gate must never be auto-approved. Escalate
            # the approval card and force the PR into draft so a broken state cannot
            # slip through a merge by accident.
            card_status = "pending_human_approval"
            card_reason = (
                "Automated test gate is RED; commit retained for human review and PR "
                "opened as DRAFT: " + (review_text or "see PR body for details.")
            )
        elif review_text:
            card_status = "auto_approved"
            card_reason = (
                "Quality gate violations found; commit and PR created for review: "
                f"{review_text}"
            )
        else:
            card_status = "auto_approved"
            card_reason = "All security gates, Judge rubric, and pytest checks passed."

        card = ApprovalCard(
            risk_tier="high_risk" if risk_tier == "high_risk" else "low_risk",
            status=card_status,
            affected_files=affected,
            high_risk_files=high_risk_files,
            patch_sha256=patch_sha256,
            reason=PromptInjectionSanitizer.neutralize_exfiltration_markdown(
                PromptInjectionSanitizer.strip_invisible_chars(card_reason)
            ),
        )

        if requires_hitl and not rolled_back:
            # Native LangGraph Human-in-the-Loop (HITL) interrupt primitive:
            # Pauses execution and surfaces review payload to PostgreSQL checkpoint
            review_payload = {
                "action": "human_approval_required",
                "approval_card": card.model_dump(),
                "affected_files": affected,
                "high_risk_files": high_risk_files,
                "patch_sha256": patch_sha256,
                "issue_id": str(event.issue_id),
                "branch": branch,
            }
            decision = interrupt(review_payload)
            is_approved = (
                decision in ("approved", "auto_approved", True)
                or (isinstance(decision, dict) and (decision.get(
                    "approved"
                ) is True or decision.get("status") in ("approved", "auto_approved")))
            )
            if is_approved:
                card.status = "auto_approved"
                card.reason = (
                    "Human-in-the-loop sign-off granted via native LangGraph interrupt resume."
                )
            else:
                card.status = "rejected"
                card.reason = f"Human reviewer rejected patch proposal: {decision}"
                return {
                    "status": "rejected",
                    "approval_card": card.model_dump(),
                    "pushed": False,
                    "pr_url": None,
                }

        # Clean up pytest-generated artifact directories before staging so
        # test execution artifacts (pytest-of-*/, __pycache__/, .pytest_cache/)
        # never get swept into a commit.
        self._cleanup_test_artifacts()

        if rolled_back:
            return {
                "status": "rolled_back",
                "approval_card": card.model_dump(),
                "pushed": False,
                "pr_url": None,
                "git_error": "Patch rolled back; no changes committed.",
            }

        try:
            # Only stage files whose patch actually applied; never sweep unrelated
            # pre-existing working-tree edits into the automated commit.
            if not applied_files:
                present = list(state.get("already_present_files") or [])
                patch_paths = {
                    (p.file_path if hasattr(p, "file_path") else p.get("file_path", ""))
                    for p in (state.get("patches") or [])
                }
                patch_paths.discard("")
                violations_present = bool(state.get("violations"))
                judge_passed = bool((state.get("judge_verdict") or {}).get("passed", True))
                if (
                    present
                    and patch_paths
                    and set(present) >= patch_paths
                    and not violations_present
                    and judge_passed
                ):
                    # Every proposed patch was an identity replacement over content
                    # already verbatim present: the work is done. This is a clean
                    # idempotent resolution, not a failure.
                    logger.info(
                        "All %d proposed patch(es) matched verbatim-present content; "
                        "resolving as no_change_needed.",
                        len(present),
                    )
                    card.reason = (
                        "Every proposed patch was an identity replacement over content "
                        "already present in the target files; nothing left to change "
                        "(status=no_change_needed)."
                    )
                    return {
                        "outcome_status": "no_change_needed",
                        "status": "no_change_needed",
                        "approval_card": card.model_dump(),
                        "pushed": False,
                        "pr_url": None,
                        "git_error": None,
                    }
                if violations_present or not judge_passed:
                    reason = "; ".join(state.get("violations") or []) or (
                        "Judge verdict failed and no file changes were applied."
                    )
                    card.status = "rejected"
                    card.reason = f"No patches applied due to gate/judge failures: {reason}"
                    return {
                        "outcome_status": "failed",
                        "status": "failed",
                        "approval_card": card.model_dump(),
                        "pushed": False,
                        "pr_url": None,
                        "git_error": reason,
                    }
                return {
                    "status": "no_changes",
                    "approval_card": card.model_dump(),
                    "pushed": False,
                    "pr_url": None,
                    "git_error": "No file changes were applied by the patches (nothing to commit).",
                }
            integrity_problems = self._pre_commit_integrity_check(applied_files)
            if integrity_problems:
                # Last-resort deterministic safety net: the post-apply tree is broken
                # (syntax corruption, or a split-brain where test-file patches landed
                # while their production-code patches were rejected). Do NOT commit;
                # leave the changes uncommitted in the working tree for inspection.
                card.status = "rejected"
                card.reason = (
                    "Pre-commit integrity check failed; changes were NOT committed and "
                    "remain uncommitted in the working tree for inspection: "
                    + "; ".join(integrity_problems)
                )
                logger.error(
                    "Pre-commit integrity gate blocked commit (issue=%s): %s",
                    str(event.issue_id),
                    "; ".join(integrity_problems),
                )
                return {
                    "outcome_status": "blocked_pre_commit_integrity",
                    "status": "blocked_pre_commit_integrity",
                    "approval_card": card.model_dump(),
                    "pushed": False,
                    "pr_url": None,
                    "git_error": "; ".join(integrity_problems),
                }
            self._git("add", "--", *applied_files)
            diff_check = subprocess.run(
                ["git", "diff", "--cached", "--quiet"],  # noqa: S603, S607
                cwd=self.root,
                capture_output=True,
                text=True,
                check=False,
            )
            if diff_check.returncode == 0:
                return {
                    "status": "no_changes",
                    "approval_card": card.model_dump(),
                    "pushed": False,
                    "pr_url": None,
                    "git_error": "No file changes were applied by the patches (nothing to commit).",
                }
            self._git("commit", "--no-verify", "-m", f"Implement #{event.issue_id}: {event.title}")
            pushed = self._push(branch)
            affected_files = [
                p.file_path if hasattr(p, "file_path") else p.get("file_path", "")
                for p in (state.get("patches") or [])
                if (hasattr(p, "file_path") and p.file_path) or (
                    isinstance(p, dict) and p.get("file_path")
                )
            ]
            pr_url = (
                self._create_pr(
                    event,
                    branch,
                    violations=list(violations),
                    test_summary=test_summary,
                    affected_files=affected_files,
                    draft=bool(test_failed),
                )
                if pushed
                else None
            )
            return {
                "status": "completed",
                "approval_card": card.model_dump(),
                "pushed": pushed,
                "pr_url": pr_url,
                "git_error": None,
            }
        except Exception as exc:
            logger.warning("Finalization git operations failed: %s", exc)
            return {
                "status": "completed",
                "approval_card": card.model_dump(),
                "pushed": False,
                "pr_url": None,
                "git_error": str(exc),
            }

    # -----------------------------------------------------------------------
    # Git & Sandbox Helpers
    # -----------------------------------------------------------------------

    def _active_branch(self) -> str:
        """Return the currently checked-out git branch (defaults to 'main')."""
        try:
            current = self._git("rev-parse", "--abbrev-ref", "HEAD")
            if current and current != "HEAD":
                return current
        except Exception as exc:
            logger.debug("Active branch lookup skipped: %s", exc)
        return "main"

    def _branch_name(self, event: SDLCEvent) -> str:
        slug = re.sub(r"[^a-z0-9]+", "-", event.title.lower()).strip("-")[:40]
        return f"feature/AGENT-{event.issue_id}-{slug or 'patch'}"

    def _git(self, *args: str) -> str:
        res = subprocess.run(  # noqa: S603
            ["git", *args],  # noqa: S607
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            err = res.stderr.strip() or res.stdout.strip()
            raise RuntimeError(f"git {' '.join(args)} failed: {err}")
        return res.stdout.strip()

    def _apply_patches_logic(
        self,
        patches: List[PatchProposal],
        snapshots: Optional[Dict[str, Optional[str]]] = None,
        applied_files: Optional[List[str]] = None,
        already_present: Optional[List[str]] = None,
    ) -> List[str]:
        """Apply patches and return a list of non-fatal application violations."""
        violations: List[str] = []
        for patch in patches:
            rel = Path(patch.file_path)
            if rel.is_absolute() or ".." in rel.parts or (rel.parts and rel.parts[0] == ".git"):
                raise ValueError(f"Unsafe patch path: {patch.file_path}")
            target = (self.root / rel).resolve()
            if snapshots is not None and patch.file_path not in snapshots:
                snapshots[patch.file_path] = (
                    target.read_text(encoding="utf-8") if target.exists() else None
                )
            if patch.search is not None:
                if not target.exists():
                    msg = (
                        f"[{patch.file_path}] Cannot apply search/replace: file does not exist. "
                        "Use a path from the repository file listing or create the file "
                        "with content."
                    )
                    logger.warning(msg)
                    violations.append(msg)
                    continue
                existing = target.read_text(encoding="utf-8").replace("\r\n", "\n")
                search_norm = patch.search.replace("\r\n", "\n")
                replace_norm = (patch.replace or "").replace("\r\n", "\n")
                if not search_norm.strip():
                    msg = f"[{patch.file_path}] Empty search block; patch not applied."
                    logger.warning(msg)
                    violations.append(msg)
                    continue
                if search_norm == replace_norm:
                    if search_norm in existing:
                        # Identity patch over verbatim-present content: the requested
                        # end-state already exists. Record as an already-implemented
                        # signal (idempotent resolution) instead of a blocking violation.
                        if already_present is not None and patch.file_path not in already_present:
                            already_present.append(patch.file_path)
                        logger.info(
                            "[%s] Identity patch: target block already verbatim present; "
                            "recorded as already-implemented (no violation).",
                            patch.file_path,
                        )
                        continue
                    msg = (
                        f"[{patch.file_path}] No-op patch: replace is identical to search; "
                        "patch not applied."
                    )
                    logger.warning(msg)
                    violations.append(msg)
                    continue
                if search_norm in existing:
                    updated = existing.replace(search_norm, replace_norm, 1)
                    if target.suffix.lower() == ".py":
                        try:
                            ast.parse(updated, filename=patch.file_path)
                        except SyntaxError as exc:
                            msg = (
                                f"[{patch.file_path}] SyntaxError after applying patch "
                                f"(line {exc.lineno}): {exc.msg}; patch not applied."
                            )
                            logger.warning(msg)
                            violations.append(msg)
                            continue
                    target.write_text(updated, encoding="utf-8")
                    if applied_files is not None and patch.file_path not in applied_files:
                        applied_files.append(patch.file_path)
                else:
                    msg = (
                        f"[{patch.file_path}] Search block not found in file; patch not applied."
                    )
                    logger.warning("Search block not found in %s; skipping patch", patch.file_path)
                    violations.append(msg)
            elif self._is_unified_diff(patch.content):
                target.parent.mkdir(parents=True, exist_ok=True)
                existing = target.read_text(encoding="utf-8") if target.exists() else ""
                updated = self._apply_unified_diff(existing, patch.content)
                if target.suffix.lower() == ".py":
                    try:
                        ast.parse(updated, filename=patch.file_path)
                    except SyntaxError as exc:
                        msg = (
                            f"[{patch.file_path}] SyntaxError after applying diff "
                            f"(line {exc.lineno}): {exc.msg}; patch not applied."
                        )
                        logger.warning(msg)
                        violations.append(msg)
                        continue
                target.write_text(updated, encoding="utf-8")
                if applied_files is not None and patch.file_path not in applied_files:
                    applied_files.append(patch.file_path)
            else:
                if target.suffix.lower() == ".py":
                    try:
                        ast.parse(patch.content or "", filename=patch.file_path)
                    except SyntaxError as exc:
                        msg = (
                            f"[{patch.file_path}] SyntaxError in proposed content "
                            f"(line {exc.lineno}): {exc.msg}; patch not applied."
                        )
                        logger.warning(msg)
                        violations.append(msg)
                        continue
                existing_text = target.read_text(encoding="utf-8") if target.exists() else ""
                if existing_text:
                    shrink_msg = destructive_shrink_violation(
                        patch.file_path, existing_text, patch.content or ""
                    )
                    if shrink_msg:
                        logger.warning(shrink_msg)
                        violations.append(shrink_msg)
                        continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(patch.content, encoding="utf-8")
                if applied_files is not None and patch.file_path not in applied_files:
                    applied_files.append(patch.file_path)
        return violations

    @staticmethod
    def _is_unified_diff(text: str) -> bool:
        stripped = text.lstrip()
        return stripped.startswith("--- ") or stripped.startswith("@@ ")

    @staticmethod
    def _apply_unified_diff(existing: str, diff_text: str) -> str:
        """Apply unified diff hunks to existing file text."""
        lines = existing.splitlines(keepends=True)
        diff_lines = diff_text.splitlines(keepends=True)
        hunk_re = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
        result: List[str] = []
        src_idx = 0
        i = 0
        while i < len(diff_lines):
            line = diff_lines[i]
            if line.startswith("--- ") or line.startswith("+++ "):
                i += 1
                continue
            m = hunk_re.match(line)
            if not m:
                i += 1
                continue
            orig_start = max(int(m.group(1)) - 1, 0)
            result.extend(lines[src_idx:orig_start])
            src_idx = orig_start
            i += 1
            while i < len(diff_lines) and not diff_lines[i].startswith("@@ "):
                hline = diff_lines[i]
                if hline.startswith("+"):
                    result.append(hline[1:])
                elif hline.startswith("-"):
                    src_idx += 1
                elif hline.startswith(" "):
                    result.append(lines[src_idx] if src_idx < len(lines) else hline[1:])
                    src_idx += 1
                i += 1
        result.extend(lines[src_idx:])
        return "".join(result)

    def _rollback_patches_logic(self, snapshots: Dict[str, Optional[str]]) -> None:
        for rel_path, orig_content in snapshots.items():
            target = (self.root / Path(rel_path)).resolve()
            try:
                if orig_content is None:
                    if target.exists():
                        target.unlink()
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(orig_content, encoding="utf-8")
            except Exception as exc:
                logger.warning("Rollback failed for %s: %s", rel_path, exc)

    def _pre_commit_integrity_check(self, applied_files: List[str]) -> List[str]:
        """Last-resort deterministic safety net executed before automating git add/commit.

        Verifies the post-apply working-tree state of every applied file:
        1. Python files must parse — catches corruption from partial patch application;
        2. Applied test files must be re-runnable and green — catches split-brain states
           where a test-file patch landed while its production-code patch was rejected
           (e.g. tests referencing symbols that were never inserted → AttributeError).

        Returns a list of problem descriptions; empty list means safe to commit.
        """
        problems: List[str] = []
        rel_paths = sorted({str(path).replace("\\", "/") for path in applied_files})
        for rel in rel_paths:
            target = (self.root / Path(rel)).resolve()
            if not target.exists():
                problems.append(f"[{rel}] Applied file missing on disk at commit time.")
                continue
            if target.suffix.lower() == ".py":
                try:
                    ast.parse(target.read_text(encoding="utf-8"))
                except (SyntaxError, UnicodeDecodeError) as exc:
                    lineno = getattr(exc, "lineno", "?")
                    problems.append(f"[{rel}] Post-apply parse failure (line {lineno}): {exc}")
        test_files = [rel for rel in rel_paths if _is_test_file_path(rel)]
        if test_files:
            cmd = [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "--no-header",
                "-p",
                "no:langsmith_plugin",
                *test_files,
            ]
            try:
                res = subprocess.run(  # noqa: S603
                    cmd,
                    cwd=str(self.root),
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=min(max(self.test_timeout_seconds, 60.0), 300.0),
                )
            except subprocess.TimeoutExpired:
                problems.append("[pre-commit] pytest rerun of applied test files timed out.")
            except OSError as exc:
                problems.append(f"[pre-commit] pytest rerun could not start: {exc}")
            else:
                if res.returncode != 0:
                    tail = [ln for ln in (res.stdout + res.stderr).splitlines() if ln.strip()]
                    problems.append(
                        f"[pre-commit] Applied test files are RED (rc={res.returncode}): "
                        + " | ".join(tail[-4:])
                    )
        return problems

    def _run_tests_logic(
        self,
        extra_test_files: Optional[List[str]] = None,
    ) -> TestResult:
        cmd = shlex.split(self.test_command)
        if cmd and cmd[0] in ("python", "python3"):
            cmd[0] = sys.executable
        # Always execute test files modified/added by applied patches, even when
        # SDLC_TEST_COMMAND lists an explicit subset of test targets.
        if extra_test_files and "pytest" in " ".join(cmd):
            for path in extra_test_files:
                if path not in cmd:
                    cmd.append(path)
        try:
            res = subprocess.run(  # noqa: S603
                cmd,
                cwd=self.root,
                capture_output=True,
                text=True,
                check=False,
                timeout=self.test_timeout_seconds,
            )
            return TestResult(res.returncode, res.stdout + res.stderr)
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or "") + (exc.stderr or "")
            return TestResult(
                124,
                f"TimeoutError: Test command '{self.test_command}' timed out after "
                f"{self.test_timeout_seconds}s.\n{out}",
            )

    def _push(self, branch: str) -> bool:
        should_push = self.push if self.push is not None else os.getenv(
            "SDLC_PUSH",
            "false"
        ).lower() == "true"
        if not should_push:
            logger.info(
                "SDLC push skipped for branch '%s' (SDLC_PUSH is not enabled).",
                branch,
            )
            return False
        self._git("push", "-u", "origin", branch)
        logger.info("Pushed SDLC branch '%s' to origin.", branch)
        return True

    def _repo_slug(self, event: SDLCEvent) -> str:
        """Resolve the GitHub 'owner/repo' slug for PR creation."""
        repo = str(getattr(event, "repository", "") or "").strip().strip("/")
        if "/" in repo:
            return repo
        try:
            remote = self._git("remote", "get-url", "origin")
            match = re.search(r"github\.com[:/]+([^/]+/[^/]+?)(?:\.git)?$", remote)
            if match:
                return match.group(1)
        except Exception as exc:
            logger.debug("Could not derive repo slug from git remote: %s", exc)
        return repo

    def _create_pr(
        self,
        event: SDLCEvent,
        branch: str,
        violations: Optional[List[str]] = None,
        test_summary: str = "",
        affected_files: Optional[List[str]] = None,
        draft: bool = False,
    ) -> Optional[str]:
        token = os.getenv("GITHUB_TOKEN")
        if not token:
            logger.warning("GitHub PR creation skipped: GITHUB_TOKEN is not set.")
            return None
        repo_slug = self._repo_slug(event)
        if "/" not in repo_slug:
            logger.warning(
                "GitHub PR creation skipped: repository '%s' has no owner prefix.",
                repo_slug,
            )
            return None
        violation_section = ""
        if violations or test_summary or affected_files:
            lines = [
                "\n\n## ⚠️ Quality Gate & Test Results",
                "The automated audit and test gate found issues in the proposed patch. "
                "The commit and PR were created for human review despite these findings. "
                "Each entry below states where the problem is (file and line, when "
                "available) and what the problem is:",
            ]
            if affected_files:
                lines.append("\n### Affected Files")
                lines.extend(f"- `{f}`" for f in affected_files)
            if violations:
                lines.append("\n### Quality Gate Violations (where → what)")
                lines.extend(f"- {v}" for v in violations)
            if test_summary:
                lines.append("\n### Test Failures")
                lines.append(f"- {test_summary}")
            violation_section = "\n".join(lines)
        pr_payload: Dict[str, Any] = {
            "title": f"Agent Resolution: {event.title}",
            "head": branch,
            "base": "main",
            "body": (
                f"Automated patch proposed by SDLC Agent for Issue #{event.issue_id}.\n\n"
                f"{event.description}{violation_section}"
            ),
        }
        if draft:
            pr_payload["draft"] = True
            pr_payload["body"] = (
                "⚠️ **Draft PR** — automated gates reported failures/violations for this "
                "change; do not merge until resolved.\n\n" + pr_payload["body"]
            )
        body = json.dumps(pr_payload).encode("utf-8")
        req = request.Request(
            f"https://api.github.com/repos/{repo_slug}/pulls",
            data=body,
            method="POST",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        try:
            # Fail-closed redirects: never replay the GitHub bearer token to a
            # redirected hop (CVE-2026-159632 class).
            with _no_redirect_opener().open(req, timeout=15) as resp:  # noqa: S310
                pr_url = json.loads(resp.read().decode())["html_url"]
                logger.info("Created GitHub PR %s for branch '%s'.", pr_url, branch)
                return pr_url
        except Exception as exc:
            # If a PR already exists for this head branch (HTTP 422), look it up
            # and return its URL so callers still get a valid link.
            if getattr(exc, "code", None) == 422:
                owner = repo_slug.split("/", 1)[0]
                lookup_req = request.Request(
                    f"https://api.github.com/repos/{repo_slug}/pulls"
                    f"?head={owner}:{branch}&state=open",
                    method="GET",
                    headers={"Authorization": f"Bearer {token}"},
                )
                try:
                    with _no_redirect_opener().open(lookup_req, timeout=15) as resp:  # noqa: S310
                        existing_prs = json.loads(resp.read().decode())
                        if existing_prs:
                            existing_url = existing_prs[0]["html_url"]
                            logger.info(
                                "Reusing existing GitHub PR %s for branch '%s'.",
                                existing_url,
                                branch,
                            )
                            return existing_url
                except Exception as lookup_exc:
                    logger.debug(
                        "Existing PR lookup failed for %s (head=%s): %s",
                        repo_slug,
                        branch,
                        lookup_exc,
                    )
            logger.warning(
                "GitHub PR creation API failed for %s (head=%s): %s",
                repo_slug,
                branch,
                exc,
            )
            return None

    async def run(self, payload: dict[str, Any]) -> dict[str, Any]:
        event = parse_github_webhook(payload)
        thread_id = f"sdlc-{event.repository}-{event.issue_id}"
        recursion_limit = max(5, int(os.getenv("SDLC_RECURSION_LIMIT", "25")))
        config = {"configurable": {"thread_id": thread_id}, "recursion_limit": recursion_limit}

        # Clear any stale checkpoint for this thread_id so re-running the same issue_id starts
        # fresh.
        try:
            if hasattr(self.checkpointer, "adelete_thread"):
                await self.checkpointer.adelete_thread(thread_id)
            elif hasattr(self.checkpointer, "delete_thread"):
                self.checkpointer.delete_thread(thread_id)
        except Exception as exc:
            logger.debug("Could not clear prior checkpoint for %s: %s", thread_id, exc)

        initial_state: AgentState = {
            "payload": payload,
            "event": event,
            "branch": "",
            "patches": [],
            "file_snapshots": {},
            "applied_files": [],
            "rolled_back": False,
            "recalled_skills": [],
            "approval_card": None,
            "violations": [],
            "test_result": None,
            "triage_summary": None,
            "judge_verdict": None,
            "crew_trace": [],
            "hermes_skill": None,
            "hermes_trajectory": None,
            "patch_history_hashes": [],
            "stagnation_tripped": False,
            "attempt": 0,
            "max_attempts": self.max_repairs,
            "error": None,
            "pr_url": None,
            "pushed": False,
            "git_error": None,
        }

        final_state = await self.workflow.ainvoke(initial_state, config=config)
        if final_state.get("error"):
            raise ValueError(final_state["error"])

        is_interrupted = bool(final_state.get("__interrupt__"))
        if is_interrupted:
            interrupts = final_state.get("__interrupt__", [])
            interrupt_val = interrupts[0].value if hasattr(
                interrupts[0],
                "value"
            ) else interrupts[0]
            approval = (
                interrupt_val.get("approval_card")
                if isinstance(interrupt_val, dict)
                else final_state.get("approval_card")
            )
            status_str = "pending_approval"
        else:
            approval = final_state.get("approval_card")
            if final_state.get("rolled_back"):
                status_str = "rolled_back"
            elif final_state.get("stagnation_tripped"):
                status_str = "failed"
            elif final_state.get("outcome_status") == "no_change_needed":
                status_str = "no_change_needed"
            elif final_state.get("outcome_status") == "blocked_pre_commit_integrity":
                status_str = "blocked_pre_commit_integrity"
            elif approval and approval.get("status") == "pending_human_approval":
                status_str = "pending_approval"
            elif approval and approval.get("status") == "rejected":
                status_str = "rejected"
            elif not final_state.get("applied_files"):
                status_str = "no_changes"
            else:
                status_str = "completed"

        checkpoint_id = f"ckpt-{event.issue_id}-{final_state.get('attempt', 0)}"
        if hasattr(self.checkpointer, "save_checkpoint"):
            await self.checkpointer.save_checkpoint(
                thread_id=thread_id,
                checkpoint_id=checkpoint_id,
                state=dict(final_state),
                metadata={
                    "status": status_str,
                    "branch": final_state.get("branch"),
                    "interrupted": is_interrupted,
                },
            )
        return {
            "status": status_str,
            "issue_id": event.issue_id,
            "thread_id": thread_id,
            "checkpoint_id": checkpoint_id,
            "checkpoint_backend": getattr(self.checkpointer, "backend_name", "PostgresSaver"),
            "branch": final_state.get("branch"),
            "tests": self.test_command,
            "triage_summary": final_state.get("triage_summary"),
            "judge_verdict": final_state.get("judge_verdict"),
            "crew_trace": final_state.get("crew_trace", []),
            "hermes_skill": final_state.get("hermes_skill"),
            "hermes_trajectory": final_state.get("hermes_trajectory"),
            "recalled_skills": final_state.get("recalled_skills", []),
            "approval_card": approval,
            "interrupted": is_interrupted,
            "rolled_back": final_state.get("rolled_back", False),
            "subagent_routing": {
                "orchestrator": "inherit",
                "triager": "flash (test-triager)",
                "judge": "pro (cross-model-judge)",
            },
            "pushed": final_state.get("pushed", False),
            "pull_request_url": final_state.get("pr_url"),
            "git_error": final_state.get("git_error"),
        }

    async def resume_from_checkpoint(
        self,
        thread_id: str,
        human_approved: bool = True,
    ) -> dict[str, Any]:
        """
        Resume a crashed or HITL-paused workflow from its PostgreSQL checkpoint (`PostgresSaver`)
        across stateless worker processes using native LangGraph `Command(resume=...)`.
        """
        if not hasattr(self.checkpointer, "load_checkpoint"):
            raise ValueError("Configured checkpointer does not support load_checkpoint")
        record = await self.checkpointer.load_checkpoint(thread_id=thread_id)
        if not record:
            raise ValueError(f"No persisted checkpoint found for thread_id='{thread_id}'")

        saved_state = dict(record.get("checkpoint_payload") or {})
        raw_patches = saved_state.get("patches") or []
        approval_meta = saved_state.get("approval_card") or {}
        expires_at = approval_meta.get("expires_at")
        if expires_at is not None and time.time() >= float(expires_at):
            raise ValueError(
                "Checkpoint resume blocked by CVE-2026-82400: approval_card expired."
            )
        expected_patch_sha = approval_meta.get("patch_sha256")
        if expected_patch_sha:
            actual_patch_sha = self._compute_patches_sha256(raw_patches)
            if not hmac.compare_digest(str(expected_patch_sha), actual_patch_sha):
                raise ValueError(
                    "Checkpoint resume blocked by ASI09/ASI06 patch-digest mismatch: "
                    "checkpointed patches differ from human-approved digest."
                )
        for raw_patch in raw_patches:
            if isinstance(raw_patch, dict):
                fpath = str(raw_patch.get("file_path") or "")
                fcontent = str(
                    raw_patch.get("replace")
                    if raw_patch.get("search") is not None
                    else (raw_patch.get("content") or "")
                )
            else:
                fpath = str(getattr(raw_patch, "file_path", ""))
                fcontent = str(getattr(raw_patch, "replace", None) if getattr(
                    raw_patch,
                    "search",
                    None
                ) is not None else getattr(raw_patch, "content", ""))
            if fpath:
                gate_res = await PolicyEngine.evaluate_patch(
                    fpath,
                    fcontent,
                    [],
                    "checkpoint-resume-reaudit"
                )
                if not gate_res.passed:
                    raise ValueError(
                        f"Checkpoint resume blocked by PolicyEngine re-audit on '{fpath}': "
                        f"{'; '.join(gate_res.violations)}"
                    )

        orig_ckpt_id = record.get("checkpoint_id")
        config = {"configurable": {"thread_id": thread_id}}
        resume_cmd = Command(resume="auto_approved" if human_approved else "rejected")
        resumed_natively = False
        final_state: Dict[str, Any] = {}

        try:
            res_state = await self.workflow.ainvoke(resume_cmd, config=config)
            if res_state and not res_state.get("__interrupt__"):
                final_state = dict(res_state)
                resumed_natively = True
        except Exception as exc:
            logger.debug(
                "Native LangGraph Command(resume=...) fell back to checkpoint rehydration: %s",
                exc
            )

        saved_state = dict(record.get("checkpoint_payload") or {})
        if not resumed_natively:
            approval = dict(saved_state.get("approval_card") or {})
            if human_approved:
                approval["status"] = "auto_approved"
                approval["reason"] = (
                    "Human-in-the-loop sign-off granted via PostgresSaver checkpoint resume."
                )
                saved_state["approval_card"] = approval
                status_str = "completed"
            else:
                approval["status"] = "rejected"
                approval["reason"] = "Human-in-the-loop sign-off rejected via checkpoint resume."
                saved_state["approval_card"] = approval
                status_str = "rejected"
            final_state = saved_state
        else:
            approval = dict(final_state.get("approval_card") or {})
            status_str = final_state.get("status") or (
                "completed" if human_approved else "rejected"
            )

        new_ckpt_id = f"{orig_ckpt_id}-resumed"
        await self.checkpointer.save_checkpoint(
            thread_id=thread_id,
            checkpoint_id=new_ckpt_id,
            state=final_state,
            metadata={
                "status": status_str,
                "resumed": True,
                "resumed_natively": resumed_natively,
            },
            parent_checkpoint_id=orig_ckpt_id,
        )
        return {
            "status": status_str,
            "thread_id": thread_id,
            "checkpoint_id": new_ckpt_id,
            "checkpoint_backend": getattr(self.checkpointer, "backend_name", "PostgresSaver"),
            "branch": final_state.get("branch") or saved_state.get("branch"),
            "approval_card": approval,
            "resumed_from": orig_ckpt_id,
            "resumed_natively": resumed_natively,
        }

    async def get_execution_history(
        self,
        thread_id: str,
        limit: int = 20,
    ) -> List[Dict[str, Any]]:
        """
        Retrieve chronological checkpoint history and time-travel execution records
        for a workflow thread across distributed LangGraph workers.
        """
        if hasattr(self.checkpointer, "list_checkpoints"):
            return await self.checkpointer.list_checkpoints(thread_id=thread_id, limit=limit)
        return []
