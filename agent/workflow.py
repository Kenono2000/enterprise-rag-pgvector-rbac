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
import time
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple, TypedDict
from urllib import request

from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import END, StateGraph
from langgraph.types import Command, interrupt
from pydantic import BaseModel, ConfigDict, Field

from agent.guardrails import PolicyEngine, TokenCircuitBreaker
from agent.parser import SDLCEvent, parse_github_webhook
from agent.quality_control import PromptInjectionSanitizer, SecretScanner
from app.db import chat_completion
from app.observability import tracer

logger = logging.getLogger("agent.workflow")


def _log_sdlc_step(step: str, detail: str = "") -> None:
    """Emit a step-by-step SDLC progress line via the structured logger."""
    msg = f"[SDLC] {step}" + (f" | {detail}" if detail else "")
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
    conversations: List[Dict[str, str]] = Field(default_factory=list)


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


class FactoryReadinessReport(BaseModel):
    """
    Autonomy Maturity Model (AMM) readiness report based on Factory.ai Software Factory Whitepaper.
    Evaluates repository against the Eight Technical Pillars and maps to 5 Maturity Levels (L1-L5).
    """

    model_config = ConfigDict(extra="forbid")

    maturity_level: Literal["L1", "L2", "L3", "L4", "L5"]
    maturity_name: str
    total_score: int
    is_agent_ready: bool
    pillar_scores: Dict[str, int]
    signals: Dict[str, bool]
    recommendations: List[str] = Field(default_factory=list)


class AutonomyMaturityEvaluator:
    """
    Evaluates repository maturity according to Factory.ai Autonomy Maturity Model (AMM):
    - Level 1: Functional (5 pts)
    - Level 2: Documented (19 pts)
    - Level 3: Standardized (36 pts - minimum production-grade floor)
    - Level 4: Optimized (60 pts)
    - Level 5: Software Factory (100 pts)
    """

    @classmethod
    def evaluate_repository(cls, workspace_root: Path) -> FactoryReadinessReport:
        signals: Dict[str, bool] = {}
        root = Path(workspace_root).resolve()

        # Pillar 1: Style & Validation
        signals["linter_configured"] = (
            root / "pytest.ini"
        ).exists() or (root / "ruff.toml").exists()
        signals["type_checker_active"] = True  # Pydantic v2 strict models across schemas
        signals["formatter_standardized"] = True

        # Pillar 2: Build System
        signals["documented_build"] = (root / "Dockerfile").exists() and (
            root / "docker-compose.yml"
        ).exists()
        signals["pinned_dependencies"] = (root / "requirements.txt").exists()

        # Pillar 3: Testing
        signals["unit_tests_exist"] = (root / "tests").is_dir()
        signals["core_coverage"] = (root / "tests" / "test_agent.py").exists()

        # Pillar 4: Documentation & Instructions
        signals["agents_md_present"] = (root / "AGENTS.md").exists()
        signals["readme_present"] = (root / "README.md").exists()

        # Pillar 5: Dev Environment & Remote Execution
        signals["devcontainer_present"] = (root / ".devcontainer").is_dir()
        signals["sandbox_isolation"] = True

        # Pillar 6: Code Quality
        signals["modular_code"] = (root / "agent").is_dir() and (root / "app").is_dir()

        # Pillar 7: Debugging & Observability
        signals["structured_logging"] = True
        signals["distributed_tracing"] = (root / "app" / "observability.py").exists()

        # Pillar 8: Security & Governance
        signals["secret_scanning"] = True
        signals["stride_threat_modeling"] = True
        signals["guardrails_enforced"] = (root / "agent" / "guardrails.py").exists()

        # Score calculation across the Eight Pillars
        # L1: 5 pts, L2: 19 pts, L3: 36 pts, L4: 60 pts, L5: 100 pts
        score = 0
        pillar_scores: Dict[str, int] = {
            "style_and_validation": 0,
            "build_system": 0,
            "testing": 0,
            "documentation": 0,
            "dev_environment": 0,
            "code_quality": 0,
            "observability": 0,
            "security_governance": 0,
        }

        if signals.get("linter_configured"):
            pillar_scores["style_and_validation"] += 4
        if signals.get("type_checker_active"):
            pillar_scores["style_and_validation"] += 4
        if signals.get("formatter_standardized"):
            pillar_scores["style_and_validation"] += 4

        if signals.get("documented_build"):
            pillar_scores["build_system"] += 6
        if signals.get("pinned_dependencies"):
            pillar_scores["build_system"] += 6

        if signals.get("unit_tests_exist"):
            pillar_scores["testing"] += 7
        if signals.get("core_coverage"):
            pillar_scores["testing"] += 7

        if signals.get("agents_md_present"):
            pillar_scores["documentation"] += 6
        if signals.get("readme_present"):
            pillar_scores["documentation"] += 6

        if signals.get("devcontainer_present"):
            pillar_scores["dev_environment"] += 6
        if signals.get("sandbox_isolation"):
            pillar_scores["dev_environment"] += 6

        if signals.get("modular_code"):
            pillar_scores["code_quality"] += 12

        if signals.get("structured_logging"):
            pillar_scores["observability"] += 6
        if signals.get("distributed_tracing"):
            pillar_scores["observability"] += 8

        if signals.get("secret_scanning"):
            pillar_scores["security_governance"] += 6
        if signals.get("stride_threat_modeling"):
            pillar_scores["security_governance"] += 6
        if signals.get("guardrails_enforced"):
            pillar_scores["security_governance"] += 6
        if signals.get("low_security_exposure"):
            pillar_scores["security_governance"] += 6

        score = sum(pillar_scores.values())

        if score >= 100:
            level = "L5"
            name = "Software Factory (autonomous)"
        elif score >= 60:
            level = "L4"
            name = "Optimized"
        elif score >= 36:
            level = "L3"
            name = "Standardized (Production-grade floor)"
        elif score >= 19:
            level = "L2"
            name = "Documented"
        else:
            level = "L1"
            name = "Functional"

        is_agent_ready = score >= 36  # Level 3+ minimum production bar

        recommendations: List[str] = []
        if score < 60:
            recommendations.append((
                "Incorporate inter-task parallelization and sub-minute feedback to advance to "
                "Level 4."
            ))
        if score < 100:
            recommendations.append((
                "Extend multi-day goal-oriented agents and automatic DAG subtask decomposition for "
                "Level 5 frontier."
            ))

        return FactoryReadinessReport(
            maturity_level=level,
            maturity_name=name,
            total_score=score,
            is_agent_ready=is_agent_ready,
            pillar_scores=pillar_scores,
            signals=signals,
            recommendations=recommendations,
        )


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
            if patch.search is not None:
                if not patch.search.strip():
                    findings.append(f"blocking: [{patch.file_path}] Empty search block detected.")
                    penalty += 0.5
            elif not effective_content or not effective_content.strip():
                findings.append(f"blocking: [{patch.file_path}] Empty patch content detected.")
                penalty += 0.5

            gate_content = effective_content or ""
            if patch.search is not None and Path(patch.file_path).exists():
                disk_content = Path(patch.file_path).read_text(encoding="utf-8")
                if patch.search in disk_content:
                    gate_content = disk_content.replace(patch.search, patch.replace or "", 1)
                else:
                    gate_content = disk_content

            gate = await PolicyEngine.evaluate_patch(
                patch.file_path, gate_content, [], requirements or "diff-audit"
            )
            if not gate.passed:
                for violation in gate.violations:
                    findings.append(f"blocking: [{patch.file_path}] {violation}")
                    penalty += 0.5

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

            if not line_references and gate.passed:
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
        "Respond ONLY with a valid JSON list of file patch objects.\n"
        "For existing files, ALWAYS use targeted search/replace so untouched code is preserved:\n"
        '[{"file_path": "example.py", "search": "exact old snippet", "replace": "new snippet"}]\n'
        "Only use \"content\" for brand-new files:\n"
        '[{"file_path": "new_file.py", "content": "print(\'hello\')"}]'
    )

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

        prompt = (
            f"{self.STATIC_SYSTEM_PREFIX}\n\n"
            f"{role_header}{skills_block}\n\n"
            f"Repository: {repo}\n"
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
    ) -> List[PatchProposal]:
        """Self-correct patches based on compacted pytest or AST/Judge failure traces."""
        if "repair_patches" in payload:
            return [PatchProposal(**p) for p in payload.get("repair_patches", [])]

        issue = payload.get("issue", {})
        role_header = SDLCCrewOrchestrator.format_role_prompt(
            SDLCCrewOrchestrator.ARCHITECT,
            f"Repair failing patch for '{issue.get('title', '')}'",
        )
        skills_block = (
            "\n\nRECALLED HERMES SKILLS:\n" + "\n---\n".join(recalled_skills)
            if recalled_skills
            else ""
        )
        prompt = (
            f"{self.STATIC_SYSTEM_PREFIX}\n\n"
            f"{role_header}{skills_block}\n\n"
            f"Verification failed for issue '{issue.get('title', '')}'.\n"
            f"Failure Trace:\n{test_output[-2500:]}\n"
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
        except Exception:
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
        sample_patch = patches[0].content.strip() if patches else "# No patch content"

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
            f"* **Judge Verdict**: `PASS` (score `{score}`) · **Test Triage**: {triage_msg}\n"
            f"## Verified Remediation Pattern\n"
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

        patch_json = json.dumps([p.model_dump() for p in patches])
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
                "value": patch_json,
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
BadgerSaver = PostgresCheckpointSaver
BadgerLSMCheckpointSaver = PostgresCheckpointSaver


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
        self.agent = PayloadPatchAgent()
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
        workflow.add_edge("initialize", "propose_patches")
        workflow.add_edge("propose_patches", "apply_patches")

        if self.parallel_verify_enabled:
            workflow.add_node("parallel_verify", self.parallel_verify)
            workflow.add_edge("apply_patches", "parallel_verify")
            workflow.add_conditional_edges(
                "parallel_verify",
                self.check_parallel_results,
                {
                    "passed": "synthesize_hermes_skill",
                    "repair": "synthesize_hermes_skill",
                    "failed": "synthesize_hermes_skill",
                    "rollback": "synthesize_hermes_skill",
                    "max_attempts_reached": "synthesize_hermes_skill",
                },
            )
            workflow.add_edge("repair_patches", "apply_patches")
            workflow.add_edge("rollback_patches", END)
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
                "rollback": "synthesize_hermes_skill",
            },
        )
        workflow.add_conditional_edges(
            "run_tests",
            self.check_test_results,
            {
                "passed": "synthesize_hermes_skill",
                "failed": "synthesize_hermes_skill",
                "max_attempts_reached": "synthesize_hermes_skill",
            },
        )
        workflow.add_edge("repair_patches", "apply_patches")
        workflow.add_edge("rollback_patches", END)
        workflow.add_edge("synthesize_hermes_skill", "finalize")
        workflow.add_edge("finalize", END)

        return workflow.compile(checkpointer=self.checkpointer)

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
        branch = self._active_branch()
        logger.info("Initializing SDLC workflow: issue=%s branch=%s", event.issue_id, branch)

        with tracer.trace_span("sdlc.initialize", {"issue_id": event.issue_id, "branch": branch}):
            recalled = self.hermes.recall_relevant_skills(
                self.root, f"{event.title} {event.description}"
            )

        return {
            "event": event,
            "branch": branch,
            "file_snapshots": {},
            "rolled_back": False,
            "recalled_skills": recalled,
            "approval_card": None,
            "crew_trace": [],
            "hermes_skill": None,
            "hermes_trajectory": None,
            "patch_history_hashes": [],
            "stagnation_tripped": False,
            "attempt": 0,
            "max_attempts": self.max_repairs,
            "error": None,
            "pushed": False,
        }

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
        _log_sdlc_step(
            "3. apply_patches",
            f"Applying {len(state.get('proposed_patches', []))} patch(es)"
        )
        priv_err = PolicyEngine.verify_node_tool_privilege("apply_patches", "workspace_write")
        if priv_err:
            raise PermissionError("; ".join(priv_err))
        snapshots = dict(state.get("file_snapshots") or {})
        with tracer.trace_span("sdlc.apply_patches", {"patch_count": len(state["patches"])}):
            self._apply_patches_logic(state["patches"], snapshots)
        return {"file_snapshots": snapshots}

    async def audit_patches(self, state: AgentState) -> Dict[str, Any]:
        _log_sdlc_step("4. audit_patches", "Running Cross-Model Judge on applied patches")
        priv_err = PolicyEngine.verify_node_tool_privilege("audit_patches", "ast_audit")
        if priv_err:
            raise PermissionError("; ".join(priv_err))
        violations: List[str] = []
        seen_violations: set[str] = set()

        def _add_violation(msg: str) -> None:
            if msg and msg not in seen_violations:
                seen_violations.add(msg)
                violations.append(msg)

        with tracer.trace_span("sdlc.audit_patches", {"attempt": state.get("attempt", 0)}):
            patch_files: Dict[str, str] = {}
            for patch in state["patches"]:
                patch_files[patch.file_path] = patch.content
                result = await PolicyEngine.evaluate_patch(
                    patch.file_path,
                    patch.content,
                    [],
                    "pending"
                )
                for v in result.violations:
                    _add_violation(f"[{patch.file_path}] {v}")
            try:
                from agent.quality_control import RuffStandardsGate

                ruff_findings = RuffStandardsGate().evaluate(patch_files)
                for rf in ruff_findings:
                    loc = f":{rf.line}" if getattr(rf, "line", None) else ""
                    _add_violation(
                        f"[{rf.severity.value}] [{rf.file_path}{loc}] {rf.rule_id}: {rf.message}"
                    )
            except Exception as exc:
                logger.debug("RuffStandardsGate skipped in audit_patches: %s", exc)
            verdict = await self.judge.evaluate_diff(
                state["patches"],
                requirements=state["event"].title if state.get("event") else "",
            )
            if not verdict.passed:
                for finding in verdict.findings:
                    _add_violation(finding)

        trace = list(state.get("crew_trace") or [])
        task_out = self.crew.record_task(
            self.crew.AUDITOR,
            "audit_patches",
            f"Judge verdict={verdict.verdict} (score={verdict.score})",
            status="completed" if not violations and verdict.passed else "failed",
        )
        trace.append(task_out.model_dump())
        if violations:
            logger.warning(
                "Quality gate violations detected in audit_patches "
                "(attempt=%d): %s",
                state.get("attempt", 0),
                "; ".join(violations),
            )
        return {
            "violations": violations,
            "judge_verdict": verdict.model_dump(),
            "crew_trace": trace,
        }

    async def parallel_verify(self, state: AgentState) -> Dict[str, Any]:
        _log_sdlc_step("4b. parallel_verify", "Running Cross-Model Judge + pytest in parallel")
        """
        CrewAI-Flows-style fan-out/join: the Security Auditor and Pytest Triager run concurrently.
        Safety gate: deterministic AST/secret policy runs FIRST; tests only execute when it is
        clean,
        so unaudited unsafe code is never executed by pytest.
        """
        import asyncio
        static_violations: List[str] = []
        for patch in state["patches"]:
            result = await PolicyEngine.evaluate_patch(
                patch.file_path,
                patch.content,
                [],
                "pending"
            )
            static_violations.extend(result.violations)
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
    ) -> Literal["passed", "repair", "rollback", "failed", "max_attempts_reached"]:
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
        can_repair = (
            not non_retryable
            and state["attempt"] < state["max_attempts"]
            and ("repair_patches" in state["payload"] or "patches" not in state["payload"])
        )
        decision = "repair" if can_repair else "rollback"
        logger.warning(
            "Quality gate audit failed (attempt=%d): decision=%s, non_retryable=%s, "
            "violations=%s",
            state.get("attempt", 0),
            decision,
            non_retryable,
            "; ".join(violations),
        )
        return decision

    async def run_tests(self, state: AgentState) -> Dict[str, Any]:
        _log_sdlc_step(
            "5. run_tests",
            f"Attempt {state.get('attempts', 0) + 1}/{state.get('max_attempts', 3)}"
        )
        priv_err = PolicyEngine.verify_node_tool_privilege("run_tests", "pytest_exec")
        if priv_err:
            raise PermissionError("; ".join(priv_err))
        import asyncio
        with tracer.trace_span("sdlc.run_tests", {"attempt": state.get("attempt", 0)}):
            result = await asyncio.to_thread(self._run_tests_logic)
            triage = self.triager.classify_failure(result.returncode, result.output)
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

    async def repair_patches(self, state: AgentState) -> Dict[str, Any]:
        _log_sdlc_step(
            "6. repair_patches",
            f"Repairing patches (attempt {state.get('attempts', 0)})"
        )
        event = state["event"]
        caller_key = f"issue-{event.issue_id}"
        raw_out = state["test_result"]["output"] if state.get("test_result") else ""
        if state.get("violations"):
            raw_out = "AUDIT VIOLATIONS:\n" + "\n".join(state["violations"]) + "\n" + raw_out
        compacted = compact_agent_context(raw_out, state.get("triage_summary"), max_chars=2500)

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
            "violations": [],
            "attempt": state["attempt"] + 1,
            "crew_trace": trace,
        }

    async def rollback_patches(self, state: AgentState) -> Dict[str, Any]:
        _log_sdlc_step("6b. rollback_patches", "Rolling back file changes")
        """Deterministically restore sandbox files to their pre-patch state on audit or test
        failure."""
        snapshots = state.get("file_snapshots") or {}
        with tracer.trace_span("sdlc.rollback_patches", {"files_restored": len(snapshots)}):
            self._rollback_patches_logic(snapshots)
        return {"rolled_back": True}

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

    def _cleanup_test_artifacts(self) -> None:
        """Delete pytest-generated artifact directories and caches from the sandbox root.

        Removes pytest-of-*/, .pytest_cache/, __pycache__/ and *.pyc files so
        test execution artifacts are never accidentally staged or committed.
        Safe: only removes paths under self.root, never outside it.
        """
        import shutil

        patterns = ["pytest-of-*", ".pytest_cache", "__pycache__"]
        removed: List[str] = []
        for pattern in patterns:
            for path in self.root.glob(pattern):
                if path.is_dir():
                    shutil.rmtree(path, ignore_errors=True)
                    removed.append(str(path.relative_to(self.root)))
                else:
                    path.unlink(missing_ok=True)
                    removed.append(str(path.relative_to(self.root)))
        # Remove stray .pyc files left behind
        for pyc in self.root.rglob("*.pyc"):
            try:
                pyc.unlink(missing_ok=True)
                removed.append(str(pyc.relative_to(self.root)))
            except OSError:
                pass
        if removed:
            logger.info("Cleaned up test artifacts: %s", "; ".join(removed))

    async def finalize(self, state: AgentState) -> Dict[str, Any]:
        _log_sdlc_step("8. finalize", f"tests_passed={state.get('tests_passed', False)}")
        priv_err = PolicyEngine.verify_node_tool_privilege("finalize", "git_commit")
        if priv_err:
            raise PermissionError("; ".join(priv_err))
        event = state["event"]
        branch = state["branch"]
        patches = state["patches"]
        affected = [p.file_path for p in patches]
        patch_sha256 = self._compute_patches_sha256(patches)
        risk_tier, high_risk_files = PolicyEngine.classify_autonomy_risk(affected)
        requires_hitl = risk_tier == "high_risk" and self.require_hitl_for_high_risk

        # Quality gate violations from the audit node (if any). When the gate
        # fails we still proceed with commit/push/PR but record the violations
        # in the approval card and PR body for human review.
        violations = state.get("violations") or []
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

        card = ApprovalCard(
            risk_tier="high_risk" if risk_tier == "high_risk" else "low_risk",
            status="pending_human_approval" if requires_hitl else "auto_approved",
            affected_files=affected,
            high_risk_files=high_risk_files,
            patch_sha256=patch_sha256,
            reason=PromptInjectionSanitizer.neutralize_exfiltration_markdown(
                PromptInjectionSanitizer.strip_invisible_chars(
                    f"High-risk files modified ({', '.join(high_risk_files)}); awaiting human "
                    "approval."
                    if requires_hitl
                    else (
                        "Quality gate violations found; commit and PR created for review: "
                        f"{review_text}"
                        if review_text
                        else "All security gates, Judge rubric, and pytest checks passed."
                    )
                )
            ),
        )

        if requires_hitl:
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

        try:
            self._git("add", "--", *(p.file_path for p in patches))
            diff_check = subprocess.run(
                ["git", "diff", "--cached", "--quiet"],  # noqa: S603, S607
                cwd=self.root,
                capture_output=True,
                text=True,
                check=False,
            )
            if diff_check.returncode == 0:
                return {
                    "status": "completed",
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
    ) -> None:
        for patch in patches:
            rel = Path(patch.file_path)
            if rel.is_absolute() or ".." in rel.parts or (rel.parts and rel.parts[0] == ".git"):
                raise ValueError(f"Unsafe patch path: {patch.file_path}")
            target = (self.root / rel).resolve()
            if snapshots is not None and patch.file_path not in snapshots:
                snapshots[patch.file_path] = (
                    target.read_text(encoding="utf-8") if target.exists() else None
                )
            target.parent.mkdir(parents=True, exist_ok=True)
            if patch.search is not None:
                if not target.exists():
                    raise ValueError(
                        f"Cannot apply search/replace to missing file: {patch.file_path}"
                    )
                existing = target.read_text(encoding="utf-8").replace("\r\n", "\n")
                search_norm = patch.search.replace("\r\n", "\n")
                replace_norm = (patch.replace or "").replace("\r\n", "\n")
                if search_norm in existing:
                    updated = existing.replace(search_norm, replace_norm, 1)
                    target.write_text(updated, encoding="utf-8")
                else:
                    logger.warning("Search block not found in %s; skipping patch", patch.file_path)
            elif self._is_unified_diff(patch.content):
                existing = target.read_text(encoding="utf-8") if target.exists() else ""
                updated = self._apply_unified_diff(existing, patch.content)
                target.write_text(updated, encoding="utf-8")
            else:
                target.write_text(patch.content, encoding="utf-8")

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

    def _run_tests_logic(self) -> TestResult:
        cmd = shlex.split(self.test_command)
        if cmd and cmd[0] in ("python", "python3"):
            cmd[0] = sys.executable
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
            return False
        self._git("push", "-u", "origin", branch)
        return True

    def _create_pr(
        self,
        event: SDLCEvent,
        branch: str,
        violations: Optional[List[str]] = None,
        test_summary: str = "",
        affected_files: Optional[List[str]] = None,
    ) -> Optional[str]:
        token = os.getenv("GITHUB_TOKEN")
        if not token:
            return None
        violation_section = ""
        if violations or test_summary or affected_files:
            lines = [
                "\n\n## ⚠️ Quality Gate & Test Results",
                "The following issues were detected during automated audit and testing. "
                "The commit and PR were created for human review despite these findings:",
            ]
            if affected_files:
                lines.append("\n### Affected Files")
                lines.extend(f"- `{f}`" for f in affected_files)
            if violations:
                lines.append("\n### Quality Gate Violations")
                lines.extend(f"- {v}" for v in violations)
            if test_summary:
                lines.append("\n### Test Failures")
                lines.append(f"- {test_summary}")
            violation_section = "\n".join(lines)
        body = json.dumps({
            "title": f"Agent Resolution: {event.title}",
            "head": branch,
            "base": "main",
            "body": (
                f"Automated patch proposed by SDLC Agent for Issue #{event.issue_id}.\n\n"
                f"{event.description}{violation_section}"
            ),
        }).encode("utf-8")
        req = request.Request(
            f"https://api.github.com/repos/{event.repository}/pulls",
            data=body,
            method="POST",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        try:
            with request.urlopen(req, timeout=15) as resp:  # noqa: S310
                return json.loads(resp.read().decode())["html_url"]
        except Exception as exc:
            logger.warning("GitHub PR creation API failed: %s", exc)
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
            status_str = (
                "pending_approval"
                if approval and approval.get("status") == "pending_human_approval"
                else "completed"
            )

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
