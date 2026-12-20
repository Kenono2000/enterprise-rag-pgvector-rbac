"""Factory.ai Autonomy Maturity Model (AMM) repository evaluator.

Vendored from https://github.com/Kenono2000/quality-gate
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List

from pydantic import BaseModel, Field


class FactoryReadinessReport(BaseModel):
    """Structured readiness report across the 8 AMM technical pillars."""

    maturity_level: str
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

    @staticmethod
    def _read_text(path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    @classmethod
    def evaluate_repository(cls, workspace_root: Path | str = ".") -> FactoryReadinessReport:
        signals: Dict[str, bool] = {}
        root = Path(workspace_root).resolve()

        pyproject = cls._read_text(root / "pyproject.toml").lower()
        setup_cfg = cls._read_text(root / "setup.cfg").lower()
        requirements_text = " ".join(
            cls._read_text(path).lower() for path in root.glob("requirements*.txt")
        )
        dependency_text = f"{pyproject}\n{requirements_text}"
        precommit_text = " ".join(
            cls._read_text(root / name).lower()
            for name in (".pre-commit-config.yaml", ".pre-commit-hooks.yaml")
        )

        # Pillar 1: Style & Validation
        signals["linter_configured"] = (
            "[tool.ruff" in pyproject
            or "[tool.flake8]" in pyproject
            or "[flake8]" in setup_cfg
            or any(
                (root / name).exists()
                for name in ("ruff.toml", ".ruff.toml", ".flake8", "pytest.ini")
            )
        )
        signals["type_checker_active"] = (
            "[tool.mypy]" in pyproject
            or "[tool.pyright]" in pyproject
            or any(
                (root / name).exists()
                for name in ("mypy.ini", "pyrightconfig.json", ".pyrightconfig.json")
            )
            or "mypy" in dependency_text
            or "pyright" in dependency_text
        )
        signals["formatter_standardized"] = (
            "[tool.ruff.format]" in pyproject
            or "[tool.black]" in pyproject
            or "[tool.isort]" in pyproject
            or "[isort]" in setup_cfg
            or any(
                (root / name).exists()
                for name in (".prettierrc", ".prettierrc.json", ".prettierrc.yaml")
            )
            or any(tool in precommit_text for tool in ("ruff-format", "black", "prettier"))
        )

        # Pillar 2: Build System
        signals["documented_build"] = (root / "Dockerfile").exists() and any(
            (root / name).exists()
            for name in (
                "docker-compose.yml",
                "docker-compose.yaml",
                "compose.yaml",
                "compose.yml",
            )
        )
        signals["pinned_dependencies"] = any(
            (root / name).exists()
            for name in ("requirements.txt", "uv.lock", "poetry.lock", "Pipfile.lock")
        )

        # Pillar 3: Testing
        signals["unit_tests_exist"] = (root / "tests").is_dir()
        signals["core_coverage"] = (root / "tests").is_dir() and any(
            (root / "tests").glob("test_*.py")
        )

        # Pillar 4: Documentation & Instructions
        signals["agents_md_present"] = (root / "AGENTS.md").exists()
        signals["readme_present"] = (root / "README.md").exists()

        # Pillar 5: Dev Environment & Remote Execution
        devcontainer = root / ".devcontainer"
        dockerfile_text = cls._read_text(root / "Dockerfile")
        non_root_user = bool(re.search(r"(?im)^\s*USER\s+(?!root\b)\S+", dockerfile_text))
        signals["devcontainer_present"] = devcontainer.is_dir()
        signals["sandbox_isolation"] = devcontainer.is_dir() or non_root_user

        # Pillar 6: Code Quality
        signals["modular_code"] = (
            (root / "agent").is_dir() or (root / "quality_gate").is_dir() or (root / "app").is_dir()
        )

        # Pillar 7: Debugging & Observability
        observability_paths = (
            root / "app" / "observability.py",
            root / "quality_gate" / "audit.py",
            root / "agent" / "audit.py",
        )
        observability_text = "\n".join(cls._read_text(path) for path in observability_paths).lower()
        signals["structured_logging"] = (
            bool(observability_text.strip()) or "structlog" in dependency_text
        )
        signals["distributed_tracing"] = (
            any(
                token in observability_text
                for token in ("traceparent", "trace_id", "opentelemetry")
            )
            or "opentelemetry" in dependency_text
        )

        # Pillar 8: Security & Governance
        signals["secret_scanning"] = (
            any((root / name).exists() for name in (".gitleaks.toml", ".secrets.baseline"))
            or any(
                tool in precommit_text
                for tool in ("gitleaks", "detect-secrets", "trufflehog", "quality-gate")
            )
            or "bandit" in dependency_text
        )
        threat_candidates = (
            root / "THREAT_MODEL.md",
            root / "docs" / "security" / "THREAT_MODEL.md",
            root / "docs" / "threat-model.md",
        )
        threat_text = " ".join(cls._read_text(path) for path in threat_candidates)
        threat_text = f"{threat_text} {cls._read_text(root / 'SECURITY.md')}".lower()
        signals["stride_threat_modeling"] = (
            any(path.exists() for path in threat_candidates) or "stride" in threat_text
        )
        signals["guardrails_enforced"] = (root / "agent" / "guardrails.py").exists() or (
            root / "quality_gate" / "guardrails.py"
        ).exists()
        signals["low_security_exposure"] = (
            (root / "SECURITY.md").exists()
            or (root / ".github" / "dependabot.yml").exists()
            or (root / ".github" / "dependabot.yaml").exists()
            or any((root / ".github" / "workflows").glob("codeql*.y*ml"))
        )

        # Score calculation across the Eight Pillars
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

        score = min(100, sum(pillar_scores.values()))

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

        is_agent_ready = score >= 36

        recommendations: List[str] = []
        if score < 60:
            recommendations.append(
                (
                    "Incorporate inter-task parallelization and sub-minute feedback to "
                    "advance to Level 4."
                )
            )
        if score < 100:
            recommendations.append(
                (
                    "Extend multi-day goal-oriented agents and automatic DAG subtask "
                    "decomposition for Level 5 frontier."
                )
            )

        return FactoryReadinessReport(
            maturity_level=level,
            maturity_name=name,
            total_score=score,
            is_agent_ready=is_agent_ready,
            pillar_scores=pillar_scores,
            signals=signals,
            recommendations=recommendations,
        )
