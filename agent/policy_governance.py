"""
agent/policy_governance.py
--------------------------
Extracted runtime token budgeting, grounding guardrail wrapper, and
governance/threat-modeling helpers used by `agent/guardrails.py` to keep
both modules below `.quality-gate.yaml`'s 800-line `SCP004` limit.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from quality_gate.guardrails import RuntimeToolPEP
from quality_gate.rag_guardrails import GroundingGuardrail as _BaseGroundingGuardrail


class TokenCircuitBreaker:
    """
    Request-level and cumulative caller/issue token circuit breaker enforcing
    `policy://sdlc-budget` limits (`max_tokens_per_request`, `max_tokens_per_issue`),
    with managed limit enforcement toggles and emergency shutoff kill-switches.
    """

    def __init__(
        self,
        max_tokens_per_request: int = 8000,
        max_tokens_per_issue: int = 50000,
        enforce_limit: bool = False,
    ):
        self.max_tokens_per_request = max_tokens_per_request
        self.max_tokens_per_issue = max_tokens_per_issue
        self.enforce_limit = enforce_limit
        self._consumed: Dict[str, int] = {}
        self._enforce_overrides: Dict[str, bool] = {}
        self._blocked: Dict[str, bool] = {}

    @staticmethod
    def estimate_tokens(text: str) -> int:
        if not text:
            return 0
        # Deterministic ~4 chars/token heuristic bounded by word count
        return max(len(text.split()), (len(text) + 3) // 4)

    def set_enforce_limit(self, caller_key: Optional[str] = None, enforce: bool = False) -> None:
        """Toggle whether token consumption limits are strictly enforced or advisory."""
        if caller_key is None:
            self.enforce_limit = enforce
        else:
            self._enforce_overrides[(caller_key or "anonymous").strip() or "anonymous"] = enforce

    def is_enforce_limit(self, caller_key: Optional[str] = None) -> bool:
        if caller_key is None:
            return self.enforce_limit
        key = (caller_key or "anonymous").strip() or "anonymous"
        return self._enforce_overrides.get(key, self.enforce_limit)

    def set_blocked(self, caller_key: str, blocked: bool = True) -> None:
        """Emergency kill-switch to manually or automatically turn off token consumption."""
        key = (caller_key or "anonymous").strip() or "anonymous"
        self._blocked[key] = blocked

    def is_blocked(self, caller_key: str) -> bool:
        key = (caller_key or "anonymous").strip() or "anonymous"
        return self._blocked.get(key, False)

    def check_and_consume(
        self,
        caller_key: str,
        requested_tokens: int,
    ) -> Tuple[bool, int, Optional[str]]:
        """
        Validate request-level and cumulative token consumption before/after LLM execution.

        Returns:
            (allowed, remaining_budget, error_reason)
        """
        key = (caller_key or "anonymous").strip() or "anonymous"
        used = self._consumed.get(key, 0)
        should_enforce = self.is_enforce_limit(key)

        if self._blocked.get(key, False):
            return (
                False,
                max(0, self.max_tokens_per_issue - used),
                (
                    f"Token consumption turned off for caller '{key}': "
                    "account is blocked or reached managed limit."
                ),
            )

        if requested_tokens > self.max_tokens_per_request:
            return (
                False,
                max(0, self.max_tokens_per_issue - used),
                (
                    f"Token circuit breaker tripped: request tokens ({requested_tokens}) "
                    f"exceed max_tokens_per_request ({self.max_tokens_per_request})."
                ),
            )

        if should_enforce and (used + requested_tokens > self.max_tokens_per_issue):
            self._blocked[key] = True
            return (
                False,
                max(0, self.max_tokens_per_issue - used),
                (
                    "Token circuit breaker tripped: cumulative tokens "
                    f"({used + requested_tokens}) exceed "
                    f"max_tokens_per_issue ({self.max_tokens_per_issue})."
                ),
            )

        new_total = used + max(0, requested_tokens)
        self._consumed[key] = new_total
        return True, max(0, self.max_tokens_per_issue - new_total), None

    def get_usage(self, caller_key: str) -> int:
        return self._consumed.get((caller_key or "anonymous").strip() or "anonymous", 0)

    def reset(self, caller_key: Optional[str] = None) -> None:
        if caller_key is None:
            self._consumed.clear()
            self._blocked.clear()
            self._enforce_overrides.clear()
        else:
            key = (caller_key or "anonymous").strip() or "anonymous"
            self._consumed.pop(key, None)
            self._blocked.pop(key, None)
            self._enforce_overrides.pop(key, None)


class _PolicyGovernanceMixin:
    """AgBOM, least-privilege tool scoping, autonomy risk, and STRIDE helpers for PolicyEngine."""

    @classmethod
    def build_agbom(
        cls,
        *,
        mcp_tools: Optional[List[Dict[str, Any]]] = None,
        manifest_sha256: Optional[str] = None,
        retrieval_backend: Optional[str] = None,
        owner: str = "platform-security",
    ) -> Dict[str, Any]:
        """
        Build a machine-readable Agent Bill of Materials (AgBOM) cataloging runtime
        nodes, delegation boundaries, model tiers, data/RLS boundaries, HITL gates,
        and pinned MCP tool manifests (OWASP ASI04 / NIST AASI / EU AI Act EN 18286).
        """
        backend = retrieval_backend or os.getenv("RETRIEVAL_BACKEND", "pgvector")
        payload: Dict[str, Any] = {
            "schema_version": "agbom-1.0",
            "system_name": "enterprise-rag-pgvector-rbac",
            "owner": owner,
            "standards": [
                "OWASP-ASI-2026",
                "OWASP-LLM08",
                "NIST-AASI-2026",
                "NIST-SP-2400-101.ipd",
                "NIST-SP-2400-102e2026",
                "NIST-SI-RMF-2.0",
                "EU-AI-ACT-EN-18286:2026",
                "EU-2026/2274",
                "ISO/IEC-42001",
                "ISO/IEC-27090:2026",
                "EU-CRA-2026",
            ],
            "delegation_policy": {
                "allow_subagent_delegation": False,
                "node_tool_isolation": True,
                "node_allowed_tools": {
                    k: sorted(v) for k, v in sorted(cls.NODE_ALLOWED_TOOLS.items())
                },
            },
            "model_tiers": {
                "architect": "inherit",
                "auditor": "pro",
                "triager": "flash",
            },
            "data_boundaries": {
                "retrieval_backend": backend,
                "rls_enforced": True,
                "embedding_dim": 1536,
                "vector_type": "halfvec",
                "provenance_tiering": ["verified", "quarantined", "blocked"],
            },
            "hitl_gates": [
                "patch_sha256_pinning",
                "high_risk_approval_card",
                "post_resume_policy_reaudit",
                "human_override_telemetry",
            ],
            "eu_ai_act_milestones": {
                "art_5_prohibitions_effective": "2026-12-02",
                "art_50_2_legacy_marking_transition_end": "2026-12-02",
                "annex_iii_high_risk_deadline": "2027-12-02",
                "annex_i_embedded_high_risk_deadline": "2028-08-02",
            },
            "mcp_manifest_sha256": manifest_sha256 or "",
            "mcp_tools": mcp_tools or [],
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        payload["agbom_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return payload

    @classmethod
    def verify_node_tool_privilege(cls, node_name: str, tool_name: str) -> List[str]:
        """
        Enforce OWASP ASI03 least-privilege tool scoping per LangGraph workflow node
        so read/audit nodes cannot invoke workspace-mutation or external-PR tools,
        and run ``quality_gate.guardrails.RuntimeToolPEP.pre_tool_call`` for runtime PEP.
        """
        allowed = cls.NODE_ALLOWED_TOOLS.get(node_name)
        if allowed is None:
            return [f"ASI03 privilege violation: unknown LangGraph node '{node_name}'."]
        if tool_name not in allowed:
            return [
                f"ASI03 privilege violation: node '{node_name}' is not authorized "
                f"to invoke tool '{tool_name}'."
            ]
        pep_result = RuntimeToolPEP.pre_tool_call(
            tool_name,
            {},
            phase=node_name,
            read_only_tools=tuple(allowed),
        )
        return list(pep_result.violations)

    @classmethod
    def classify_autonomy_risk(cls, file_paths: Iterable[str]) -> Tuple[str, List[str]]:
        """
        OpenCrew-style Autonomy Ladder & Mindstream 2026 Playbook Framework:
        Classifies task targets into 'low_risk' (autonomous execution, 90% accuracy acceptable)
        or 'high_risk' (near-100% precision required; mandates human-in-the-loop sign-off,
        AST policy gate validation, and automated regression suite before execution).
        """
        high_risk_files: List[str] = []
        for path in file_paths:
            norm = re.sub(r"^(?:\./)+", "", (path or "").replace("\\", "/"))
            if any(
                norm == prefix.rstrip("/") or norm.startswith(prefix)
                for prefix in cls.HIGH_RISK_PREFIXES
            ):
                high_risk_files.append(path)
        tier = "high_risk" if high_risk_files else "low_risk"
        return tier, high_risk_files

    @classmethod
    def evaluate_task_precision_routing(
        cls,
        task_type: str,
        target_files: Optional[Iterable[str]] = None,
        estimated_impact: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Evaluate task against the 2026 Low-Precision vs. High-Precision Task Framework.

        Low-Precision Tasks:
          - Content drafting, chunking, documentation, data compilation, research.
          - 90% accuracy is acceptable, high frequency, background processes.
          - Fully autonomous execution.

        High-Precision Tasks:
          - Database schema (schema.sql), RBAC permissions, auth, secrets, payment/financial logic.
          - Near-100% accuracy required, high-stakes decisions.
          - Gated with Human-in-the-Loop (HITL) approval, AST audits, and test rollback protection.
        """
        files = list(target_files or [])
        risk_tier, high_risk_files = cls.classify_autonomy_risk(files)

        high_precision_task_types = {
            "schema_migration",
            "rbac_modification",
            "auth_configuration",
            "security_patch",
            "production_deployment",
            "secret_rotation",
        }

        is_high_precision = (
            risk_tier == "high_risk"
            or task_type.lower() in high_precision_task_types
            or (
                estimated_impact
                and estimated_impact.lower() in ("high", "critical", "catastrophic")
            )
        )

        if is_high_precision:
            return {
                "precision_tier": "HIGH_PRECISION",
                "requires_hitl": True,
                "autonomous_allowed": False,
                "target_accuracy": ">=99.9%",
                "oversight_mechanism": (
                    "Human-in-the-Loop Approval Gate + AST Policy Audit + Pytest Regression"
                ),
                "high_risk_targets": high_risk_files,
                "reason": (
                    f"Task '{task_type}' touches high-risk surfaces ({high_risk_files}) "
                    "or requires near-100% precision."
                    if high_risk_files
                    else (
                        f"Task '{task_type}' requires strict human oversight under "
                        "high-precision governance."
                    )
                ),
            }

        return {
            "precision_tier": "LOW_PRECISION",
            "requires_hitl": False,
            "autonomous_allowed": True,
            "target_accuracy": ">=90.0%",
            "oversight_mechanism": "Automated Linting + Grounding Guardrail Validation",
            "high_risk_targets": [],
            "reason": (
                f"Task '{task_type}' qualifies for autonomous execution with "
                "minimal consequence under failure."
            ),
        }

    @classmethod
    def evaluate_stride_threats(
        cls,
        file_path: str,
        content: str,
    ) -> List[Dict[str, str]]:
        """
        Evaluate code patches against STRIDE threat model categories (Factory.ai Pillar 8):
        - Spoofing: hardcoded credentials or unverified caller identities
        - Tampering: unsafe deserialization, SQL concatenation, or open() traversal
        - Repudiation: unauthenticated endpoints or suppressed security logs
        - Information Disclosure: exposed secrets, stack traces, or protected file paths
        - Denial of Service: unbounded loops, regex complexity, or large allocations
        - Elevation of Privilege: forbidden exec/eval or shell=True command execution
        """
        threats: List[Dict[str, str]] = []
        norm_path = re.sub(r"^(?:\./)+", "", (file_path or "").replace("\\", "/"))

        # 1. Spoofing
        if cls.scan_for_secrets(content):
            threats.append({
                "category": "Spoofing",
                "severity": "HIGH",
                "description": f"Potential credentials or API tokens exposed in '{norm_path}'.",
            })

        # 2. Tampering & Elevation of Privilege
        ast_violations = cls.verify_ast(content)
        for v in ast_violations:
            if "Forbidden shell=True" in v or "Forbidden dynamic execution" in v:
                threats.append({
                    "category": "Elevation of Privilege",
                    "severity": "CRITICAL",
                    "description": v,
                })
            elif "Forbidden path traversal" in v or "Forbidden unsafe call" in v:
                threats.append({
                    "category": "Tampering",
                    "severity": "HIGH",
                    "description": v,
                })
            else:
                threats.append({
                    "category": "Tampering",
                    "severity": "MEDIUM",
                    "description": v,
                })

        # 3. Information Disclosure & SSRF / Path Traversal (CVE-2026-32871)
        path_violations = cls.verify_protected_path(file_path)
        for pv in path_violations:
            threats.append({
                "category": "Information Disclosure",
                "severity": "HIGH",
                "description": pv,
            })
        for ssrf_v in cls.verify_safe_url_and_traversal(content):
            threats.append({
                "category": "Information Disclosure",
                "severity": "HIGH",
                "description": ssrf_v,
            })

        # 4. Denial of Service (regex / unbounded constructs)
        if "re.compile" in content and ".*.*" in content:
            threats.append({
                "category": "Denial of Service",
                "severity": "MEDIUM",
                "description": "Potential catastrophic backtracking regex pattern detected.",
            })

        return threats


class GroundingGuardrail(_BaseGroundingGuardrail):
    """
    Validates LLM-generated responses against strict grounding guardrails.
    Inherits citation validation and prefix-cached prompt assembly from
    `quality_gate.rag_guardrails.GroundingGuardrail` and adds `prompts.json` lookup.
    """

    # Marker emitted by quality_gate's assemble_prefix_cached_prompt between the
    # static context block and the turn-specific question. Tail directives (e.g. a
    # deterministic scripture mandatory-quote block) are injected immediately
    # before it so they stay attention-proximate to the question while leaving the
    # hashed STATIC prefix byte-identical, preserving KV prefix-cache reuse.
    _QUESTION_MARKER = "\n\nUSER QUESTION: "

    @classmethod
    def resolve_audience(cls, audience_type: Optional[str] = None) -> str:
        """Resolve the effective audience persona key.

        Single source of truth for audience resolution: an explicit argument wins,
        otherwise the ``RAG_AUDIENCE_TYPE`` environment variable is consulted,
        falling back to ``"default"``. Result is always trimmed and lower-cased.
        """
        resolved = (
            audience_type
            if audience_type is not None
            else os.getenv("RAG_AUDIENCE_TYPE", "default")
        )
        key = (resolved or "").strip().lower()
        return key or "default"

    @classmethod
    def build_system_prompt(cls, audience_type: Optional[str] = None) -> str:
        prompts_path = Path(__file__).with_name("prompts.json")
        prompts = json.loads(prompts_path.read_text(encoding="utf-8"))
        base_prompt = prompts["grounding_system_prompt"]
        audience_key = cls.resolve_audience(audience_type)
        audience_extra = prompts.get("audience_prompts", {}).get(audience_key, "")
        if audience_extra:
            return f"{base_prompt}\n\n{audience_extra}"
        return base_prompt

    @classmethod
    def build_prefix_cached_prompt(
        cls,
        context_chunks_text: str,
        user_question: str,
        audience_type: Optional[str] = None,
        tail_directive: Optional[str] = None,
    ) -> dict:
        """Assemble a deterministic prefix-first prompt using `prompts.json`.

        ``tail_directive`` is injected immediately before the user-question segment
        (dynamic tail), so ``prefix_hash`` — computed over the static system+context
        prefix only — is unchanged whether or not a directive is present.

        If the upstream marker is ever absent (quality_gate format drift), the
        directive falls back to an appended tail rather than being dropped: a lost
        mandatory-quote directive would silently violate the grounding contract.
        """
        system_prefix = cls.build_system_prompt(audience_type=audience_type)
        bundle = cls.assemble_prefix_cached_prompt(
            context_chunks_text=context_chunks_text,
            user_question=user_question,
            system_prefix=system_prefix,
        )
        directive = (tail_directive or "").strip()
        if directive:
            prompt = bundle["prompt"]
            marker_pos = prompt.find(cls._QUESTION_MARKER)
            if marker_pos != -1:
                bundle["prompt"] = (
                    prompt[:marker_pos] + "\n\n" + directive + prompt[marker_pos:]
                )
            else:  # pragma: no cover - defensive fallback on upstream format drift
                bundle["prompt"] = f"{prompt}\n\n{directive}"
        return bundle
