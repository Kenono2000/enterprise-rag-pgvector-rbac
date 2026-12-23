"""AI governance and architectural invariant operationalization.

Reusable implementation of NIST AI RMF (Govern, Map, Measure, Manage),
ISO/IEC 42001 AIMS, and EU CRA secure-by-default controls.

Submodules:
    ast_policy        - Zero AST dynamic execution scanner (eval/exec/compile/etc).
    contracts         - @runtime_checkable structural subtyping protocols (PEP 544).
    human_in_the_loop - Human-in-the-loop / agent runtime guardrails (HITL).
    pipeline          - Integration hooks into the quality-gate pipeline/CLI.
    prompt_injection  - Prompt-injection / untrusted-content filtering.
    rbac              - Reusable role sanitization and RBAC pre-filtering.
    rules             - Composable invariant rules ((passed, detail) functions).
    schemas           - Pydantic V2 models with extra="forbid".
    validators        - Global AST/static scanners (zero dynamic execution).
"""

from __future__ import annotations

from quality_gate.ai_governance.ast_policy import (
    EXTENDED_BANNED_ATTR_CALLS,
    EXTENDED_BANNED_CALLS,
    LEGITIMATE_COMPILE_CONTEXTS,
    SUBPROCESS_FUNCS,
    PolicyResult,
    scan_source,
)
from quality_gate.ai_governance.ast_policy import scan_directory as ast_scan_directory
from quality_gate.ai_governance.ast_policy import scan_file as ast_scan_file
from quality_gate.ai_governance.contracts import VectorSearchProvider
from quality_gate.ai_governance.human_in_the_loop import (
    DEFAULT_APPROVED_CALLERS,
    DEFAULT_STEP_CAP,
    DEFAULT_TIME_BUDGET_SECONDS,
    DEFAULT_TOKEN_BUDGET,
    ApprovalCard,
    InvestigationGuardrails,
    RemediationDecision,
    RemediationRequest,
    RunBudgets,
    fence_tool_output,
)
from quality_gate.ai_governance.pipeline import run_governance_gate
from quality_gate.ai_governance.prompt_injection import (
    DEFAULT_INJECTION_PATTERNS,
    DEFAULT_MODERATION_PATTERNS,
    DEFAULT_PII_PATTERNS,
    PromptInjectionGuard,
    PromptInjectionResult,
    redact_pii,
    sanitize_chunks,
    sanitize_untrusted_chunk,
    scan_text,
)
from quality_gate.ai_governance.rbac import (
    RBACPreFilter,
    RoleSanitizer,
    build_allowed_roles_sql,
    sanitize_roles_for_query,
)
from quality_gate.ai_governance.rules import (
    RULE_REGISTRY,
    evaluate_all,
    evaluate_rule,
    rule_adapter_satisfies_protocol,
    rule_empty_roles_short_circuit,
    rule_extra_forbid_on_model,
    rule_no_dynamic_execution,
    rule_protocol_is_runtime_checkable,
    rule_search_is_coroutine,
)
from quality_gate.ai_governance.schemas import (
    SearchRequest,
    SearchResponse,
    SecureBaseModel,
    UserClaims,
)
from quality_gate.ai_governance.soc2_hipaa import (
    SOC2_HIPAA_RULE_REGISTRY,
    rule_audit_log_tamper_evidence,
    rule_external_webhook_target_security,
    rule_fail_closed_access,
    rule_patch_integrity_pin,
    rule_phi_pii_redaction_verified,
    rule_retrieval_provenance_recorded,
    rule_session_idle_timeout,
    rule_tls_enforced_for_external_endpoints,
    rule_unique_user_identification,
)
from quality_gate.ai_governance.soc2_hipaa import evaluate_all as evaluate_soc2_hipaa_all
from quality_gate.ai_governance.soc2_hipaa import evaluate_rule as evaluate_soc2_hipaa_rule
from quality_gate.ai_governance.validators import (
    BANNED_ATTR_CALLS,
    BANNED_CALLS,
    SKIP_DIRS,
    scan_directory,
    scan_file,
)

__all__ = [
    # ast_policy
    "EXTENDED_BANNED_ATTR_CALLS",
    "EXTENDED_BANNED_CALLS",
    "LEGITIMATE_COMPILE_CONTEXTS",
    "PolicyResult",
    "SUBPROCESS_FUNCS",
    "ast_scan_directory",
    "ast_scan_file",
    "scan_source",
    # contracts
    "VectorSearchProvider",
    # human_in_the_loop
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
    # pipeline
    "run_governance_gate",
    # prompt_injection
    "DEFAULT_INJECTION_PATTERNS",
    "DEFAULT_MODERATION_PATTERNS",
    "DEFAULT_PII_PATTERNS",
    "PromptInjectionGuard",
    "PromptInjectionResult",
    "redact_pii",
    "sanitize_chunks",
    "sanitize_untrusted_chunk",
    "scan_text",
    # rbac
    "RBACPreFilter",
    "RoleSanitizer",
    "build_allowed_roles_sql",
    "sanitize_roles_for_query",
    # soc2_hipaa
    "SOC2_HIPAA_RULE_REGISTRY",
    "evaluate_soc2_hipaa_rule",
    "evaluate_soc2_hipaa_all",
    "rule_external_webhook_target_security",
    "rule_fail_closed_access",
    "rule_phi_pii_redaction_verified",
    "rule_patch_integrity_pin",
    "rule_retrieval_provenance_recorded",
    "rule_session_idle_timeout",
    "rule_tls_enforced_for_external_endpoints",
    "rule_unique_user_identification",
    "rule_audit_log_tamper_evidence",
    # rules
    "RULE_REGISTRY",
    "evaluate_all",
    "evaluate_rule",
    "rule_adapter_satisfies_protocol",
    "rule_empty_roles_short_circuit",
    "rule_extra_forbid_on_model",
    "rule_no_dynamic_execution",
    "rule_protocol_is_runtime_checkable",
    "rule_search_is_coroutine",
    # schemas
    "SearchRequest",
    "SearchResponse",
    "SecureBaseModel",
    "UserClaims",
    # validators
    "BANNED_CALLS",
    "BANNED_ATTR_CALLS",
    "scan_directory",
    "scan_file",
    "SKIP_DIRS",
]
