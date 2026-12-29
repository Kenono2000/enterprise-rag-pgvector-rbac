"""
app/services/runtime_guard.py
-----------------------------
Unified runtime guardrail parity layer shared by REST API endpoints
(`app/api/rag.py`, `app/main.py`) and FastMCP tools (`app/mcp/gateway.py`).

Ensures every REST and MCP surface enforces identical pre-execution
(`RuntimeToolPEP.pre_tool_call`, prompt-injection, SSRF/traversal, AST) and
post-execution (`PromptInjectionSanitizer`, `SecretScanner`,
`RuntimeToolPEP.post_tool_call`) guardrails.
"""

from __future__ import annotations

from typing import Dict, List

from quality_gate.guardrails import RuntimeToolPEP

from agent.guardrails import PolicyEngine
from agent.quality_control import PromptInjectionSanitizer, SecretScanner


def validate_runtime_input(
    surface_name: str,
    inputs: Dict[str, str],
    *,
    check_injection: bool = True,
    check_ast: bool = True,
    check_ssrf: bool = True,
) -> List[str]:
    """
    Validate free-text inputs for any REST API route or MCP tool before execution.

    Runs ``quality_gate.guardrails.RuntimeToolPEP.pre_tool_call`` together with
    prompt-injection detection (ASI01), SSRF / encoded path traversal checks
    (CVE-2026-32871 / ASI02), and AST dynamic-execution scanning (ASI05).
    """
    violations: List[str] = []
    pep_result = RuntimeToolPEP.pre_tool_call(surface_name, inputs)
    for pep_v in pep_result.violations:
        violations.append(f"[{surface_name}] {pep_v}")
    for field_name, value in inputs.items():
        if not value:
            continue
        if check_injection and PromptInjectionSanitizer.detect(value):
            violations.append(
                f"[{surface_name}.{field_name}] Prompt injection pattern detected (ASI01)."
            )
        if check_ssrf:
            for v in PolicyEngine.verify_safe_url_and_traversal(value):
                msg = f"[{surface_name}.{field_name}] {v}"
                if msg not in violations:
                    violations.append(msg)
        if check_ast:
            for v in PolicyEngine.verify_ast(value):
                if not v.startswith("Syntax error in"):
                    violations.append(f"[{surface_name}.{field_name}] {v}")
    return violations


def sanitize_runtime_output(surface_name: str, output_text: str) -> str:
    """
    Sanitize text returned by any REST API route or MCP tool before it reaches
    a caller or LLM context window.

    Runs ``PromptInjectionSanitizer`` and ``SecretScanner`` first so specific
    secret tags (e.g. ``[REDACTED:SEC004]``) are preserved, then applies
    ``RuntimeToolPEP.post_tool_call`` for baseline DLP and exfil scrubbing.
    """
    if not output_text:
        return output_text
    cleaned = PromptInjectionSanitizer.strip_invisible_chars(output_text)
    cleaned = PromptInjectionSanitizer.neutralize_exfiltration_markdown(cleaned)
    cleaned = SecretScanner.redact_secrets(cleaned)
    cleaned, _pep_result = RuntimeToolPEP.post_tool_call(surface_name, cleaned)
    return cleaned


__all__ = ["sanitize_runtime_output", "validate_runtime_input"]
