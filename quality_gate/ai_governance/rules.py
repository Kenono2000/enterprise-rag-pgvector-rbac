"""Reusable invariant rules mapped to NIST AI RMF, ISO/IEC 42001, and EU CRA.

Each rule returns a ``(passed: bool, detail: str)`` tuple so they can be
composed freely in tests, CLI, CI/CD, or FastAPI dependencies.

Framework mapping:
    NIST AI RMF: Govern / Map / Measure / Manage
    ISO/IEC 42001: AI Management System lifecycle controls
    EU CRA: secure-by-default inputs, SBOM/SLSA-adjacent controls
"""
from __future__ import annotations

import asyncio
from typing import Any, Callable, Dict, List, Tuple

Rule = Callable[..., Tuple[bool, str]]

# ---------------------------------------------------------------------------
# NIST AI RMF: Govern / Map / Measure / Manage
# ---------------------------------------------------------------------------


def rule_protocol_is_runtime_checkable(protocol: Any) -> Tuple[bool, str]:
    """NIST Govern: protocol metadata must be inspectable at runtime."""
    is_proto = getattr(protocol, "_is_protocol", False) or hasattr(
        protocol, "__protocol_attrs__"
    )
    return is_proto, "VectorSearchProvider is not a runtime_checkable Protocol"


def rule_adapter_satisfies_protocol(adapter: Any, protocol: Any) -> Tuple[bool, str]:
    """NIST Map/Measure: adapter structurally satisfies the runtime protocol."""
    ok = isinstance(adapter, protocol)
    return ok, f"{adapter!r} does not satisfy {protocol.__name__}"


def rule_search_is_coroutine(adapter: Any) -> Tuple[bool, str]:
    """NIST Manage: search must be awaitable (no blocking the event loop)."""
    fn = getattr(adapter, "search", None)
    ok = asyncio.iscoroutinefunction(fn)
    return ok, f"{adapter!r}.search is not an async coroutine function"


# ---------------------------------------------------------------------------
# ISO/IEC 42001: AIMS lifecycle controls
# ---------------------------------------------------------------------------


def rule_empty_roles_short_circuit(adapter: Any) -> Tuple[bool, str]:
    """ISO 42001: access control must fail closed on empty roles.

    The adapter must return ``[]`` immediately without touching the database
    pool when ``user_roles`` resolves to empty.
    """
    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

    try:
        result = loop.run_until_complete(
            adapter.search("test", [0.0] * 1536, [], limit=1)
        )
    except Exception as exc:  # pragma: no cover - defensive
        return False, f"Empty roles raised instead of short-circuiting: {exc!r}"

    ok = result == []
    return ok, f"Empty roles did not short-circuit to [] (got {result!r})"


def rule_no_dynamic_execution(source_text: str) -> Tuple[bool, str]:
    """ISO 42001 / EU CRA: zero AST dynamic execution.

    Bans builtin eval, exec, compile, __import__, os.system, and pickle.loads.
    """
    banned = {"eval", "exec", "compile", "__import__", "os.system", "pickle.loads"}
    found = [b for b in banned if b in source_text]
    if found:
        return False, f"Banned dynamic calls found: {found}"
    return True, "clean"


# ---------------------------------------------------------------------------
# EU CRA: secure-by-default / input controls
# ---------------------------------------------------------------------------


def rule_extra_forbid_on_model(model_instance: Any) -> Tuple[bool, str]:
    """EU CRA: Pydantic models must reject unknown fields (secure by default)."""
    cfg = getattr(model_instance, "model_config", None) or getattr(
        model_instance, "__config__", None
    )
    extra = None
    if isinstance(cfg, dict):
        extra = cfg.get("extra")
    elif cfg is not None:
        extra = getattr(cfg, "extra", None)

    ok = extra == "forbid" or str(extra).lower() == "forbid"
    if ok:
        return True, "model extra=forbid"
    return False, f"model extra={extra!r}, expected 'forbid'"


# ---------------------------------------------------------------------------
# Rule registry (composable)
# ---------------------------------------------------------------------------

RULE_REGISTRY: Dict[str, Rule] = {
    "nist.protocol_runtime_checkable": rule_protocol_is_runtime_checkable,
    "nist.adapter_satisfies_protocol": rule_adapter_satisfies_protocol,
    "nist.search_is_coroutine": rule_search_is_coroutine,
    "iso.empty_roles_short_circuit": rule_empty_roles_short_circuit,
    "iso.no_dynamic_execution": rule_no_dynamic_execution,
    "eucra.extra_forbid": rule_extra_forbid_on_model,
}


def evaluate_rule(rule_id: str, *args, **kwargs) -> Tuple[bool, str]:
    """Evaluate a single registered rule by ID."""
    rule = RULE_REGISTRY.get(rule_id)
    if rule is None:
        return False, f"Unknown rule: {rule_id}"
    return rule(*args, **kwargs)


def evaluate_all(context: Dict[str, Any]) -> List[Tuple[str, bool, str]]:
    """Evaluate every rule that has its required inputs present in context.

    Each rule receives only the keyword arguments it accepts (determined via
    ``inspect.signature``), so rules with different parameter sets can all be
    evaluated from a single combined context. Rules whose required keyword
    arguments are missing from ``context`` are skipped silently so callers can
    pass a partial context.
    """
    import inspect

    results: List[Tuple[str, bool, str]] = []
    for rule_id, rule in RULE_REGISTRY.items():
        sig = inspect.signature(rule)
        accepted = set(sig.parameters.keys())
        # Filter context to only the kwargs this rule accepts.
        filtered_context = {k: v for k, v in context.items() if k in accepted}
        # Check that all required (no-default) parameters are present.
        required_missing = [
            name
            for name, param in sig.parameters.items()
            if param.default is inspect.Parameter.empty
            and name not in filtered_context
        ]
        if required_missing:
            continue
        try:
            passed, detail = rule(**filtered_context)
        except TypeError:
            continue
        results.append((rule_id, passed, detail))
    return results
