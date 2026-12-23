"""Deterministic SOC-2 Common Criteria and HIPAA Security Rule control validators.

Provides reusable (passed: bool, detail: str) rules that downstream projects
can compose into CI/CD, FastAPI dependencies, or CLI gates.

Framework mapping:
    SOC-2 CC6.1  Logical and Physical Access Controls
    SOC-2 CC6.6  Data Transmission and Storage Security
    SOC-2 CC7.1  Monitoring and Anomaly Detection
    SOC-2 CC8.1  Change Management
    HIPAA 164.312(a)  Access Control
    HIPAA 164.312(b)  Audit Controls
    HIPAA 164.312(c)  Integrity
    HIPAA 164.312(e)  Transmission Security
"""
from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

Rule = Callable[..., Tuple[bool, str]]

# ---------------------------------------------------------------------------
# SOC-2 CC6.1 / HIPAA 164.312(a) — Logical Access Control
# ---------------------------------------------------------------------------

_DEFAULT_SESSION_IDLE_SECONDS = 900  # 15 minutes, matches Streamlit session config
_DEFAULT_MAX_ROLE_LENGTH = 128


def rule_session_idle_timeout(
    session_idle_seconds: Optional[int] = None,
    max_allowed_seconds: int = _DEFAULT_SESSION_IDLE_SECONDS,
) -> Tuple[bool, str]:
    """SOC-2 CC6.1 / HIPAA 164.312(a)(2)(iii) — Automatic logoff (session timeout).

    Requires a configured session idle timeout that does not exceed the
    maximum allowed (default 900s / 15 min). A missing or None timeout fails
    closed.
    """
    if session_idle_seconds is None:
        return False, "Session idle timeout not configured (automatic logoff missing)."
    if not isinstance(session_idle_seconds, (int, float)) or session_idle_seconds <= 0:
        return False, f"Invalid session idle timeout: {session_idle_seconds!r}."
    if session_idle_seconds > max_allowed_seconds:
        return False, (
            f"Session idle timeout {session_idle_seconds}s exceeds max "
            f"{max_allowed_seconds}s."
        )
    return True, f"Session idle timeout {session_idle_seconds}s within limit."


def rule_unique_user_identification(
    caller_id: Optional[str],
    require_non_empty: bool = True,
) -> Tuple[bool, str]:
    """HIPAA 164.312(a)(2)(i) — Unique user identification.

    Every request/caller must carry a unique, non-empty identifier. Anonymous
    or missing caller IDs fail closed.
    """
    if require_non_empty and not caller_id:
        return False, "Missing caller ID — unique user identification required."
    if caller_id is not None and not isinstance(caller_id, str):
        return False, f"Caller ID must be a string, got {type(caller_id).__name__}."
    return True, f"Unique caller ID present: {caller_id!r}."


def rule_fail_closed_access(
    user_roles: Optional[List[str]],
    empty_roles_short_circuit: bool = True,
) -> Tuple[bool, str]:
    """SOC-2 CC6.1 / HIPAA 164.312(a)(1) — Fail-closed access control.

    When no roles are resolved, access must be denied (short-circuit to empty
    result set) rather than allowing broad access.
    """
    if empty_roles_short_circuit and user_roles is not None and len(user_roles) == 0:
        return True, "Empty roles short-circuited — fail-closed access enforced."
    if user_roles is None:
        return False, "Caller roles not resolved — fail-closed access cannot be verified."
    return True, f"Roles resolved: {user_roles}."


# ---------------------------------------------------------------------------
# SOC-2 CC6.6 / HIPAA 164.312(e) — Transmission Security
# ---------------------------------------------------------------------------

_TLS_SCHEME_RE = re.compile(r"^https://", re.IGNORECASE)


def rule_tls_enforced_for_external_endpoints(
    endpoint_urls: Optional[List[str]],
) -> Tuple[bool, str]:
    """SOC-2 CC6.6 / HIPAA 164.312(e)(2)(ii) — Encryption of data in transit.

    All external endpoints must use HTTPS. Loopback (127.0.0.1, ::1, localhost)
    and Unix-socket URLs are exempt.
    """
    if not endpoint_urls:
        return True, "No external endpoints configured."
    loopback_hosts = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}  # noqa: S104
    non_tls: List[str] = []
    for url in endpoint_urls:
        if not isinstance(url, str):
            non_tls.append(f"{url!r} (not a string)")
            continue
        if _TLS_SCHEME_RE.match(url):
            continue
        # Exempt loopback / Unix socket
        if any(host in url for host in loopback_hosts) or url.startswith("unix:"):
            continue
        non_tls.append(url)
    if non_tls:
        return False, f"Non-TLS external endpoints detected: {', '.join(non_tls)}."
    return True, "All external endpoints use HTTPS/TLS."


# ---------------------------------------------------------------------------
# SOC-2 CC7.1 / HIPAA 164.312(b) — Audit Controls
# ---------------------------------------------------------------------------

_AUDIT_REQUIRED_FIELDS = ("event", "caller_id", "timestamp", "query_sha256")


def rule_audit_log_tamper_evidence(
    audit_events: Optional[List[Dict[str, Any]]],
    require_hash_chain: bool = True,
) -> Tuple[bool, str]:
    """SOC-2 CC7.1 / HIPAA 164.312(b) — Audit controls: tamper-evident logging.

    Requires each audit event to contain mandatory fields (event, caller_id,
    timestamp, query_sha256). Optionally verifies a SHA-256 hash chain across
    sequential events to detect tampering or reordering.
    """
    if not audit_events:
        return True, "No audit events to validate."
    required = set(_AUDIT_REQUIRED_FIELDS)
    missing_fields_events: List[str] = []
    for idx, event in enumerate(audit_events):
        if not isinstance(event, dict):
            missing_fields_events.append(f"event[{idx}] not a dict")
            continue
        missing = required - set(event.keys())
        if missing:
            missing_fields_events.append(f"event[{idx}] missing fields: {sorted(missing)}")
    if missing_fields_events:
        return False, f"Audit events missing required fields: {'; '.join(missing_fields_events)}."

    if require_hash_chain and len(audit_events) > 1:
        previous_hash: Optional[str] = None
        for idx, event in enumerate(audit_events):
            event_copy = {k: v for k, v in event.items() if k != "_chain_hash"}
            canonical = repr(sorted(event_copy.items())).encode("utf-8")
            current_hash = hashlib.sha256(canonical).hexdigest()
            if previous_hash is not None:
                # Bind this event to the previous hash for tamper evidence.
                bound = hashlib.sha256(
                    (previous_hash + current_hash).encode("utf-8")
                ).hexdigest()
                if event.get("_chain_hash") and event["_chain_hash"] != bound:
                    return False, (
                        f"Audit event[{idx}] chain hash mismatch — possible tampering."
                    )
                event["_chain_hash"] = bound
            previous_hash = current_hash

    return True, (
        f"Audit trail valid: {len(audit_events)} events, "
        f"tamper-evident chain={require_hash_chain}."
    )


def rule_retrieval_provenance_recorded(
    provenance_events: Optional[List[Dict[str, Any]]],
) -> Tuple[bool, str]:
    """SOC-2 CC7.1 — Monitoring: retrieval provenance must be recorded.

    Verifies that RAG retrieval access audit events exist for traceability
    (caller, roles, documents, chunks, timestamp).
    """
    if not provenance_events:
        return False, "No retrieval provenance events recorded — SOC-2 CC7.1 gap."
    required = {"caller_id", "roles", "query_sha256", "document_ids", "timestamp"}
    for idx, event in enumerate(provenance_events):
        if not isinstance(event, dict):
            return False, f"Provenance event[{idx}] not a dict."
        missing = required - set(event.keys())
        if missing:
            return False, f"Provenance event[{idx}] missing fields: {sorted(missing)}."
    return True, f"Retrieval provenance recorded for {len(provenance_events)} events."


# ---------------------------------------------------------------------------
# SOC-2 CC8.1 / HIPAA 164.312(c) — Integrity & Change Management
# ---------------------------------------------------------------------------

def rule_patch_integrity_pin(
    expected_sha256: Optional[str],
    actual_sha256: Optional[str],
) -> Tuple[bool, str]:
    """SOC-2 CC8.1 / HIPAA 164.312(c)(1) — Integrity: patch digest pinning.

    Verifies that the SHA-256 digest of checkpointed patches matches the
    human-approved digest before resume. Prevents unauthorized patch
    substitution (ASI09/ASI06 adjacent).
    """
    if not expected_sha256 or not actual_sha256:
        return False, "Patch integrity pin missing expected or actual digest."
    if not hmac.compare_digest(str(expected_sha256), str(actual_sha256)):
        return False, "Patch SHA-256 digest mismatch — possible tampering."
    return True, "Patch integrity verified — digest matches approved pin."


def rule_external_webhook_target_security(
    webhook_urls: Optional[List[str]],
) -> Tuple[bool, str]:
    """SOC-2 CC6.6 / HIPAA 164.312(e) — Webhook targets must be absolute HTTPS.

    Blocks relative URLs, loopback, and metadata endpoints that could be
    abused for SSRF or exfiltration (CVE-2026-55235 adjacent).
    """
    if not webhook_urls:
        return True, "No webhook targets configured."
    loopback = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "169.254.169.254"}  # noqa: S104
    blocked: List[str] = []
    for url in webhook_urls:
        if not isinstance(url, str):
            blocked.append(f"{url!r} (not a string)")
            continue
        if not _TLS_SCHEME_RE.match(url):
            blocked.append(f"{url} (not HTTPS)")
            continue
        if any(host in url for host in loopback):
            blocked.append(f"{url} (loopback/metadata target)")
    if blocked:
        return False, f"Unsafe webhook targets: {'; '.join(blocked)}."
    return True, f"All {len(webhook_urls)} webhook targets use absolute HTTPS."


# ---------------------------------------------------------------------------
# HIPAA §164.312(c) — Integrity: ePHI/PII checksum verification
# ---------------------------------------------------------------------------

_PII_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")  # SSN pattern


def rule_phi_pii_redaction_verified(
    text: str,
    require_redacted: bool = True,
) -> Tuple[bool, str]:
    """HIPAA 164.312(c)(2) — Integrity: PHI/PII must be redacted before output.

    Scans for unredacted SSN patterns (extensible). If require_redacted is
    True, any detected unredacted PHI/PII fails the control.
    """
    if not isinstance(text, str):
        return False, "Input must be a string for PHI/PII redaction check."
    if _PII_RE.search(text):
        if require_redacted:
            return False, "Unredacted PHI/PII pattern detected (SSN-like)."
        return True, "PHI/PII pattern detected but require_redacted=False."
    return True, "No unredacted PHI/PII patterns detected."


# ---------------------------------------------------------------------------
# Rule registry (composable)
# ---------------------------------------------------------------------------

SOC2_HIPAA_RULE_REGISTRY: Dict[str, Rule] = {
    # SOC-2 CC6.1 / HIPAA 164.312(a) — Access Control
    "soc2.cc61.session_idle_timeout": rule_session_idle_timeout,
    "hipaa.164312a.unique_user_identification": rule_unique_user_identification,
    "soc2.cc61.fail_closed_access": rule_fail_closed_access,
    # SOC-2 CC6.6 / HIPAA 164.312(e) — Transmission Security
    "soc2.cc66.tls_enforced_endpoints": rule_tls_enforced_for_external_endpoints,
    "soc2.cc66.webhook_target_security": rule_external_webhook_target_security,
    # SOC-2 CC7.1 / HIPAA 164.312(b) — Audit Controls
    "soc2.cc71.audit_log_tamper_evidence": rule_audit_log_tamper_evidence,
    "soc2.cc71.retrieval_provenance_recorded": rule_retrieval_provenance_recorded,
    # SOC-2 CC8.1 / HIPAA 164.312(c) — Integrity & Change Management
    "soc2.cc81.patch_integrity_pin": rule_patch_integrity_pin,
    "hipaa.164312c.phi_pii_redaction_verified": rule_phi_pii_redaction_verified,
}


def evaluate_rule(rule_id: str, *args, **kwargs) -> Tuple[bool, str]:
    """Evaluate a single SOC-2 / HIPAA rule by ID."""
    rule = SOC2_HIPAA_RULE_REGISTRY.get(rule_id)
    if rule is None:
        return False, f"Unknown SOC-2/HIPAA rule: {rule_id}"
    return rule(*args, **kwargs)


def evaluate_all(context: Dict[str, Any]) -> List[Tuple[str, bool, str]]:
    """Evaluate every SOC-2/HIPAA rule whose required inputs are present in context.

    Each rule receives only the keyword arguments it accepts (determined via
    ``inspect.signature``), so rules with different parameter sets can all be
    evaluated from a single combined context. Rules whose required keyword
    arguments are missing from ``context`` are skipped silently so callers can
    pass a partial context.
    """
    import inspect

    results: List[Tuple[str, bool, str]] = []
    for rule_id, rule in SOC2_HIPAA_RULE_REGISTRY.items():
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
