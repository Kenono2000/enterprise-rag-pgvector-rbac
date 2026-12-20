"""Tamper-evident structured audit logging.

Vendored from https://github.com/Kenono2000/quality-gate
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_TRACEPARENT_RE = re.compile(
    r"^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$", re.IGNORECASE
)


def extract_otel_context(traceparent: Optional[str] = None) -> Tuple[str, str]:
    """Return `(trace_id, span_id)` from W3C `traceparent` or active OpenTelemetry span."""
    candidate = (traceparent if traceparent is not None else os.getenv("TRACEPARENT", "")).strip()
    if candidate:
        match = _TRACEPARENT_RE.match(candidate)
        if match:
            return match.group(1).lower(), match.group(2).lower()
    try:
        otel_trace = importlib.import_module("opentelemetry.trace")
        span = otel_trace.get_current_span()
        ctx = span.get_span_context() if span is not None else None
        if ctx is not None and getattr(ctx, "is_valid", False):
            return f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}"
    except ImportError:
        return "", ""
    return "", ""


@dataclass(frozen=True)
class FallbackDecision:
    """Explicit transparency contract for model routing/downgrade decisions."""

    original_model: str
    effective_model: str
    reason_code: str
    user_visible: bool = True
    opt_in_approved: bool = False
    policy_hash: str = ""

    @property
    def is_downgrade(self) -> bool:
        return self.original_model.strip().lower() != self.effective_model.strip().lower()

    @property
    def is_silent(self) -> bool:
        return self.is_downgrade and not self.user_visible


@dataclass(frozen=True)
class AuditEvent:
    """Immutable, hash-chained audit event."""

    timestamp: float
    event_type: str
    actor: str
    resource: str
    action: str
    outcome: str
    details: Dict[str, Any] = field(default_factory=dict)
    prev_hash: str = ""
    event_hash: str = ""
    policy_hash: str = ""
    principal_id: str = ""
    args_sha256: str = ""
    trace_id: str = ""
    span_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class AuditLogger:
    """Thread-safe structured audit logger with optional JSONL persistence."""

    def __init__(self, log_path: Optional[Path] = None, max_memory_events: int = 1000) -> None:
        self.log_path = Path(log_path) if log_path is not None else None
        self.max_memory_events = max_memory_events
        self._events: List[AuditEvent] = []
        self._last_hash: str = "GENESIS"
        self._chain_anchor_hash: str = "GENESIS"
        self._total_events: int = 0
        self._total_overrides: int = 0
        self._total_denials: int = 0
        self._total_approvals: int = 0
        self._total_hitl_approvals: int = 0
        self._total_fallbacks: int = 0
        self._total_silent_fallbacks: int = 0
        self._seen_policy_hashes: set[str] = set()
        if self.log_path is not None and self.log_path.exists():
            if not self.verify_file(self.log_path):
                raise ValueError(
                    f"Audit log '{self.log_path}' failed hash-chain verification on startup."
                )
            lines = [
                ln for ln in self.log_path.read_text(encoding="utf-8").splitlines() if ln.strip()
            ]
            if lines:
                for raw in lines:
                    row = json.loads(raw)
                    self._accumulate_counts(
                        event_type=row.get("event_type", ""),
                        outcome=row.get("outcome", ""),
                        policy_hash=row.get("policy_hash", ""),
                        details=row.get("details"),
                    )
                self._last_hash = json.loads(lines[-1]).get("event_hash", "GENESIS")
        self._lock = threading.RLock()

    def _accumulate_counts(
        self,
        *,
        event_type: str,
        outcome: str,
        policy_hash: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        self._total_events += 1
        if event_type == "human_override":
            self._total_overrides += 1
        if event_type == "model_fallback":
            self._total_fallbacks += 1
            if details and bool(details.get("silent_fallback", False)):
                self._total_silent_fallbacks += 1
        if outcome in {"denied", "blocked", "rejected"}:
            self._total_denials += 1
        if outcome in {"approved", "allowed"}:
            self._total_approvals += 1
        if outcome == "approved":
            self._total_hitl_approvals += 1
        if policy_hash:
            self._seen_policy_hashes.add(policy_hash)

    @staticmethod
    def _canonical_payload(
        *,
        timestamp: float,
        event_type: str,
        actor: str,
        resource: str,
        action: str,
        outcome: str,
        details: Dict[str, Any],
        policy_hash: str = "",
        principal_id: str = "",
        args_sha256: str = "",
        trace_id: str = "",
        span_id: str = "",
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "timestamp": timestamp,
            "event_type": event_type,
            "actor": actor,
            "resource": resource,
            "action": action,
            "outcome": outcome,
            "details": details,
        }
        for key, val in (
            ("policy_hash", policy_hash),
            ("principal_id", principal_id),
            ("args_sha256", args_sha256),
            ("trace_id", trace_id),
            ("span_id", span_id),
        ):
            if val:
                payload[key] = val
        return payload

    @staticmethod
    def _compute_hash(payload: Dict[str, Any], prev_hash: str) -> str:
        canonical = json.dumps(
            {"payload": payload, "prev_hash": prev_hash},
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def record(
        self,
        event_type: str,
        actor: str,
        resource: str,
        action: str,
        outcome: str,
        details: Optional[Dict[str, Any]] = None,
        *,
        policy_hash: str = "",
        principal_id: str = "",
        args_sha256: str = "",
        trace_id: str = "",
        span_id: str = "",
    ) -> AuditEvent:
        """Record an audit event and append it to memory and optional JSONL sink."""
        with self._lock:
            ts = time.time()
            safe_details = dict(details) if details else {}
            resolved_trace, resolved_span = trace_id, span_id
            if not resolved_trace and not resolved_span:
                resolved_trace, resolved_span = extract_otel_context()
            payload = self._canonical_payload(
                timestamp=ts,
                event_type=event_type,
                actor=actor or "anonymous",
                resource=resource,
                action=action,
                outcome=outcome,
                details=safe_details,
                policy_hash=policy_hash,
                principal_id=principal_id,
                args_sha256=args_sha256,
                trace_id=resolved_trace,
                span_id=resolved_span,
            )
            event_hash = self._compute_hash(payload, self._last_hash)
            event = AuditEvent(
                timestamp=ts,
                event_type=event_type,
                actor=payload["actor"],
                resource=resource,
                action=action,
                outcome=outcome,
                details=safe_details,
                prev_hash=self._last_hash,
                event_hash=event_hash,
                policy_hash=policy_hash,
                principal_id=principal_id,
                args_sha256=args_sha256,
                trace_id=resolved_trace,
                span_id=resolved_span,
            )
            self._last_hash = event_hash
            self._accumulate_counts(
                event_type=event_type,
                outcome=outcome,
                policy_hash=policy_hash,
                details=safe_details,
            )
            self._events.append(event)
            if len(self._events) > self.max_memory_events:
                evicted = self._events.pop(0)
                self._chain_anchor_hash = evicted.event_hash

            if self.log_path is not None:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(event.to_dict(), sort_keys=True) + "\n")

            return event

    def events(self) -> List[AuditEvent]:
        """Return a snapshot of in-memory audit events."""
        with self._lock:
            return list(self._events)

    def verify_chain(self) -> bool:
        (
            """Verify the cryptographic hash chain of in-memory events against GENESIS or """
            """eviction anchor."""
        )
        with self._lock:
            if not self._events:
                return True
            expected_prev = self._chain_anchor_hash
            for ev in self._events:
                if ev.prev_hash != expected_prev:
                    return False
                payload = self._canonical_payload(
                    timestamp=ev.timestamp,
                    event_type=ev.event_type,
                    actor=ev.actor,
                    resource=ev.resource,
                    action=ev.action,
                    outcome=ev.outcome,
                    details=ev.details,
                    policy_hash=ev.policy_hash,
                    principal_id=ev.principal_id,
                    args_sha256=ev.args_sha256,
                    trace_id=ev.trace_id,
                    span_id=ev.span_id,
                )
                if self._compute_hash(payload, ev.prev_hash) != ev.event_hash:
                    return False
                expected_prev = ev.event_hash
            return True

    def verify_file(self, log_path: Optional[Path] = None) -> bool:
        """Verify the full cryptographic hash chain of a JSONL audit log on disk."""
        lock = getattr(self, "_lock", None)
        if lock is not None:
            lock.acquire()
        try:
            target = Path(log_path) if log_path is not None else self.log_path
            if target is None or not target.exists():
                return True
            expected_prev = "GENESIS"
            for raw_line in target.read_text(encoding="utf-8").splitlines():
                if not raw_line.strip():
                    continue
                row = json.loads(raw_line)
                if row.get("prev_hash") != expected_prev:
                    return False
                payload = self._canonical_payload(
                    timestamp=row["timestamp"],
                    event_type=row["event_type"],
                    actor=row["actor"],
                    resource=row["resource"],
                    action=row["action"],
                    outcome=row["outcome"],
                    details=row.get("details", {}),
                    policy_hash=row.get("policy_hash", ""),
                    principal_id=row.get("principal_id", ""),
                    args_sha256=row.get("args_sha256", ""),
                    trace_id=row.get("trace_id", ""),
                    span_id=row.get("span_id", ""),
                )
                if self._compute_hash(payload, row["prev_hash"]) != row.get("event_hash"):
                    return False
                expected_prev = row["event_hash"]
            return True
        finally:
            if lock is not None:
                lock.release()

    _ALLOWED_OVERRIDE_DECISIONS = frozenset(
        {"approved", "denied", "modified", "overridden", "rejected"}
    )

    def record_human_override(
        self,
        *,
        actor: str,
        resource: str,
        model_action: str,
        human_decision: str,
        override_reason: str,
        policy_hash: str = "",
        principal_id: str = "",
        args_sha256: str = "",
        trace_id: str = "",
        span_id: str = "",
    ) -> AuditEvent:
        """Record a NIST SI RMF 2.0 (SP 2400-101.ipd) human-override telemetry event."""
        norm_decision = (human_decision or "").strip().lower()
        if norm_decision not in self._ALLOWED_OVERRIDE_DECISIONS:
            raise ValueError(
                (
                    f"Invalid human_decision '{human_decision}'; expected one of "
                    f"{sorted(self._ALLOWED_OVERRIDE_DECISIONS)}."
                )
            )
        return self.record(
            event_type="human_override",
            actor=actor,
            resource=resource,
            action=model_action,
            outcome=norm_decision,
            details={"override_reason": override_reason, "framework": "NIST-SI-RMF-2.0"},
            policy_hash=policy_hash,
            principal_id=principal_id,
            args_sha256=args_sha256,
            trace_id=trace_id,
            span_id=span_id,
        )

    def record_model_fallback(
        self,
        *,
        actor: str,
        resource: str,
        original_model: str,
        effective_model: str,
        reason_code: str,
        user_visible: bool = True,
        opt_in_approved: bool = False,
        allow_silent_fallback: bool = False,
        require_opt_in: bool = False,
        policy_hash: str = "",
        principal_id: str = "",
        args_sha256: str = "",
        trace_id: str = "",
        span_id: str = "",
    ) -> AuditEvent:
        """Record a model fallback/downgrade decision and fail closed on silent degradation."""
        orig = (original_model or "").strip()
        eff = (effective_model or "").strip()
        reason = (reason_code or "").strip()
        if not orig or not eff or not reason:
            raise ValueError("original_model, effective_model, and reason_code must be non-empty.")
        decision = FallbackDecision(
            original_model=orig,
            effective_model=eff,
            reason_code=reason,
            user_visible=bool(user_visible),
            opt_in_approved=bool(opt_in_approved),
            policy_hash=policy_hash,
        )
        details: Dict[str, Any] = {
            "original_model": decision.original_model,
            "effective_model": decision.effective_model,
            "reason_code": decision.reason_code,
            "user_visible": decision.user_visible,
            "opt_in_approved": decision.opt_in_approved,
            "silent_fallback": decision.is_silent,
        }
        if decision.is_silent and not allow_silent_fallback:
            self.record(
                event_type="model_fallback",
                actor=actor,
                resource=resource,
                action="fallback_check",
                outcome="blocked",
                details=details,
                policy_hash=policy_hash,
                principal_id=principal_id,
                args_sha256=args_sha256,
                trace_id=trace_id,
                span_id=span_id,
            )
            raise ValueError(
                f"Silent model fallback from '{orig}' to '{eff}' is prohibited (reason='{reason}')."
            )
        if decision.is_downgrade and require_opt_in and not decision.opt_in_approved:
            self.record(
                event_type="model_fallback",
                actor=actor,
                resource=resource,
                action="fallback_check",
                outcome="denied",
                details=details,
                policy_hash=policy_hash,
                principal_id=principal_id,
                args_sha256=args_sha256,
                trace_id=trace_id,
                span_id=span_id,
            )
            raise ValueError(
                f"Model fallback from '{orig}' to '{eff}' requires explicit opt_in_approved=True."
            )
        outcome = "fallback_applied" if decision.is_downgrade else "no_fallback"
        return self.record(
            event_type="model_fallback",
            actor=actor,
            resource=resource,
            action="fallback_check",
            outcome=outcome,
            details=details,
            policy_hash=policy_hash,
            principal_id=principal_id,
            args_sha256=args_sha256,
            trace_id=trace_id,
            span_id=span_id,
        )

    def fallback_stats(self) -> Dict[str, int]:
        """Return counts of recorded model fallbacks and silent fallback attempts."""
        with self._lock:
            return {
                "total_fallbacks": self._total_fallbacks,
                "silent_fallbacks": self._total_silent_fallbacks,
            }

    def override_stats(self) -> Dict[str, int]:
        """Return counts of total events (including evicted) and recorded human overrides."""
        with self._lock:
            return {"total_events": self._total_events, "human_overrides": self._total_overrides}

    def approval_fatigue_metrics(
        self, *, min_approvals: int = 10, min_override_rate: float = 0.05
    ) -> Dict[str, Any]:
        """Detect potential HITL rubber-stamping / approval fatigue across HITL decisions."""
        with self._lock:
            approvals = self._total_hitl_approvals
            overrides = self._total_overrides
            total_decisions = approvals + overrides
            override_rate = round(overrides / total_decisions, 4) if total_decisions else 0.0
            fatigue_alert = approvals >= min_approvals and override_rate < min_override_rate
            return {
                "approvals": approvals,
                "human_overrides": overrides,
                "override_rate": override_rate,
                "fatigue_alert": fatigue_alert,
            }

    def export_compliance_evidence(self) -> Dict[str, Any]:
        (
            """Export tamper-evident decision & policy provenance summary (EN 18286 / ISO """
            """42001 / NIST SP 2400)."""
        )
        with self._lock:
            chain_valid = self.verify_chain() and self.verify_file()
            return {
                "total_events": self._total_events,
                "chain_valid": chain_valid,
                "human_overrides": self._total_overrides,
                "denials": self._total_denials,
                "approvals": self._total_approvals,
                "model_fallbacks": self._total_fallbacks,
                "silent_fallbacks": self._total_silent_fallbacks,
                "policy_hashes": sorted(self._seen_policy_hashes),
                "standards": [
                    "NIST-SI-RMF-2.0",
                    "NIST-SP-2400-101.ipd",
                    "EN-18286:2026",
                    "ISO/IEC-42001",
                    "EU-CRA-2026",
                ],
            }
