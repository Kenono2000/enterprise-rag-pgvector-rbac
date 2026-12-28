"""
app/auth/agent_guard.py
-----------------------
AgentGuard middleware — provenance-grounded action authorization Stage 2 (§D-3).

Enforces CapProof-based delegated authority on MCP/SDLC tool boundaries, so that
standing bearer auth (UserIdentity from a verified Google JWT) is *insufficient* on
its own for autonomous agent actions. Every delegated tool invocation must present a
valid, non-expired, non-replayed CapProof (minted JIT by DelegatedIdentityManager in
Stage 1) that authorizes the specific tool at the required impact tier.

Design
------
* ``AgentGuard`` wraps a ``DelegatedIdentityManager`` and exposes ``enforce()``.
* Tools are registered as "delegated" (requiring CapProof) with a required impact
  tier via ``register_delegated_tool()``. Default registrations cover the
  autonomous agent actions: propose_patch, run_sdlc_crew, memory_store_fact,
  memory_cleanup, memory_store_summary.
* ``enforce()`` is fail-closed: a delegated tool with no CapProof, a tampered or
  expired CapProof, a CapProof that doesn't authorize the tool, or a CapProof below
  the required impact tier is rejected.
* A module-level ``agent_guard`` singleton is pre-configured with the default
  delegated tools and the default signing key from ``AGENT_GUARD_SIGNING_KEY`` (or
  a generated dev key). Production must set ``AGENT_GUARD_SIGNING_KEY``.

All primitives are deterministic and dependency-free (stdlib HMAC + time), safe to
unit-test and run in CI.

Stages of the provenance-grounded action authorization epic
(see docs/MASTER_BACKLOG.md §D-3):
  Stage 1 (app/auth/delegated_identity.py): Core TaskScopedIdentity +
  CapProof + JIT synthesis + verify. DONE.
  Stage 2 (this file): AgentGuard middleware enforcing CapProof on MCP/SDLC
  tool boundaries.
  Stage 3: HITL approval gating for high-impact delegated actions
  (ApprovalToken).
  Stage 4: Audit logging of delegated authority grants/revocations.
  Stage 5: End-to-end tests + SDLC agent integration.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
from contextvars import ContextVar
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from quality_gate.access_control import ApprovalToken, RolePolicy
from quality_gate.audit import AuditLogger

from app.auth.delegated_identity import (
    IMPACT_TIER_RANK,
    CapProof,
    DelegatedIdentityManager,
    DelegationError,
)

logger = logging.getLogger(__name__)

# Default signing key for dev/test. Production MUST set AGENT_GUARD_SIGNING_KEY.
_DEFAULT_DEV_SIGNING_KEY = hashlib.sha256(
    b"agent-guard-dev-signing-key-do-not-use-in-production"
).hexdigest()


def _load_signing_key() -> str:
    key = os.getenv("AGENT_GUARD_SIGNING_KEY")
    if key:
        return key
    # Dev fallback: deterministic but clearly not for production.
    logger.warning(
        "AgentGuard: AGENT_GUARD_SIGNING_KEY not set; using deterministic dev key. "
        "Set AGENT_GUARD_SIGNING_KEY in production."
    )
    return _DEFAULT_DEV_SIGNING_KEY


# ContextVar holding the CapProof in force for the current MCP/tool call, if any.
# Mirrors mcp_roles_ctx in app/mcp/gateway.py.
mcp_cap_proof_ctx: ContextVar[Optional[CapProof]] = ContextVar(
    "mcp_cap_proof_ctx", default=None
)


def _serialize_cap_proof(proof: CapProof) -> str:
    """Serialize a CapProof to a JSON string for transport across tool boundaries."""
    return json.dumps(asdict(proof), separators=(",", ":"))


def _deserialize_cap_proof(raw: Any) -> Optional[CapProof]:
    """Deserialize a CapProof from a JSON string, dict, or CapProof object.

    Returns None if the input is absent or unparseable (fail-closed: callers must
    treat None as "no CapProof presented").
    """
    if raw is None:
        return None
    if isinstance(raw, CapProof):
        return raw
    if isinstance(raw, dict):
        data = raw
    elif isinstance(raw, str):
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            logger.debug("AgentGuard: cap_proof is not valid JSON.")
            return None
    else:
        logger.debug("AgentGuard: cap_proof has unsupported type %s.", type(raw).__name__)
        return None
    try:
        return CapProof(**data)
    except (TypeError, ValueError) as exc:
        logger.debug("AgentGuard: cap_proof failed to reconstruct: %s.", exc)
        return None


class AgentGuard:
    """
    Enforces CapProof-based delegated authority on tool invocations.

    Parameters
    ----------
    identity_manager:
        The ``DelegatedIdentityManager`` used to verify CapProofs.
    delegated_tools:
        Mapping of tool name -> required impact tier for tools that require
        delegated CapProof authority. Tools not present here are not subject to
        CapProof enforcement (they still go through normal RBAC).
    """

    def __init__(
        self,
        identity_manager: DelegatedIdentityManager,
        delegated_tools: Optional[Dict[str, str]] = None,
        hitl_required_tiers: Optional[set[str]] = None,
        audit_logger: Optional[AuditLogger] = None,
        audit_log_path: Optional[str] = None,
    ) -> None:
        self._manager = identity_manager
        self._delegated_tools: Dict[str, str] = dict(delegated_tools or {})
        # Tiers that require HITL approval before the delegated action executes.
        self._hitl_required_tiers: set[str] = set(hitl_required_tiers or {"high", "critical"})
        # Pending HITL approvals: cap_proof_id -> ApprovalToken (awaiting human sign-off)
        self._hitl_pending: Dict[str, ApprovalToken] = {}
        # Audit logger for delegated authority events (grants, revocations, HITL decisions)
        self._audit_logger = audit_logger or AuditLogger(
            log_path=Path(audit_log_path) if audit_log_path else None,
            max_memory_events=1000,
        )
        self._enforcement_count = 0
        self._rejection_count = 0
        self._hitl_approval_count = 0
        self._hitl_denial_count = 0

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register_delegated_tool(self, tool_name: str, required_tier: str = "low") -> None:
        """Mark a tool as requiring delegated CapProof authority.

        ``required_tier`` is the minimum impact tier the CapProof must carry
        (``low`` < ``medium`` < ``high`` < ``critical``).
        """
        tier = (required_tier or "low").strip().lower()
        if tier not in IMPACT_TIER_RANK:
            raise ValueError(f"Unknown impact tier: {required_tier!r}")
        self._delegated_tools[tool_name] = tier
        logger.debug(
            "AgentGuard: registered delegated tool %r requiring tier %s.",
            tool_name, tier,
        )

    def is_delegated_tool(self, tool_name: str) -> bool:
        """Return True if the tool requires CapProof authority."""
        return tool_name in self._delegated_tools

    # ------------------------------------------------------------------
    # Enforcement
    # ------------------------------------------------------------------

    def enforce(
        self,
        tool_name: str,
        cap_proof: Optional[Any] = None,
        *,
        consume_nonce: bool = False,
        approval_token: Optional["ApprovalToken"] = None,
    ) -> Tuple[bool, Optional[str]]:
        """
        Enforce delegated authority for a tool invocation.

        Returns ``(allowed, error_message)``. ``error_message`` is None when
        allowed. Fail-closed: any problem denies the call.

        Parameters
        ----------
        tool_name:
            The name of the tool being invoked.
        cap_proof:
            The CapProof (CapProof object, dict, or JSON string). None means no
            proof was presented.
        consume_nonce:
            If True, the CapProof's nonce is marked as consumed after successful
            verification, providing single-use replay protection. Replaying the
            same CapProof afterwards is denied.
        approval_token:
            Optional HITL approval token (``ApprovalToken``) required when the
            tool's configured impact tier is in ``hitl_required_tiers``. Without
            a valid, unexpired, single-use approval token, high/critical-tier
            delegated actions are denied.

        Steps:
        1. If the tool is not a registered delegated tool, allow (CapProof not
           required for this tool — normal RBAC still applies elsewhere).
        2. Deserialize the CapProof; None or unparseable => deny.
        3. Verify the CapProof via the DelegatedIdentityManager (signature, expiry,
           nonce replay) => deny on failure.
        4. Check the tool is in the CapProof's allowed_tools => deny if absent.
        5. Check the CapProof's tier meets the tool's required tier => deny if below.
        6. If the tool's tier requires HITL approval, verify the approval token
           (must be valid, unexpired, single-use, and bound to this CapProof)
           => deny if missing or invalid.
        """
        self._enforcement_count += 1

        required_tier = self._delegated_tools.get(tool_name)
        if required_tier is None:
            # Not a delegated tool; CapProof not required.
            return True, None

        proof = _deserialize_cap_proof(cap_proof)
        if proof is None:
            self._rejection_count += 1
            return (
                False,
                f"AgentGuard: delegated tool '{tool_name}' requires a CapProof "
                "(standing bearer token is insufficient for autonomous agent actions).",
            )

        ok, reason = self._manager.verify(
            proof, require_nonce_unused=True, consume_nonce=consume_nonce
        )
        if not ok:
            self._rejection_count += 1
            return False, f"AgentGuard: {reason}"

        # Tool must be in the CapProof's authorized tool set.
        if tool_name not in proof.allowed_tools:
            self._rejection_count += 1
            return (
                False,
                f"AgentGuard: CapProof does not authorize tool '{tool_name}'. "
                f"Authorized tools: {', '.join(proof.allowed_tools) or 'none'}.",
            )

        # CapProof tier must meet or exceed the tool's required tier.
        proof_rank = IMPACT_TIER_RANK.get(proof.max_impact_tier, 0)
        required_rank = IMPACT_TIER_RANK.get(required_tier, 0)
        if proof_rank < required_rank:
            self._rejection_count += 1
            return (
                False,
                f"AgentGuard: CapProof tier '{proof.max_impact_tier}' below required "
                f"tier '{required_tier}' for tool '{tool_name}'.",
            )

        # --- Stage 3 (§D-3): HITL gating for high/critical-impact actions ---
        if required_tier in self._hitl_required_tiers:
            if approval_token is None:
                self._rejection_count += 1
                self._audit(
                    event_type="delegated_authority",
                    actor=proof.principal_id,
                    resource=tool_name,
                    action="request_hitl",
                    outcome="denied",
                    details={
                        "reason": "hitl_approval_required",
                        "required_tier": required_tier,
                        "cap_proof_id": proof.cap_proof_id,
                    },
                )
                return (
                    False,
                    f"AgentGuard: tool '{tool_name}' requires HITL approval "
                    f"(tier {required_tier}). Present a valid ApprovalToken.",
                )
            # Verify the HITL approval token against this CapProof.
            ok, reason = self._verify_hitl_approval(approval_token, proof, required_tier)
            if not ok:
                self._rejection_count += 1
                self._hitl_denial_count += 1
                self._audit(
                    event_type="delegated_authority",
                    actor=proof.principal_id,
                    resource=tool_name,
                    action="hitl_approval",
                    outcome="denied",
                    details={
                        "reason": reason,
                        "required_tier": required_tier,
                        "cap_proof_id": proof.cap_proof_id,
                    },
                )
                return False, f"AgentGuard: {reason}"
            self._hitl_approval_count += 1
            self._audit(
                event_type="delegated_authority",
                actor=proof.principal_id,
                resource=tool_name,
                action="hitl_approval",
                outcome="approved",
                details={
                    "required_tier": required_tier,
                    "cap_proof_id": proof.cap_proof_id,
                },
            )

        logger.debug(
            "AgentGuard: allowed delegated call tool=%s principal=%s task=%s tier=%s",
            tool_name, proof.principal_id, proof.task_id, proof.max_impact_tier,
        )
        return True, None

    # ------------------------------------------------------------------
    # Stage 3: HITL gating for high/critical-impact delegated actions
    # ------------------------------------------------------------------

    def hitl_required(self, tool_name: str) -> bool:
        """Return True if the delegated tool requires HITL approval."""
        tier = self._delegated_tools.get(tool_name)
        return tier is not None and tier in self._hitl_required_tiers

    def approve_delegated_action(
        self,
        approval_token: ApprovalToken,
        tool_name: str,
        cap_proof: Optional[Any] = None,
    ) -> Tuple[bool, Optional[str]]:
        """
        Submit a HITL approval token for a high/critical-impact delegated action.

        Verifies the ApprovalToken (HMAC signature, TTL, principal, nonce replay)
        against the CapProof. On success, records the approval in the pending set
        so that a subsequent ``enforce()`` call with the same CapProof will pass
        the HITL gate.

        Returns ``(approved, reason)``.
        """
        proof = _deserialize_cap_proof(cap_proof)
        if proof is None:
            self._hitl_denial_count += 1
            return False, "AgentGuard: no valid CapProof to approve."

        ok, reason = self._verify_hitl_approval(
            approval_token, proof, self._delegated_tools.get(tool_name, "low")
        )
        if not ok:
            self._hitl_denial_count += 1
            self._audit(
                event_type="delegated_authority",
                actor=proof.principal_id,
                resource=tool_name,
                action="hitl_approval",
                outcome="denied",
                details={
                    "reason": reason,
                    "cap_proof_id": proof.cap_proof_id,
                },
            )
            return False, f"AgentGuard: {reason}"

        # Mark this CapProof as HITL-approved (pending consumption by enforce()).
        self._hitl_pending[proof.cap_proof_id] = approval_token
        self._hitl_approval_count += 1
        self._audit(
            event_type="delegated_authority",
            actor=proof.principal_id,
            resource=tool_name,
            action="hitl_approval",
            outcome="approved",
            details={
                "cap_proof_id": proof.cap_proof_id,
                "required_tier": self._delegated_tools.get(tool_name),
            },
        )
        return True, "HITL approval recorded."

    def _verify_hitl_approval(
        self,
        approval_token: ApprovalToken,
        proof: CapProof,
        required_tier: str,
    ) -> Tuple[bool, str]:
        """Verify a HITL ApprovalToken against a CapProof.

        Checks: signature, TTL, principal matches CapProof principal, nonce
        single-use, args_sha256 binds to the CapProof ID.
        """
        if approval_token is None:
            return False, "Missing HITL approval token."

        # The args_sha256 must bind to the CapProof ID (proves the approval is
        # for this specific delegated action).
        expected_args_sha = RolePolicy.hash_args(proof.cap_proof_id)
        if not approval_token.args_sha256 or not hmac.compare_digest(
            approval_token.args_sha256, expected_args_sha
        ):
            return False, "Approval args_sha256 does not bind to this CapProof."

        # Principal must match the CapProof delegator.
        if not hmac.compare_digest(
            (approval_token.principal_id or "").strip().lower(),
            proof.principal_id.strip().lower(),
        ):
            return False, "Approval principal_id does not match CapProof principal."

        # Verify via RolePolicy (HMAC, TTL, nonce replay, self-approval ban).
        ok, reason = RolePolicy.verify_approval(
            approval_token,
            expected_args_sha256=expected_args_sha,
            expected_principal_id=proof.principal_id,
            signing_key=self._manager._signing_key,
            consumed_nonces=self._manager._nonce_store,
        )
        if not ok:
            return False, reason

        # Verify the CapProof itself is still valid.
        ok, reason = self._manager.verify(proof)
        if not ok:
            return False, f"CapProof invalid: {reason}"

        return True, "HITL approval verified."

    def _audit(
        self,
        *,
        event_type: str,
        actor: str,
        resource: str,
        action: str,
        outcome: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Record a delegated-authority audit event."""
        try:
            self._audit_logger.record(
                event_type=event_type,
                actor=actor,
                resource=resource,
                action=action,
                outcome=outcome,
                details=details or {},
                principal_id=actor,
                args_sha256=(details or {}).get("cap_proof_id", ""),
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("AgentGuard: audit logging failed: %s", exc)

    # ------------------------------------------------------------------
    # ContextVar helpers (for in-process call chains)
    # ------------------------------------------------------------------

    def bind_cap_proof(self, cap_proof: Optional[CapProof]) -> Any:
        """Bind a CapProof to the current context (returns a reset token).

        Intended for in-process call chains where the CapProof is resolved once
        (e.g. from an MCP request parameter) and then consumed by nested tool
        calls without re-passing it. Use with a try/finally to reset.
        """
        token = mcp_cap_proof_ctx.set(cap_proof)
        logger.debug(
            "AgentGuard: bound CapProof %s to context.",
            cap_proof.cap_proof_id if cap_proof else None,
        )
        return token

    def get_bound_cap_proof(self) -> Optional[CapProof]:
        """Return the CapProof bound to the current context, if any."""
        return mcp_cap_proof_ctx.get()

    def enforce_from_context(
        self,
        tool_name: str,
        *,
        consume_nonce: bool = False,
    ) -> Tuple[bool, Optional[str]]:
        """Enforce using the CapProof bound to the current context (if any)."""
        return self.enforce(
            tool_name, self.get_bound_cap_proof(), consume_nonce=consume_nonce
        )

    # ------------------------------------------------------------------
    # Observability
    # ------------------------------------------------------------------

    @property
    def stats(self) -> Dict[str, int]:
        return {
            "enforcement_count": self._enforcement_count,
            "rejection_count": self._rejection_count,
            "hitl_approval_count": self._hitl_approval_count,
            "hitl_denial_count": self._hitl_denial_count,
            "hitl_pending": len(self._hitl_pending),
            "delegated_tools": len(self._delegated_tools),
        }


# ---------------------------------------------------------------------------
# Module-level singleton (pre-configured with default delegated tools)
# ---------------------------------------------------------------------------

_default_manager = DelegatedIdentityManager(signing_key=_load_signing_key())

# Default delegated tools: autonomous agent actions that require CapProof.
# Tiers reflect the action's blast radius (see agent/policy_governance.py
# classify_autonomy_risk / HIGH_RISK_PREFIXES). MCP gateway tools:
agent_guard = AgentGuard(
    identity_manager=_default_manager,
    delegated_tools={
        "propose_patch": "medium",        # workspace write - modifies code
        "run_sdlc_crew": "high",           # autonomous agent execution
        "memory_store_fact": "medium",     # memory mutation
        "memory_cleanup": "high",          # destructive memory deletion
        "memory_store_summary": "medium",  # memory write
        # SDLC agent workflow tool names (internal agent boundaries):
        "workspace_write": "medium",       # apply_patches - workspace write
        "git_commit": "high",              # finalize - destructive git commit
        "pytest_exec": "medium",           # run_tests - test execution
    },
)


__all__ = [
    "AgentGuard",
    "CapProof",
    "DelegationError",
    "IMPACT_TIER_RANK",
    "agent_guard",
    "mcp_cap_proof_ctx",
    "_deserialize_cap_proof",
    "_serialize_cap_proof",
]
