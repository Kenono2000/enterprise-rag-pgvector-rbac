"""
tests/test_agent_guard.py
-------------------------
Tests for AgentGuard middleware — provenance-grounded action authorization
Stage 2 (§D-3).

Covers:
* Non-delegated tools allowed without CapProof
* Delegated tools denied without CapProof (fail-closed)
* Delegated tools allowed with valid CapProof
* Tampered CapProof rejected
* Expired CapProof rejected
* CapProof not authorizing the tool rejected
* CapProof below required impact tier rejected
* Nonce single-use / replay protection
* ContextVar bind/get for in-process call chains
* Stats reporting
* Default delegated tools pre-registered
"""

from __future__ import annotations

import time

from quality_gate.access_control import ApprovalToken

from app.auth.agent_guard import AgentGuard, agent_guard, mcp_cap_proof_ctx
from app.auth.delegated_identity import (
    CapProof,
    DelegatedIdentityManager,
)


def _fresh_manager(signing_key="guard-secret-key"):
    return DelegatedIdentityManager(signing_key=signing_key)


def _fresh_guard(signing_key="guard-secret-key"):
    mgr = _fresh_manager(signing_key)
    guard = AgentGuard(identity_manager=mgr)
    # Register the default delegated tools (mirrors module-level agent_guard)
    for tool, tier in (
        ("propose_patch", "medium"),
        ("run_sdlc_crew", "high"),
        ("memory_store_fact", "medium"),
        ("memory_cleanup", "high"),
        ("memory_store_summary", "medium"),
        ("workspace_write", "medium"),
        ("git_commit", "high"),
        ("pytest_exec", "medium"),
    ):
        guard.register_delegated_tool(tool, tier)
    return guard


def _make_proof(
    mgr,
    tool_names=("propose_patch",),
    tier="medium",
    principal="user-1",
    task="task-1",
    ttl=300.0,
):
    _, proof = mgr.synthesize(
        principal_id=principal,
        task_id=task,
        task_scope="test task",
        allowed_tools=list(tool_names),
        max_impact_tier=tier,
        ttl_seconds=ttl,
    )
    return _, proof


# ---------------------------------------------------------------------------
# Registration / defaults
# ---------------------------------------------------------------------------


def test_default_delegated_tools_registered():
    """Default AgentGuard has the expected delegated tools pre-registered."""
    assert agent_guard.is_delegated_tool("propose_patch")
    assert agent_guard.is_delegated_tool("run_sdlc_crew")
    assert agent_guard.is_delegated_tool("memory_store_fact")
    assert agent_guard.is_delegated_tool("memory_cleanup")
    assert agent_guard.is_delegated_tool("memory_store_summary")
    assert agent_guard.is_delegated_tool("workspace_write")
    assert agent_guard.is_delegated_tool("git_commit")
    assert agent_guard.is_delegated_tool("pytest_exec")


def test_non_delegated_tool_allowed_without_proof():
    """Tools not registered as delegated are allowed without a CapProof."""
    guard = _fresh_guard()
    allowed, err = guard.enforce("search_sdlc_context", None)
    assert allowed is True
    assert err is None


# ---------------------------------------------------------------------------
# Fail-closed: no CapProof
# ---------------------------------------------------------------------------


def test_delegated_tool_denied_without_proof():
    """Delegated tool with no CapProof is denied (fail-closed)."""
    guard = _fresh_guard()
    allowed, err = guard.enforce("propose_patch", None)
    assert allowed is False
    assert "CapProof" in err
    assert "insufficient" in err


def test_delegated_tool_denied_with_empty_proof():
    """Delegated tool with empty CapProof is denied."""
    guard = _fresh_guard()
    allowed, err = guard.enforce("propose_patch", "")
    assert allowed is False
    allowed, err = guard.enforce("propose_patch", "not-json")
    assert allowed is False


# ---------------------------------------------------------------------------
# Happy path: valid CapProof
# ---------------------------------------------------------------------------


def test_valid_cap_proof_allows_delegated_tool():
    """Valid CapProof authorizes the delegated tool."""
    guard = _fresh_guard()
    _, proof = _make_proof(guard._manager, tool_names=("propose_patch",), tier="medium")
    allowed, err = guard.enforce("propose_patch", proof)
    assert allowed is True
    assert err is None


def test_valid_cap_proof_as_json_string():
    """CapProof passed as a JSON string is deserialized and verified."""
    guard = _fresh_guard()
    _, proof = _fresh_manager().synthesize(
        principal_id="u", task_id="t", task_scope="s",
        allowed_tools=["propose_patch"], max_impact_tier="medium",
    )
    import json
    from dataclasses import asdict
    json_str = json.dumps(asdict(proof))
    allowed, err = guard.enforce("propose_patch", json_str)
    assert allowed is True
    assert err is None


def test_cap_proof_authorizes_multiple_tools():
    """One CapProof can authorize multiple tools (all low-tier, no HITL needed)."""
    guard = _fresh_guard()
    _, proof = _fresh_manager().synthesize(
        principal_id="u", task_id="t", task_scope="s",
        allowed_tools=["propose_patch", "memory_store_fact"], max_impact_tier="medium",
    )
    allowed1, _ = guard.enforce("propose_patch", proof)
    allowed2, _ = guard.enforce("memory_store_fact", proof)
    assert allowed1 is True
    assert allowed2 is True


# ---------------------------------------------------------------------------
# Rejection reasons
# ---------------------------------------------------------------------------


def test_cap_proof_not_authorizing_tool_rejected():
    """CapProof that doesn't list the tool is rejected."""
    guard = _fresh_guard()
    _, proof = _fresh_manager().synthesize(
        principal_id="u", task_id="t", task_scope="s",
        allowed_tools=["search_sdlc_context"], max_impact_tier="medium",
    )
    allowed, err = guard.enforce("propose_patch", proof)
    assert allowed is False
    assert "does not authorize" in err


def test_cap_proof_below_required_tier_rejected():
    """CapProof below the tool's required impact tier is rejected."""
    guard = _fresh_guard()
    # propose_patch requires "medium"; proof with "low" tier should fail
    _, proof = _fresh_manager().synthesize(
        principal_id="u", task_id="t", task_scope="s",
        allowed_tools=["propose_patch"], max_impact_tier="low",
    )
    allowed, err = guard.enforce("propose_patch", proof)
    assert allowed is False
    assert "below required" in err or "tier" in err.lower()


def test_cap_proof_at_or_above_tier_allowed():
    """CapProof at or above the required tier is allowed."""
    guard = _fresh_guard()
    # propose_patch requires "medium"; proof with "high" tier passes
    _, proof = _fresh_manager().synthesize(
        principal_id="u", task_id="t", task_scope="s",
        allowed_tools=["propose_patch"], max_impact_tier="high",
    )
    allowed, err = guard.enforce("propose_patch", proof)
    assert allowed is True
    assert err is None


def test_tampered_cap_proof_rejected():
    """Tampered CapProof signature is rejected."""
    guard = _fresh_guard()
    _, proof = _make_proof(guard._manager, tool_names=("propose_patch",))
    tampered = CapProof(
        cap_proof_id=proof.cap_proof_id,
        principal_id=proof.principal_id,
        task_id=proof.task_id,
        task_scope=proof.task_scope,
        allowed_tools=proof.allowed_tools,
        max_impact_tier=proof.max_impact_tier,
        issued_at=proof.issued_at,
        expires_at=proof.expires_at,
        nonce=proof.nonce,
        signature="tampered-signature",
    )
    allowed, err = guard.enforce("propose_patch", tampered)
    assert allowed is False
    assert "signature" in err.lower()


def test_expired_cap_proof_rejected():
    """Expired CapProof is rejected."""
    guard = _fresh_guard()
    _, proof = _fresh_manager().synthesize(
        principal_id="u", task_id="t", task_scope="s",
        allowed_tools=["propose_patch"], ttl_seconds=0.1,
    )
    time.sleep(0.15)
    allowed, err = guard.enforce("propose_patch", proof)
    assert allowed is False
    assert "expired" in err.lower()


# ---------------------------------------------------------------------------
# Nonce replay protection
# ---------------------------------------------------------------------------


def test_nonce_replay_blocked():
    """Same CapProof nonce cannot be consumed twice."""
    guard = _fresh_guard()
    _, proof = _make_proof(guard._manager, tool_names=("propose_patch",))
    allowed1, _ = guard.enforce("propose_patch", proof, consume_nonce=True)
    assert allowed1 is True
    allowed2, err2 = guard.enforce("propose_patch", proof, consume_nonce=True)
    assert allowed2 is False
    assert "replay" in err2.lower()


# ---------------------------------------------------------------------------
# ContextVar bind/get
# ---------------------------------------------------------------------------


def test_bind_and_get_cap_proof_context():
    """CapProof can be bound to and retrieved from the context."""
    guard = _fresh_guard()
    _, proof = _make_proof(guard._manager, tool_names=("propose_patch",))
    token = guard.bind_cap_proof(proof)
    try:
        retrieved = guard.get_bound_cap_proof()
        assert retrieved is not None
        assert retrieved.cap_proof_id == proof.cap_proof_id
        allowed, err = guard.enforce_from_context("propose_patch")
        assert allowed is True
        assert err is None
    finally:
        mcp_cap_proof_ctx.reset(token)
    assert guard.get_bound_cap_proof() is None


# ---------------------------------------------------------------------------
# Stage 3: HITL gating for high/critical-impact delegated actions
# ---------------------------------------------------------------------------


def test_high_tier_tool_denied_without_hitl():
    """High-tier delegated tool denied without HITL approval token."""
    guard = _fresh_guard()
    _, proof = _make_proof(
        guard._manager, tool_names=("run_sdlc_crew",), tier="high"
    )
    allowed, err = guard.enforce("run_sdlc_crew", proof)
    assert allowed is False
    assert "HITL" in err or "hitl" in err.lower()


def test_high_tier_tool_allowed_with_valid_hitl():
    """High-tier delegated tool allowed with valid HITL approval token."""
    guard = _fresh_guard()
    _, proof = _make_proof(
        guard._manager, tool_names=("run_sdlc_crew",), tier="high"
    )
    # Build an ApprovalToken bound to this CapProof
    from quality_gate.access_control import RolePolicy

    args_sha = RolePolicy.hash_args(proof.cap_proof_id)
    token = ApprovalToken(
        principal_id=proof.principal_id,
        args_sha256=args_sha,
        approvers=("human-approver",),
        issued_at=time.time(),
        expires_at=time.time() + 300,
        nonce="hitl-nonce-001",
    )
    signed = RolePolicy.sign_approval(token, guard._manager._signing_key)

    allowed, err = guard.enforce("run_sdlc_crew", proof, approval_token=signed)
    assert allowed is True
    assert err is None
    assert guard.stats["hitl_approval_count"] == 1


def test_hitl_approval_wrong_args_sha_rejected():
    """HITL approval with mismatched args_sha256 is rejected."""
    guard = _fresh_guard()
    _, proof = _make_proof(
        guard._manager, tool_names=("run_sdlc_crew",), tier="high"
    )
    from quality_gate.access_control import RolePolicy

    token = ApprovalToken(
        principal_id=proof.principal_id,
        args_sha256="wrong-sha256",
        approvers=("human-approver",),
        issued_at=time.time(),
        expires_at=time.time() + 300,
        nonce="hitl-nonce-002",
    )
    signed = RolePolicy.sign_approval(token, guard._manager._signing_key)

    allowed, err = guard.enforce("run_sdlc_crew", proof, approval_token=signed)
    assert allowed is False
    assert "sha256" in err.lower() or "bind" in err.lower()


def test_hitl_approval_wrong_principal_rejected():
    """HITL approval with mismatched principal_id is rejected."""
    guard = _fresh_guard()
    _, proof = _make_proof(
        guard._manager, tool_names=("run_sdlc_crew",), tier="high"
    )
    from quality_gate.access_control import RolePolicy

    token = ApprovalToken(
        principal_id="wrong-principal",
        args_sha256=proof.cap_proof_id,
        approvers=("human-approver",),
        issued_at=time.time(),
        expires_at=time.time() + 300,
        nonce="hitl-nonce-003",
    )
    signed = RolePolicy.sign_approval(token, guard._manager._signing_key)

    allowed, err = guard.enforce("run_sdlc_crew", proof, approval_token=signed)
    assert allowed is False


def test_hitl_approval_nonce_replay_blocked():
    """HITL approval nonce cannot be reused."""
    guard = _fresh_guard()
    _, proof = _make_proof(
        guard._manager, tool_names=("run_sdlc_crew",), tier="high"
    )
    from quality_gate.access_control import RolePolicy

    args_sha = RolePolicy.hash_args(proof.cap_proof_id)
    token = ApprovalToken(
        principal_id=proof.principal_id,
        args_sha256=args_sha,
        approvers=("human-approver",),
        issued_at=time.time(),
        expires_at=time.time() + 300,
        nonce="hitl-nonce-replay",
    )
    signed = RolePolicy.sign_approval(token, guard._manager._signing_key)

    # First use succeeds
    allowed1, _ = guard.enforce("run_sdlc_crew", proof, approval_token=signed)
    assert allowed1 is True

    # Second use with same nonce is blocked
    allowed2, err2 = guard.enforce("run_sdlc_crew", proof, approval_token=signed)
    assert allowed2 is False
    assert "nonce" in err2.lower() or "replay" in err2.lower()


def test_low_tier_tool_not_hitl():
    """Low-tier delegated tool does NOT require HITL approval."""
    guard = _fresh_guard()
    _, proof = _make_proof(
        guard._manager, tool_names=("propose_patch",), tier="medium"
    )
    allowed, err = guard.enforce("propose_patch", proof)
    assert allowed is True
    assert err is None


def test_hitl_required_flag():
    """hitl_required() correctly reports which tools need HITL."""
    guard = _fresh_guard()
    assert guard.hitl_required("run_sdlc_crew") is True   # high tier
    assert guard.hitl_required("git_commit") is True       # high tier
    assert guard.hitl_required("propose_patch") is False   # medium tier
    assert guard.hitl_required("memory_store_fact") is False  # medium tier
    assert guard.hitl_required("search_sdlc_context") is False  # not delegated


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------


def test_stats_reporting():
    """Stats track enforcement count and rejections."""
    guard = _fresh_guard()
    # Non-delegated tool (no enforcement counted as delegated)
    guard.enforce("search_sdlc_context", None)
    # Valid delegated call
    _, proof = _make_proof(guard._manager, tool_names=("propose_patch",))
    guard.enforce("propose_patch", proof)
    # Rejected delegated call
    guard.enforce("propose_patch", None)
    stats = guard.stats
    assert stats["enforcement_count"] == 3
    assert stats["rejection_count"] == 1
    assert stats["delegated_tools"] >= 7
