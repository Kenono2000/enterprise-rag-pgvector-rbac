"""
tests/test_delegated_identity.py
--------------------------------
Tests for provenance-grounded action authorization — staged epic Stage 1 (§D-3):
task-scoped delegated identity + JIT CapProof synthesis + fail-closed verify.

Covers:
* Successful JIT synthesis yields a valid TaskScopedIdentity + signed CapProof
* Signature tampering is rejected (fail-closed)
* Expired CapProof is rejected
* Empty/missing fields are rejected at synthesis and verify time
* Nonce single-use / replay protection
* Impact tier bounds
* DelegationError on invalid inputs
* Module stats
"""

from __future__ import annotations

import time

from app.auth.delegated_identity import (
    DEFAULT_CAP_TTL_SECONDS,
    IMPACT_TIER_RANK,
    CapProof,
    DelegatedIdentityManager,
    DelegationError,
    TaskScopedIdentity,
)


def _fresh_manager(signing_key="stage1-secret-key", ttl=DEFAULT_CAP_TTL_SECONDS):
    return DelegatedIdentityManager(
        signing_key=signing_key, default_ttl_seconds=ttl
    )


# ---------------------------------------------------------------------------
# Successful synthesis
# ---------------------------------------------------------------------------


def test_synthesize_yields_valid_task_identity_and_cap_proof():
    mgr = _fresh_manager()
    identity, proof = mgr.synthesize(
        principal_id="user-123",
        task_id="task-sdlc-1",
        task_scope="patch review for issue #42",
        allowed_tools=["search_sdlc_context", "propose_patch"],
        max_impact_tier="medium",
        email="dev@example.com",
        roles=["engineer"],
        tenant_id="tenant-a",
    )

    assert isinstance(identity, TaskScopedIdentity)
    assert isinstance(proof, CapProof)
    assert identity.sub == "user-123"
    assert identity.task_id == "task-sdlc-1"
    assert identity.task_scope == "patch review for issue #42"
    assert identity.tenant_id == "tenant-a"
    assert "search_sdlc_context" in identity.cap_proof.allowed_tools
    assert "propose_patch" in identity.cap_proof.allowed_tools
    assert proof.max_impact_tier == "medium"
    assert proof.principal_id == "user-123"
    assert proof.signature  # non-empty HMAC
    assert identity.is_valid


def test_synthesize_defaults_to_low_tier_and_default_ttl():
    mgr = _fresh_manager()
    _, proof = mgr.synthesize(
        principal_id="u", task_id="t", task_scope="s", allowed_tools=["search_sdlc_context"]
    )
    assert proof.max_impact_tier == "low"
    assert abs(proof.expires_at - proof.issued_at - DEFAULT_CAP_TTL_SECONDS) < 1.0


def test_synthesize_normalizes_roles_and_tools():
    mgr = _fresh_manager()
    identity, _ = mgr.synthesize(
        principal_id="u",
        task_id="t",
        task_scope="s",
        allowed_tools=["Propose_Patch", "search_sdlc_context", "search_sdlc_context"],
        roles=["Engineer", "engineer", "  admin  "],
    )
    assert identity.cap_proof.allowed_tools == ("Propose_Patch", "search_sdlc_context")
    assert identity.roles == ("admin", "engineer")


# ---------------------------------------------------------------------------
# Verification (happy path)
# ---------------------------------------------------------------------------


def test_verify_accepts_valid_fresh_proof():
    mgr = _fresh_manager()
    _, proof = mgr.synthesize(
        principal_id="u", task_id="t", task_scope="s",
        allowed_tools=["search_sdlc_context"], max_impact_tier="high",
    )
    ok, reason = mgr.verify(proof)
    assert ok is True
    assert reason == "CapProof verified."


def test_verify_consume_nonce_marks_single_use():
    mgr = _fresh_manager()
    _, proof = mgr.synthesize(
        principal_id="u", task_id="t", task_scope="s", allowed_tools=["search_sdlc_context"],
    )
    ok, _ = mgr.verify(proof, consume_nonce=True)
    assert ok is True
    # Same proof cannot be consumed again (replay blocked)
    ok2, reason2 = mgr.verify(proof, consume_nonce=True)
    assert ok2 is False
    assert "replay" in reason2.lower()


# ---------------------------------------------------------------------------
# Fail-closed rejection
# ---------------------------------------------------------------------------


def test_verify_rejects_tampered_signature():
    mgr = _fresh_manager()
    _, proof = mgr.synthesize(
        principal_id="u", task_id="t", task_scope="s", allowed_tools=["search_sdlc_context"],
    )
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
        signature="deadbeef-tampered",
    )
    ok, reason = mgr.verify(tampered)
    assert ok is False
    assert "signature" in reason.lower()


def test_verify_rejects_expired_proof():
    mgr = _fresh_manager(ttl=0.1)
    _, proof = mgr.synthesize(
        principal_id="u", task_id="t", task_scope="s", allowed_tools=["search_sdlc_context"],
    )
    time.sleep(0.15)
    ok, reason = mgr.verify(proof)
    assert ok is False
    assert "expired" in reason.lower()


def test_verify_rejects_empty_fields():
    mgr = _fresh_manager()
    # empty principal_id
    bad = CapProof(
        cap_proof_id="x", principal_id="", task_id="t", task_scope="s",
        allowed_tools=("a",), max_impact_tier="low", issued_at=1.0, expires_at=2.0,
        nonce="n", signature="s",
    )
    ok, reason = mgr.verify(bad)
    assert ok is False
    assert "principal_id" in reason.lower()

    # empty task_id
    bad = CapProof(
        cap_proof_id="x", principal_id="p", task_id="", task_scope="s",
        allowed_tools=("a",), max_impact_tier="low", issued_at=1.0, expires_at=2.0,
        nonce="n", signature="s",
    )
    ok, reason = mgr.verify(bad)
    assert ok is False
    assert "task_id" in reason.lower()

    # empty allowed_tools (fail-closed)
    bad = CapProof(
        cap_proof_id="x", principal_id="p", task_id="t", task_scope="s",
        allowed_tools=(), max_impact_tier="low", issued_at=1.0, expires_at=2.0,
        nonce="n", signature="s",
    )
    ok, reason = mgr.verify(bad)
    assert ok is False
    assert "allowed_tools" in reason.lower()

    # unknown tier
    bad = CapProof(
        cap_proof_id="x", principal_id="p", task_id="t", task_scope="s",
        allowed_tools=("a",), max_impact_tier="bogus", issued_at=1.0, expires_at=2.0,
        nonce="n", signature="s",
    )
    ok, reason = mgr.verify(bad)
    assert ok is False
    assert "tier" in reason.lower()


def test_verify_rejects_missing_proof():
    mgr = _fresh_manager()
    ok, reason = mgr.verify(None)
    assert ok is False
    assert "CapProof" in reason


# ---------------------------------------------------------------------------
# Synthesis validation (fail-closed before minting)
# ---------------------------------------------------------------------------


def test_synthesize_rejects_empty_principal():
    mgr = _fresh_manager()
    for bad in ("", "   ", None):
        try:
            mgr.synthesize(principal_id=bad, task_id="t", task_scope="s", allowed_tools=["a"])
        except DelegationError:
            continue
        raise AssertionError(f"expected DelegationError for principal={bad!r}")


def test_synthesize_rejects_empty_task():
    mgr = _fresh_manager()
    for bad in ("", "   ", None):
        try:
            mgr.synthesize(principal_id="p", task_id=bad, task_scope="s", allowed_tools=["a"])
        except DelegationError:
            continue
        raise AssertionError(f"expected DelegationError for task={bad!r}")


def test_synthesize_rejects_empty_tools():
    mgr = _fresh_manager()
    for bad in ([], [""], ["   "], None):
        try:
            mgr.synthesize(principal_id="p", task_id="t", task_scope="s", allowed_tools=bad)
        except DelegationError:
            continue
        raise AssertionError(f"expected DelegationError for tools={bad!r}")


def test_synthesize_rejects_unknown_tier():
    mgr = _fresh_manager()
    try:
        mgr.synthesize(
            principal_id="p", task_id="t", task_scope="s",
            allowed_tools=["a"], max_impact_tier="bogus",
        )
    except DelegationError:
        pass
    else:
        raise AssertionError("expected DelegationError for unknown tier")


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------


def test_stats_track_synthesis_and_verification():
    mgr = _fresh_manager()
    mgr.synthesize(principal_id="u", task_id="t", task_scope="s", allowed_tools=["a"])
    _, proof = mgr.synthesize(principal_id="u2", task_id="t2", task_scope="s2", allowed_tools=["b"])
    mgr.verify(proof)
    stats = mgr.stats
    assert stats["synth_count"] == 2
    assert stats["verify_count"] == 1
    assert isinstance(stats["consumed_nonces"], int)


def test_impact_tier_rank_ordered():
    ranks = IMPACT_TIER_RANK
    assert ranks["low"] < ranks["medium"] < ranks["high"] < ranks["critical"]
