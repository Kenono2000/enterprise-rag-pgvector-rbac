"""
tests/test_memory_supersession.py
---------------------------------
Tests for memory consolidation with auditable supersession (§D-5).

Covers:
* Fact storage and retrieval
* Supersession marks old version and links to new
* Supersession chain is tamper-evident (HMAC signatures)
* get_current returns the latest non-superseded version
* is_current correctly identifies current vs superseded facts
* verify_chain validates the full chain
* Receipt verification
"""

from __future__ import annotations

from app.memory.supersession import (
    MemorySupersessionLog,
    SupersessionReceipt,
)


def _fresh_log(signing_key="supersession-secret"):
    return MemorySupersessionLog(signing_key=signing_key)


def _make_fact(
    log,
    key="fact-key",
    value="value-v1",
    source="agent",
    roles=("engineer",),
):
    return log.store_fact(
        key=key,
        value=value,
        source=source,
        allowed_roles=roles,
        actor="actor-1",
    )


# ---------------------------------------------------------------------------
# Fact storage
# ---------------------------------------------------------------------------


def test_store_fact_creates_version():
    log = _fresh_log()
    fact = _make_fact(log)
    assert fact.fact_id is not None
    assert fact.key == "fact-key"
    assert fact.value == "value-v1"
    assert fact.signature  # signed
    assert fact.superseded_by is None


def test_get_current_returns_latest():
    log = _fresh_log()
    _make_fact(log, value="v1")
    f2 = _make_fact(log, value="v2")
    current = log.get_current("fact-key")
    assert current is not None
    assert current.fact_id == f2.fact_id
    assert current.value == "v2"


def test_is_current_true_for_latest():
    log = _fresh_log()
    f1 = _make_fact(log, value="v1")
    f2 = _make_fact(log, value="v2")
    assert log.is_current(f2.fact_id) is True
    assert log.is_current(f1.fact_id) is True  # f1 not superseded yet


# ---------------------------------------------------------------------------
# Supersession
# ---------------------------------------------------------------------------


def test_supersede_fact_marks_previous():
    log = _fresh_log()
    f1 = _make_fact(log, value="v1")
    f2 = log.store_fact(
        key="fact-key",
        value="v2",
        source="agent",
        allowed_roles=("engineer",),
        actor="actor-2",
    )
    receipt = log.supersede_fact(
        previous_fact_id=f1.fact_id,
        new_fact=f2,
        reason="Corrected factual error",
        actor="actor-2",
    )
    assert receipt.receipt_id is not None
    assert receipt.previous_fact_id == f1.fact_id
    assert receipt.new_fact_id == f2.fact_id
    assert receipt.reason == "Corrected factual error"
    assert receipt.actor == "actor-2"
    assert receipt.signature  # signed


def test_supersede_marks_old_as_superseded():
    log = _fresh_log()
    f1 = _make_fact(log, value="v1")
    f2 = log.store_fact(
        key="fact-key",
        value="v2",
        source="agent",
        allowed_roles=("engineer",),
        actor="actor-2",
    )
    log.supersede_fact(
        previous_fact_id=f1.fact_id,
        new_fact=f2,
        reason="update",
        actor="actor-2",
    )
    # After supersession, f1 is no longer current
    assert log.is_current(f1.fact_id) is False
    assert log.is_current(f2.fact_id) is True


def test_get_current_after_supersession():
    log = _fresh_log()
    f1 = _make_fact(log, value="v1")
    f2 = log.store_fact(
        key="fact-key",
        value="v2",
        source="agent",
        allowed_roles=("engineer",),
        actor="actor-2",
    )
    log.supersede_fact(
        previous_fact_id=f1.fact_id,
        new_fact=f2,
        reason="update",
        actor="actor-2",
    )
    current = log.get_current("fact-key")
    assert current.fact_id == f2.fact_id
    assert current.value == "v2"


def test_get_supersession_chain():
    log = _fresh_log()
    f1 = _make_fact(log, value="v1")
    f2 = log.store_fact(
        key="fact-key",
        value="v2",
        source="agent",
        allowed_roles=("engineer",),
        actor="actor-2",
    )
    r1 = log.supersede_fact(
        previous_fact_id=f1.fact_id,
        new_fact=f2,
        reason="first update",
        actor="actor-2",
    )
    f3 = log.store_fact(
        key="fact-key",
        value="v3",
        source="agent",
        allowed_roles=("engineer",),
        actor="actor-3",
    )
    r2 = log.supersede_fact(
        previous_fact_id=f2.fact_id,
        new_fact=f3,
        reason="second update",
        actor="actor-3",
    )
    chain = log.get_supersession_chain("fact-key")
    assert len(chain) == 2
    assert chain[0].receipt_id == r1.receipt_id
    assert chain[1].receipt_id == r2.receipt_id


# ---------------------------------------------------------------------------
# Tamper evidence
# ---------------------------------------------------------------------------


def test_receipt_signature_tamper_detection():
    log = _fresh_log()
    f1 = _make_fact(log, value="v1")
    f2 = log.store_fact(
        key="fact-key",
        value="v2",
        source="agent",
        allowed_roles=("engineer",),
        actor="actor-2",
    )
    receipt = log.supersede_fact(
        previous_fact_id=f1.fact_id,
        new_fact=f2,
        reason="update",
        actor="actor-2",
    )
    assert log.verify_receipt(receipt) is True

    # Tamper with the receipt
    tampered = SupersessionReceipt(
        receipt_id=receipt.receipt_id,
        key=receipt.key,
        previous_fact_id=receipt.previous_fact_id,
        new_fact_id=receipt.new_fact_id,
        reason="tampered reason",
        actor=receipt.actor,
        issued_at=receipt.issued_at,
        signature=receipt.signature,
    )
    assert log.verify_receipt(tampered) is False


def test_verify_chain_valid():
    log = _fresh_log()
    f1 = _make_fact(log, value="v1")
    f2 = log.store_fact(
        key="fact-key",
        value="v2",
        source="agent",
        allowed_roles=("engineer",),
        actor="actor-2",
    )
    log.supersede_fact(
        previous_fact_id=f1.fact_id,
        new_fact=f2,
        reason="update",
        actor="actor-2",
    )
    valid, reason = log.verify_chain("fact-key")
    assert valid is True
    assert "valid" in reason.lower()


def test_stats():
    log = _fresh_log()
    _make_fact(log, value="v1")
    log.store_fact(
        key="fact-key",
        value="v2",
        source="agent",
        allowed_roles=("engineer",),
        actor="actor-2",
    )
    stats = log.stats
    assert stats["tracked_keys"] >= 1
    assert stats["total_fact_versions"] >= 2

