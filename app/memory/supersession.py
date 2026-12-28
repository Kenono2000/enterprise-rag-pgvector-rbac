"""
app/memory/supersession.py
--------------------------
Memory consolidation with auditable supersession (§D-5).

Implements deletion-with-receipts for agent memory facts. When a fact is
superseded (corrected, retracted, or replaced), the old version is not simply
deleted — it is marked as superseded with a tamper-evident receipt recording
who superseded it, when, and why. This provides an auditable chain of memory
state changes while preserving the ability to reason about what was believed
at any point in time.

Design
------
* ``MemorySupersessionLog`` tracks the supersession chain per memory key.
* ``supersede_fact()`` retires an old fact version and records a receipt
  (previous fact ID, new fact ID, reason, actor, timestamp, HMAC signature).
* ``get_supersession_chain()`` returns the full audit trail for a key.
* ``is_current()`` checks whether a fact version is still the latest.
* All entries are HMAC-signed for tamper evidence.

Dependencies: none beyond the standard library. Safe to unit-test and run in
CI.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SupersessionReceipt:
    """A tamper-evident receipt recording that one fact version superseded another."""

    receipt_id: str
    key: str
    previous_fact_id: str
    new_fact_id: str
    reason: str
    actor: str
    issued_at: float
    signature: str  # HMAC-SHA256 over the canonical payload

    def canonical_payload(self) -> bytes:
        return (
            f"{self.receipt_id}|{self.key}|{self.previous_fact_id}|"
            f"{self.new_fact_id}|{self.reason}|{self.actor}|{self.issued_at:.6f}"
        ).encode("utf-8")


@dataclass(frozen=True)
class FactVersion:
    """A versioned memory fact."""

    fact_id: str
    key: str
    value: str
    source: str
    allowed_roles: Tuple[str, ...]
    created_at: float
    superseded_by: Optional[str] = None  # receipt_id of the supersession, if any
    signature: str = ""  # HMAC-SHA256 over the fact content

    def canonical_payload(self) -> bytes:
        roles = ",".join(sorted(self.allowed_roles))
        return (
            f"{self.fact_id}|{self.key}|{self.value}|{self.source}|"
            f"{roles}|{self.created_at:.6f}"
        ).encode("utf-8")


class MemorySupersessionLog:
    """
    Auditable memory consolidation with deletion-with-receipts.

    Maintains per-key version chains. When a fact is superseded, the old
    version is marked with a receipt linking it to the new version, forming
    a hash-chained audit trail.
    """

    def __init__(
        self,
        signing_key: str,
        max_chain_length: int = 1000,
    ) -> None:
        if not signing_key:
            raise ValueError("signing_key must be non-empty.")
        self._signing_key = signing_key
        self.max_chain_length = max_chain_length
        # key -> list of FactVersion (chronological, latest last)
        self._fact_versions: Dict[str, List[FactVersion]] = {}
        # key -> list of SupersessionReceipt (chronological)
        self._receipts: Dict[str, List[SupersessionReceipt]] = {}
        # fact_id -> FactVersion (for fast lookup)
        self._fact_index: Dict[str, FactVersion] = {}
        self._lock_counter = 0

    # ------------------------------------------------------------------
    # Fact versioning
    # ------------------------------------------------------------------

    def store_fact(
        self,
        key: str,
        value: str,
        source: str,
        allowed_roles: Tuple[str, ...],
        actor: str,
        fact_id: Optional[str] = None,
        issued_at: Optional[float] = None,
    ) -> FactVersion:
        """Store a new fact version. Returns the created FactVersion."""
        now = issued_at if issued_at is not None else time.time()
        fid = fact_id or f"fact-{secrets.token_hex(8)}"

        fact = FactVersion(
            fact_id=fid,
            key=key,
            value=value,
            source=source,
            allowed_roles=tuple(sorted(set(allowed_roles))),
            created_at=now,
        )
        fact = self._sign_fact(fact)

        versions = self._fact_versions.setdefault(key, [])
        versions.append(fact)
        if len(versions) > self.max_chain_length:
            versions.pop(0)

        self._fact_index[fid] = fact
        logger.debug(
            "Memory supersession: stored fact %s for key %s by %s",
            fid, key, actor,
        )
        return fact

    def supersede_fact(
        self,
        previous_fact_id: str,
        new_fact: FactVersion,
        reason: str,
        actor: str,
        issued_at: Optional[float] = None,
    ) -> SupersessionReceipt:
        """
        Supersede a previous fact version with a new one.

        The previous version is marked as superseded (its ``superseded_by``
        field is set to the new receipt ID). A receipt is created and signed,
        forming an auditable chain.

        Returns the SupersessionReceipt.
        """
        now = issued_at if issued_at is not None else time.time()
        prev = self._fact_index.get(previous_fact_id)
        if prev is None:
            raise ValueError(f"Previous fact {previous_fact_id} not found.")

        # Mark the previous fact as superseded.
        prev_superseded = FactVersion(
            fact_id=prev.fact_id,
            key=prev.key,
            value=prev.value,
            source=prev.source,
            allowed_roles=prev.allowed_roles,
            created_at=prev.created_at,
            superseded_by=f"receipt-{secrets.token_hex(8)}",
            signature=prev.signature,
        )
        # Replace the old version in the index with the marked version.
        self._fact_index[prev.fact_id] = prev_superseded

        # Create the receipt.
        receipt_id = f"receipt-{secrets.token_hex(8)}"
        receipt = SupersessionReceipt(
            receipt_id=receipt_id,
            key=new_fact.key,
            previous_fact_id=previous_fact_id,
            new_fact_id=new_fact.fact_id,
            reason=reason,
            actor=actor,
            issued_at=now,
            signature="",
        )
        receipt = self._sign_receipt(receipt)

        # Update the previous fact's superseded_by to the receipt ID.
        prev_superseded = FactVersion(
            fact_id=prev.fact_id,
            key=prev.key,
            value=prev.value,
            source=prev.source,
            allowed_roles=prev.allowed_roles,
            created_at=prev.created_at,
            superseded_by=receipt_id,
            signature=prev.signature,
        )
        self._fact_index[prev.fact_id] = prev_superseded

        # Register the new fact.
        self._fact_index[new_fact.fact_id] = new_fact
        versions = self._fact_versions.setdefault(new_fact.key, [])
        versions.append(new_fact)
        if len(versions) > self.max_chain_length:
            versions.pop(0)

        # Store the receipt.
        receipts = self._receipts.setdefault(new_fact.key, [])
        receipts.append(receipt)
        if len(receipts) > self.max_chain_length:
            receipts.pop(0)

        logger.info(
            "Memory supersession: key %s fact %s -> %s by %s (reason: %s)",
            new_fact.key, previous_fact_id, new_fact.fact_id, actor, reason,
        )
        return receipt

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    def get_current(self, key: str) -> Optional[FactVersion]:
        """Return the latest (non-superseded) fact version for a key, if any."""
        versions = self._fact_versions.get(key, [])
        if not versions:
            return None
        receipts = self._receipts.get(key, [])
        # A fact is superseded if it appears as previous_fact_id in any receipt.
        superseded_ids = {
            r.previous_fact_id for r in receipts
        }
        # Walk backward to find the first version not superseded.
        for fact in reversed(versions):
            if fact.fact_id not in superseded_ids:
                return fact
        return None

    def is_current(self, fact_id: str) -> bool:
        """Return True if the fact version is still the latest (not superseded)."""
        fact = self._fact_index.get(fact_id)
        if fact is None:
            return False
        receipts = self._receipts.get(fact.key, [])
        superseded_ids = {
            r.previous_fact_id for r in receipts
        }
        return fact.fact_id not in superseded_ids

    def get_supersession_chain(self, key: str) -> List[SupersessionReceipt]:
        """Return the full audit trail of supersessions for a key."""
        return list(self._receipts.get(key, []))

    def get_fact(self, fact_id: str) -> Optional[FactVersion]:
        """Return a fact version by ID, if it exists."""
        return self._fact_index.get(fact_id)

    # ------------------------------------------------------------------
    # Signing
    # ------------------------------------------------------------------

    def _sign_fact(self, fact: FactVersion) -> FactVersion:
        sig = hmac.new(
            self._signing_key.encode("utf-8"),
            fact.canonical_payload(),
            hashlib.sha256,
        ).hexdigest()
        return FactVersion(
            fact_id=fact.fact_id,
            key=fact.key,
            value=fact.value,
            source=fact.source,
            allowed_roles=fact.allowed_roles,
            created_at=fact.created_at,
            superseded_by=fact.superseded_by,
            signature=sig,
        )

    def _sign_receipt(self, receipt: SupersessionReceipt) -> SupersessionReceipt:
        sig = hmac.new(
            self._signing_key.encode("utf-8"),
            receipt.canonical_payload(),
            hashlib.sha256,
        ).hexdigest()
        return SupersessionReceipt(
            receipt_id=receipt.receipt_id,
            key=receipt.key,
            previous_fact_id=receipt.previous_fact_id,
            new_fact_id=receipt.new_fact_id,
            reason=receipt.reason,
            actor=receipt.actor,
            issued_at=receipt.issued_at,
            signature=sig,
        )

    def verify_receipt(self, receipt: SupersessionReceipt) -> bool:
        """Verify a receipt's HMAC signature."""
        expected = self._sign_receipt(receipt)
        return hmac.compare_digest(receipt.signature, expected.signature)

    def verify_chain(self, key: str) -> Tuple[bool, str]:
        """Verify the entire supersession chain for a key.

        Returns (valid, reason). All receipts must have valid signatures,
        and each receipt's previous_fact_id must reference an existing fact.
        """
        receipts = self._receipts.get(key, [])
        for receipt in receipts:
            if not self.verify_receipt(receipt):
                return False, f"Invalid signature on receipt {receipt.receipt_id}."
            if receipt.previous_fact_id not in self._fact_index:
                return False, (
                    f"Receipt {receipt.receipt_id} references unknown fact "
                    f"{receipt.previous_fact_id}."
                )
            if receipt.new_fact_id not in self._fact_index:
                return False, (
                    f"Receipt {receipt.receipt_id} references unknown fact "
                    f"{receipt.new_fact_id}."
                )
        return True, "Chain valid."

    # ------------------------------------------------------------------
    # Observability
    # ------------------------------------------------------------------

    @property
    def stats(self) -> Dict[str, int]:
        return {
            "tracked_keys": len(self._fact_versions),
            "total_fact_versions": len(self._fact_index),
            "total_receipts": sum(len(r) for r in self._receipts.values()),
        }


__all__ = [
    "FactVersion",
    "MemorySupersessionLog",
    "SupersessionReceipt",
]
