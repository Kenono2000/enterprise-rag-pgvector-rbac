"""
app/mcp/taint_firewall.py
-------------------------
Multi-agent taint firewall, MASIF-style (§D-8).

Implements opaque-reference taint propagation so that taint survives inter-agent
handoffs without leaking the underlying tainted data. Based on the MASIF
(opaque reference) pattern: instead of passing raw (potentially tainted) data
between agents, agents pass opaque references. The firewall tracks which
references are tainted and blocks any attempt to dereference or forward tainted
data to an unauthorized peer.

Design
------
* ``TaintFirewall`` tracks taint labels per reference ID.
* ``taint_reference()`` marks a reference as tainted with a source and reason.
* ``check_handoff()`` validates an inter-agent message: if any referenced data
  is tainted, the handoff is blocked unless the target peer is authorized to
  receive tainted data.
* ``opaque_reference()`` creates a fresh opaque reference ID that can be passed
  between agents without exposing the underlying data.
* Integrates with ``PolicyEngine.validate_inter_agent_handoff`` from
  quality-guardrails (ASI07 / ASI10).

All state is in-memory and deterministic. Safe to unit-test and run in CI.
"""

from __future__ import annotations

import logging
import secrets
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class TaintLabel:
    """A taint label attached to a reference."""

    source: str  # where the taint originated (agent, tool, etc.)
    reason: str  # why the data is tainted
    timestamp: float
    taint_id: str  # unique taint identifier


@dataclass(frozen=True)
class HandoffResult:
    """Result of validating an inter-agent handoff."""

    allowed: bool
    reason: str
    tainted_references: Tuple[str, ...] = ()
    taint_labels: Tuple[str, ...] = ()


class TaintFirewall:
    """
    Multi-agent taint firewall with opaque-reference propagation (§D-8).

    Tracks taint labels per opaque reference and blocks inter-agent handoffs
    that would propagate tainted data to an unauthorized peer.
    """

    def __init__(self) -> None:
        # reference_id -> TaintLabel
        self._tainted_refs: Dict[str, TaintLabel] = {}
        # reference_id -> set of peer agents authorized to receive tainted data
        self._authorized_peers: Dict[str, Set[str]] = {}
        # peer_agent -> set of reference IDs they've received
        self._peer_received: Dict[str, Set[str]] = {}
        self._handoff_count = 0
        self._blocked_count = 0
        self._taint_count = 0

    # ------------------------------------------------------------------
    # Reference creation
    # ------------------------------------------------------------------

    def opaque_reference(self, ref_id: Optional[str] = None) -> str:
        """Create a fresh opaque reference ID.

        The reference ID carries no information about the underlying data,
        preventing taint analysis from inferring content from the ID.
        """
        ref = ref_id or f"ref-{secrets.token_hex(16)}"
        return ref

    # ------------------------------------------------------------------
    # Taint marking
    # ------------------------------------------------------------------

    def taint_reference(
        self,
        ref_id: str,
        source: str,
        reason: str,
    ) -> TaintLabel:
        """Mark a reference as tainted.

        Any subsequent attempt to pass this reference to an unauthorized peer
        will be blocked.
        """
        label = TaintLabel(
            source=source,
            reason=reason,
            timestamp=time.time(),
            taint_id=f"taint-{secrets.token_hex(8)}",
        )
        self._tainted_refs[ref_id] = label
        self._taint_count += 1
        logger.warning(
            "Taint firewall: reference %s tainted by %s (%s).",
            ref_id, source, reason,
        )
        return label

    def is_tainted(self, ref_id: str) -> bool:
        """Return True if the reference is tainted."""
        return ref_id in self._tainted_refs

    def get_taint_label(self, ref_id: str) -> Optional[TaintLabel]:
        """Return the taint label for a reference, if any."""
        return self._tainted_refs.get(ref_id)

    # ------------------------------------------------------------------
    # Peer authorization
    # ------------------------------------------------------------------

    def authorize_peer_for_taint(
        self,
        peer_agent: str,
        ref_id: str,
    ) -> None:
        """Authorize a peer agent to receive tainted data for a reference."""
        self._authorized_peers.setdefault(ref_id, set()).add(peer_agent)
        logger.debug(
            "Taint firewall: peer %s authorized for tainted ref %s.",
            peer_agent, ref_id,
        )

    def is_peer_authorized(self, peer_agent: str, ref_id: str) -> bool:
        """Return True if the peer is authorized to receive tainted data for ref."""
        authorized = self._authorized_peers.get(ref_id, set())
        return peer_agent in authorized

    # ------------------------------------------------------------------
    # Handoff validation
    # ------------------------------------------------------------------

    def check_handoff(
        self,
        source_agent: str,
        target_agent: str,
        references: Tuple[str, ...],
        message: str,
        *,
        require_human_auditable: bool = True,
    ) -> HandoffResult:
        """
        Validate an inter-agent handoff.

        Checks each referenced reference for taint. If any reference is tainted
        and the target peer is not authorized to receive it, the handoff is
        blocked. Also checks the message content for injection/smuggling
        patterns via ``PolicyEngine.validate_inter_agent_handoff``.

        Returns a ``HandoffResult`` indicating whether the handoff is allowed.
        """
        self._handoff_count += 1

        # Collect tainted references and their labels.
        tainted_refs: List[str] = []
        taint_labels: List[str] = []
        for ref_id in references:
            if ref_id in self._tainted_refs:
                tainted_refs.append(ref_id)
                label = self._tainted_refs[ref_id]
                taint_labels.append(
                    f"{label.source}:{label.reason}"
                )

        # Block if any tainted reference is going to an unauthorized peer.
        if tainted_refs and not self.is_peer_authorized(target_agent, tainted_refs[0]):
            # Check if ALL tainted refs are authorized for this peer.
            all_authorized = all(
                self.is_peer_authorized(target_agent, ref_id)
                for ref_id in tainted_refs
            )
            if not all_authorized:
                self._blocked_count += 1
                logger.warning(
                    "Taint firewall: blocked handoff %s -> %s: tainted refs %s "
                    "not authorized for peer.",
                    source_agent, target_agent, tainted_refs,
                )
                return HandoffResult(
                    allowed=False,
                    reason=(
                        f"Tainted references {tainted_refs} cannot be forwarded "
                        f"to unauthorized peer {target_agent}."
                    ),
                    tainted_references=tuple(tainted_refs),
                    taint_labels=tuple(taint_labels),
                )

        # Validate the message content via the quality-gate inter-agent guard.
        from quality_gate.guardrails import RuntimeToolPEP

        guard_result = RuntimeToolPEP.validate_inter_agent_handoff(
            message=message,
            target_agent=target_agent,
            allowed_peer_agents=(target_agent,),
        )
        if not guard_result.passed:
            self._blocked_count += 1
            return HandoffResult(
                allowed=False,
                reason=guard_result.audit_summary,
                tainted_references=tuple(tainted_refs),
                taint_labels=tuple(taint_labels),
            )

        # Record the handoff for auditability.
        for ref_id in references:
            self._peer_received.setdefault(target_agent, set()).add(ref_id)

        logger.debug(
            "Taint firewall: handoff %s -> %s allowed (%d refs, %d tainted).",
            source_agent, target_agent, len(references), len(tainted_refs),
        )
        return HandoffResult(
            allowed=True,
            reason="Handoff verified.",
            tainted_references=tuple(tainted_refs),
            taint_labels=tuple(taint_labels),
        )

    # ------------------------------------------------------------------
    # Observability
    # ------------------------------------------------------------------

    @property
    def stats(self) -> Dict[str, int]:
        return {
            "handoff_count": self._handoff_count,
            "blocked_count": self._blocked_count,
            "tainted_refs": len(self._tainted_refs),
            "authorized_peers": len(self._authorized_peers),
        }


__all__ = [
    "HandoffResult",
    "TaintFirewall",
    "TaintLabel",
]
