"""
app/change_point_monitor.py
---------------------------
Guardrail-metrics change-point monitor (§D-7 / SECURITY.md annex).

Tracks RAG guardrail metrics over time and detects statistical change-points
(shifts in mean/variance) that indicate guardrail drift — e.g. a sudden drop in
faithfulness, a rise in attribution-vs-endorsement shield blocks, or a spike in
gate_blocked rate. Also tracks per-role query volume (routing-volume note from
SECURITY.md annex) to surface anomalous routing patterns.

All detection is deterministic and dependency-free (pure Python statistics) so it
can run in CI and production without external ML libraries.

Design
------
* GuardrailMetricPoint — a single observation (triad scores, shield result,
  gate_blocked flag, roles).
* ChangePointMonitor — rolling-window mean/variance comparison against a
  baseline; emits a ChangePointAlert when a metric's recent mean deviates from
  baseline by more than ``threshold`` standard errors (default z >= 2.0).
* RoleVolumeMonitor — per-role query counts over rolling windows; emits a
  VolumeAlert when a role's recent volume deviates from its baseline.

Usage
-----
    monitor = ChangePointMonitor()
    monitor.record(point)
    alert = monitor.detect_change()  # None or ChangePointAlert

    volume = RoleVolumeMonitor()
    volume.record_query(["engineer"])
    alert = volume.detect_volume_anomaly(["engineer"])
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class GuardrailMetricPoint:
    """A single guardrail-metrics observation."""

    timestamp: float
    composite_score: float
    faithfulness: float
    attribution_vs_endorsement: float
    gate_blocked: bool
    endorsement_flags_count: int
    roles: List[str] = field(default_factory=list)


@dataclass
class ChangePointAlert:
    """A detected change-point alert."""

    metric_name: str
    baseline_mean: float
    recent_mean: float
    z_score: float
    severity: str
    timestamp: float = field(default_factory=time.time)


@dataclass
class VolumeAlert:
    """A per-role query-volume anomaly alert."""

    role: str
    baseline_count: float
    recent_count: int
    z_score: float
    severity: str
    timestamp: float = field(default_factory=time.time)


def _mean(values: List[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def _pstdev(values: List[float]) -> float:
    """Population standard deviation (0.0 for < 2 values)."""
    n = len(values)
    if n < 2:
        return 0.0
    m = _mean(values)
    return math.sqrt(sum((v - m) ** 2 for v in values) / n)


def _z_score(recent_mean: float, baseline_mean: float, baseline_std: float,
             baseline_n: int, recent_n: int) -> float:
    """Two-sample z-score for the difference of means."""
    if baseline_std == 0.0:
        return 0.0 if recent_mean == baseline_mean else float("inf")
    se = baseline_std * math.sqrt(1.0 / baseline_n + 1.0 / recent_n)
    if se == 0.0:
        return 0.0 if recent_mean == baseline_mean else float("inf")
    return (recent_mean - baseline_mean) / se


class ChangePointMonitor:
    """
    Rolling-window change-point monitor for RAG guardrail metrics.

    Maintains a baseline (older) window and a recent window for each tracked
    metric. When the recent mean deviates from the baseline mean by more than
    ``threshold`` standard errors, a ChangePointAlert is emitted.
    """

    def __init__(self, window_size: int = 50, threshold: float = 2.0,
                 min_baseline: int = 10):
        if window_size < 2:
            raise ValueError("window_size must be >= 2")
        if threshold <= 0:
            raise ValueError("threshold must be > 0")
        if min_baseline < 2:
            raise ValueError("min_baseline must be >= 2")
        self.window_size = window_size
        self.threshold = threshold
        self.min_baseline = min_baseline
        self._points: List[GuardrailMetricPoint] = []

    # ------------------------------------------------------------------
    # Recording
    # ------------------------------------------------------------------

    def record(self, composite_score: float, faithfulness: float,
               attribution_vs_endorsement: float, gate_blocked: bool,
               endorsement_flags_count: int, roles: Optional[List[str]] = None,
               timestamp: Optional[float] = None) -> None:
        """Record a single guardrail-metrics observation."""
        self._points.append(GuardrailMetricPoint(
            timestamp=timestamp if timestamp is not None else time.time(),
            composite_score=composite_score,
            faithfulness=faithfulness,
            attribution_vs_endorsement=attribution_vs_endorsement,
            gate_blocked=gate_blocked,
            endorsement_flags_count=endorsement_flags_count,
            roles=roles or [],
        ))
        # Bounded memory
        if len(self._points) > self.window_size * 4:
            self._points = self._points[-self.window_size * 2:]

    # ------------------------------------------------------------------
    # Window slicing
    # ------------------------------------------------------------------

    def _windows(self) -> tuple[List[GuardrailMetricPoint],
                                List[GuardrailMetricPoint]]:
        """Split recorded points into (baseline, recent) windows."""
        n = len(self._points)
        if n < self.min_baseline + 2:
            return [], []
        recent = self._points[-self.window_size:]
        baseline = self._points[-(self.window_size * 2):-self.window_size]
        if len(baseline) < self.min_baseline:
            baseline = self._points[:max(self.min_baseline, n - self.window_size)]
        return baseline, recent

    # ------------------------------------------------------------------
    # Metric extraction
    # ------------------------------------------------------------------

    @staticmethod
    def _metric_values(points: List[GuardrailMetricPoint], metric: str) -> List[float]:
        if metric == "composite_score":
            return [p.composite_score for p in points]
        if metric == "faithfulness":
            return [p.faithfulness for p in points]
        if metric == "attribution_vs_endorsement":
            return [p.attribution_vs_endorsement for p in points]
        if metric == "gate_blocked":
            return [1.0 if p.gate_blocked else 0.0 for p in points]
        if metric == "endorsement_flags_count":
            return [float(p.endorsement_flags_count) for p in points]
        raise ValueError(f"Unknown metric: {metric}")

    # ------------------------------------------------------------------
    # Detection
    # ------------------------------------------------------------------

    def detect_change(self) -> Optional[ChangePointAlert]:
        """
        Scan all tracked metrics for a change-point.

        Returns the most significant alert (highest |z_score|), or None if no
        metric crosses the threshold.
        """
        baseline, recent = self._windows()
        if not baseline or not recent:
            return None

        best: Optional[ChangePointAlert] = None
        for metric in ("composite_score", "faithfulness",
                       "attribution_vs_endorsement", "gate_blocked",
                       "endorsement_flags_count"):
            base_vals = self._metric_values(baseline, metric)
            rec_vals = self._metric_values(recent, metric)
            if not base_vals or not rec_vals:
                continue
            base_mean = _mean(base_vals)
            rec_mean = _mean(rec_vals)
            base_std = _pstdev(base_vals)
            z = _z_score(rec_mean, base_mean, base_std, len(base_vals), len(rec_vals))
            abs_z = abs(z)
            if abs_z >= self.threshold:
                severity = "high" if abs_z >= 3.0 else "medium"
                alert = ChangePointAlert(
                    metric_name=metric,
                    baseline_mean=round(base_mean, 4),
                    recent_mean=round(rec_mean, 4),
                    z_score=round(z, 3),
                    severity=severity,
                )
                if best is None or abs_z > abs(best.z_score):
                    best = alert
        return best

    def get_baseline_stats(self) -> Dict[str, Any]:
        """Return current baseline stats for each metric (for dashboards/alerts)."""
        baseline, _ = self._windows()
        if not baseline:
            return {}
        stats: Dict[str, Any] = {}
        for metric in ("composite_score", "faithfulness",
                       "attribution_vs_endorsement", "gate_blocked",
                       "endorsement_flags_count"):
            vals = self._metric_values(baseline, metric)
            stats[metric] = {
                "mean": round(_mean(vals), 4),
                "std": round(_pstdev(vals), 4),
                "n": len(vals),
            }
        return stats


class RoleVolumeMonitor:
    """
    Per-role query-volume monitor (SECURITY.md annex routing-volume note).

    Tracks per-query timestamps per role and compares the query rate (queries
    per second) in a recent window against a baseline window. When a role's
    recent rate deviates from baseline by more than ``threshold`` standard
    errors, a ``VolumeAlert`` is emitted — an anomalous routing pattern that
    can indicate access-pattern leakage or a compromised caller.
    """

    def __init__(self, window_size: int = 100, threshold: float = 2.0,
                 min_baseline: int = 10):
        if window_size < 2:
            raise ValueError("window_size must be >= 2")
        if threshold <= 0:
            raise ValueError("threshold must be > 0")
        if min_baseline < 2:
            raise ValueError("min_baseline must be >= 2")
        self.window_size = window_size
        self.threshold = threshold
        self.min_baseline = min_baseline
        # role -> list of query timestamps (chronological)
        self._role_events: Dict[str, List[float]] = {}

    def record_query(self, roles: Optional[List[str]] = None,
                     timestamp: Optional[float] = None) -> None:
        """Record a query for the given roles (one event per role)."""
        now = timestamp if timestamp is not None else time.time()
        for role in (roles or []):
            events = self._role_events.setdefault(role, [])
            events.append(now)
            # Bounded memory
            if len(events) > self.window_size * 4:
                del events[:len(events) - self.window_size * 2]

    def _role_windows(self, role: str
                      ) -> tuple[List[float], List[float]]:
        """Split a role's event timestamps into (baseline, recent) windows."""
        events = self._role_events.get(role, [])
        n = len(events)
        if n < self.min_baseline + 2:
            return [], []
        recent = events[-self.window_size:]
        baseline = events[-(self.window_size * 2):-self.window_size]
        if len(baseline) < self.min_baseline:
            baseline = events[:max(self.min_baseline, n - self.window_size)]
        return baseline, recent

    @staticmethod
    def _query_rate(events: List[float]) -> float:
        """Queries per second for a list of event timestamps."""
        if len(events) < 2:
            return float(len(events))
        span = events[-1] - events[0]
        if span <= 0:
            return float(len(events))
        return len(events) / span

    def detect_volume_anomaly(self, role: str) -> Optional[VolumeAlert]:
        """
        Detect a volume anomaly for a single role.

        Compares the recent query rate against the baseline rate using a
        two-sample z-score on rates. Returns the alert if |z| >= threshold.
        """
        baseline, recent = self._role_windows(role)
        if not baseline or not recent:
            return None
        base_rate = self._query_rate(baseline)
        rec_rate = self._query_rate(recent)
        # Poisson-ish variance: std of rate ≈ sqrt(count) / span
        base_n = len(baseline)
        rec_n = len(recent)
        base_span = baseline[-1] - baseline[0] if len(baseline) >= 2 else 1.0
        base_std = math.sqrt(base_n) / base_span if base_span > 0 else 0.0
        z = _z_score(rec_rate, base_rate, base_std, base_n, rec_n)
        abs_z = abs(z)
        if abs_z >= self.threshold:
            severity = "high" if abs_z >= 3.0 else "medium"
            return VolumeAlert(
                role=role,
                baseline_count=round(base_rate, 4),
                recent_count=int(round(rec_rate)),
                z_score=round(z, 3),
                severity=severity,
            )
        return None

    def detect_all_anomalies(self) -> List[VolumeAlert]:
        """Scan all tracked roles for volume anomalies."""
        alerts: List[VolumeAlert] = []
        for role in list(self._role_events):
            alert = self.detect_volume_anomaly(role)
            if alert is not None:
                alerts.append(alert)
        return alerts

    def get_role_stats(self, role: str) -> Dict[str, Any]:
        """Return baseline/recent rate stats for a role (dashboards/alerts)."""
        baseline, recent = self._role_windows(role)
        if not baseline:
            return {}
        return {
            "baseline_rate": round(self._query_rate(baseline), 4),
            "baseline_n": len(baseline),
            "recent_rate": round(self._query_rate(recent), 4),
            "recent_n": len(recent),
        }
