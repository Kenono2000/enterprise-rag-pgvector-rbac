"""
tests/test_change_point_monitor.py
----------------------------------
Tests for the guardrail-metrics change-point monitor
(app/change_point_monitor.py) covering:

* ChangePointMonitor: baseline vs recent window mean-shift detection for all
  tracked metrics (composite_score, faithfulness, attribution_vs_endorsement,
  gate_blocked, endorsement_flags_count)
* RoleVolumeMonitor: per-role query-volume anomaly detection
* Bounded memory, small-sample handling, and severity grading
"""

from __future__ import annotations

from app.change_point_monitor import (
    ChangePointMonitor,
    GuardrailMetricPoint,
    RoleVolumeMonitor,
)


def _steady_points(n: int, composite: float = 0.85, faithfulness: float = 0.9,
                   shield: float = 1.0, blocked: bool = False,
                   endorsements: int = 0) -> list[GuardrailMetricPoint]:
    """Build n identical metric points (stable baseline)."""
    return [
        GuardrailMetricPoint(
            timestamp=1000.0 + i,
            composite_score=composite,
            faithfulness=faithfulness,
            attribution_vs_endorsement=shield,
            gate_blocked=blocked,
            endorsement_flags_count=endorsements,
            roles=["engineer"],
        )
        for i in range(n)
    ]


def test_change_point_monitor_detects_composite_drop():
    """A sudden drop in composite_score triggers a high-severity alert."""
    monitor = ChangePointMonitor(window_size=20, threshold=2.0, min_baseline=8)
    for p in _steady_points(20, composite=0.85):
        monitor.record(p.composite_score, p.faithfulness,
                       p.attribution_vs_endorsement, p.gate_blocked,
                       p.endorsement_flags_count, p.roles, p.timestamp)
    # Recent window: degraded composite, other metrics unchanged
    for i in range(20):
        monitor.record(0.40, 0.9, 1.0, False, 0, ["engineer"],
                       timestamp=2000.0 + i)
    alert = monitor.detect_change()
    assert alert is not None, "expected a change-point alert"
    assert alert.metric_name == "composite_score"
    assert alert.severity in ("medium", "high")
    assert alert.recent_mean < alert.baseline_mean
    assert abs(alert.z_score) >= 2.0


def test_change_point_monitor_detects_shield_block_spike():
    """A spike in gate_blocked / shield blocks triggers an alert (composite stable)."""
    monitor = ChangePointMonitor(window_size=20, threshold=2.0, min_baseline=8)
    for p in _steady_points(20, blocked=False, endorsements=0):
        monitor.record(p.composite_score, p.faithfulness,
                       p.attribution_vs_endorsement, p.gate_blocked,
                       p.endorsement_flags_count, p.roles, p.timestamp)
    # Recent window: high gate_blocked and endorsement flags, composite stable
    for i in range(20):
        monitor.record(0.85, 0.9, 0.1, True, 3, ["engineer"],
                       timestamp=2000.0 + i)
    alert = monitor.detect_change()
    assert alert is not None, f"expected alert, got {alert}"
    assert alert.metric_name in ("gate_blocked", "attribution_vs_endorsement",
                                 "endorsement_flags_count", "composite_score")
    assert alert.severity in ("medium", "high")
    assert abs(alert.z_score) >= 2.0


def test_change_point_monitor_no_alert_when_stable():
    """No alert when baseline and recent windows are statistically identical."""
    monitor = ChangePointMonitor(window_size=20, threshold=2.0, min_baseline=8)
    for p in _steady_points(40, composite=0.85):
        monitor.record(p.composite_score, p.faithfulness,
                       p.attribution_vs_endorsement, p.gate_blocked,
                       p.endorsement_flags_count, p.roles, p.timestamp)
    alert = monitor.detect_change()
    assert alert is None, f"expected no alert for stable data, got {alert}"


def test_change_point_monitor_insufficient_data_returns_none():
    """No alert when there aren't enough points for a baseline."""
    monitor = ChangePointMonitor(window_size=20, threshold=2.0, min_baseline=8)
    for p in _steady_points(5):
        monitor.record(p.composite_score, p.faithfulness,
                       p.attribution_vs_endorsement, p.gate_blocked,
                       p.endorsement_flags_count, p.roles, p.timestamp)
    assert monitor.detect_change() is None


def test_change_point_monitor_bounded_memory():
    """The monitor discards old points beyond the memory cap."""
    monitor = ChangePointMonitor(window_size=10, threshold=2.0, min_baseline=4)
    for i in range(60):
        monitor.record(0.8, 0.8, 1.0, False, 0, ["engineer"],
                       timestamp=float(i))
    assert len(monitor._points) <= monitor.window_size * 4


def test_change_point_monitor_get_baseline_stats():
    """Baseline stats include mean/std/n for every tracked metric."""
    monitor = ChangePointMonitor(window_size=20, threshold=2.0, min_baseline=8)
    for p in _steady_points(20, composite=0.85):
        monitor.record(p.composite_score, p.faithfulness,
                       p.attribution_vs_endorsement, p.gate_blocked,
                       p.endorsement_flags_count, p.roles, p.timestamp)
    stats = monitor.get_baseline_stats()
    assert "composite_score" in stats
    assert "faithfulness" in stats
    assert "gate_blocked" in stats
    assert stats["composite_score"]["n"] >= 8  # min_baseline window
    assert stats["composite_score"]["mean"] == 0.85
    assert stats["gate_blocked"]["mean"] == 0.0


# ---------------------------------------------------------------------------
# RoleVolumeMonitor tests
# ---------------------------------------------------------------------------


def test_role_volume_monitor_detects_spike():
    """A sudden increase in a role's query rate triggers an alert."""
    monitor = RoleVolumeMonitor(window_size=20, threshold=2.0, min_baseline=8)
    # Baseline: 30 slow queries spaced 10s apart (fills baseline window)
    for i in range(30):
        monitor.record_query(["engineer"], timestamp=1000.0 + i * 10)
    # Recent: 30 fast queries spaced 2s apart (fills recent window)
    for i in range(30):
        monitor.record_query(["engineer"], timestamp=2000.0 + i * 2)
    alert = monitor.detect_volume_anomaly("engineer")
    assert alert is not None, f"expected volume alert, got {alert}"
    assert alert.role == "engineer"
    assert abs(alert.z_score) >= 2.0


def test_role_volume_monitor_no_alert_when_stable():
    """No alert when role volume is stable."""
    monitor = RoleVolumeMonitor(window_size=20, threshold=2.0, min_baseline=8)
    for i in range(60):
        monitor.record_query(["engineer"], timestamp=1000.0 + i * 10)
    alert = monitor.detect_volume_anomaly("engineer")
    assert alert is None, f"expected no alert for stable volume, got {alert}"


def test_role_volume_monitor_unknown_role_returns_none():
    """An untracked role returns None."""
    monitor = RoleVolumeMonitor()
    assert monitor.detect_volume_anomaly("nonexistent_role") is None


def test_role_volume_monitor_detect_all_anomalies():
    """detect_all_anomalies returns alerts for every anomalous role."""
    monitor = RoleVolumeMonitor(window_size=20, threshold=2.0, min_baseline=8)
    # Baseline: 40 slow queries for each role (fills baseline window with slow)
    for i in range(40):
        monitor.record_query(["engineer"], timestamp=1000.0 + i * 10)
        monitor.record_query(["auditor"], timestamp=1000.0 + i * 10)
    # Recent: engineer spikes (20 fast), auditor stays slow (20 slow)
    for i in range(20):
        monitor.record_query(["engineer"], timestamp=2000.0 + i * 2)
        monitor.record_query(["auditor"], timestamp=2000.0 + i * 10)
    alerts = monitor.detect_all_anomalies()
    roles_alerted = {a.role for a in alerts}
    assert "engineer" in roles_alerted
    assert "auditor" not in roles_alerted


def test_role_volume_monitor_severity_grading():
    """Large deviations get high severity."""
    monitor = RoleVolumeMonitor(window_size=20, threshold=2.0, min_baseline=8)
    for i in range(30):
        monitor.record_query(["engineer"], timestamp=1000.0 + i * 10)
    # Massive spike: 30 queries in 1 second
    for i in range(30):
        monitor.record_query(["engineer"], timestamp=2000.0 + i * 0.1)
    alert = monitor.detect_volume_anomaly("engineer")
    assert alert is not None
    assert alert.severity == "high"


def test_role_volume_monitor_get_role_stats():
    """Role stats include baseline/recent rates and counts."""
    monitor = RoleVolumeMonitor(window_size=20, threshold=2.0, min_baseline=8)
    for i in range(50):
        monitor.record_query(["engineer"], timestamp=1000.0 + i * 10)
    stats = monitor.get_role_stats("engineer")
    assert stats["baseline_n"] == 20  # window_size
    assert stats["recent_n"] == 20    # window_size
    assert "baseline_rate" in stats
    assert "recent_rate" in stats


def test_role_volume_monitor_multiple_roles_independent():
    """Each role is tracked independently."""
    monitor = RoleVolumeMonitor(window_size=20, threshold=2.0, min_baseline=8)
    # Baseline: both roles slow (40 queries each)
    for i in range(40):
        monitor.record_query(["engineer"], timestamp=1000.0 + i * 10)
        monitor.record_query(["admin"], timestamp=1000.0 + i * 10)
    # Recent: engineer spikes (20 fast), admin stays slow (20 slow)
    for i in range(20):
        monitor.record_query(["engineer"], timestamp=2000.0 + i * 2)
        monitor.record_query(["admin"], timestamp=2000.0 + i * 10)
    stats_eng = monitor.get_role_stats("engineer")
    stats_admin = monitor.get_role_stats("admin")
    assert stats_eng["recent_rate"] > stats_admin["recent_rate"]
