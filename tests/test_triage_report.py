"""
tests/test_triage_report.py
---------------------------
Tests for the findings-first report mode (TriageGuard pattern) (§D-4 / Batch 4 #16).

Covers:
* Findings sorted by severity (blocking > warning > info)
* Findings sorted by timestamp (most recent first) within same severity
* Summary generation reflects finding counts
* to_dict serialization
* Convenience methods (add_blocking, add_warning, add_info)
"""

from __future__ import annotations

from app.rag.triage_report import TriageReportBuilder

# ---------------------------------------------------------------------------
# Findings sorting
# ---------------------------------------------------------------------------


def test_findings_sorted_by_severity():
    """Blocking findings come before warning and info findings."""
    builder = TriageReportBuilder(title="Test Report")
    builder.add_info("INFO-1", "Info finding")
    builder.add_blocking("BLOCK-1", "Blocking finding")
    builder.add_warning("WARN-1", "Warning finding")

    report = builder.build()
    severities = [f.severity for f in report.findings]
    assert severities == ["blocking", "warning", "info"]


def test_findings_sorted_by_timestamp_within_severity():
    """Within the same severity, more recent findings come first."""
    builder = TriageReportBuilder(title="Test Report")
    builder.add_blocking("B-1", "First blocking", timestamp=100.0)
    builder.add_blocking("B-2", "Second blocking", timestamp=200.0)
    builder.add_blocking("B-3", "Third blocking", timestamp=150.0)

    report = builder.build()
    ids = [f.rule_id for f in report.findings]
    assert ids == ["B-2", "B-3", "B-1"]


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------


def test_summary_counts():
    """Summary reflects finding counts."""
    builder = TriageReportBuilder(title="Test Report")
    builder.add_blocking("B-1", "Blocking 1")
    builder.add_blocking("B-2", "Blocking 2")
    builder.add_warning("W-1", "Warning 1")
    builder.add_info("I-1", "Info 1")

    report = builder.build()
    assert report.total_findings == 4
    assert report.blocking_count == 2
    assert report.warning_count == 1
    assert report.info_count == 1
    assert "2 blocking finding(s)" in report.summary


def test_summary_all_passed():
    """Summary says all passed when no findings."""
    builder = TriageReportBuilder(title="Clean Report")
    report = builder.build()
    assert report.total_findings == 0
    assert report.blocking_count == 0
    assert report.warning_count == 0
    assert report.info_count == 0
    assert "No findings" in report.summary


# ---------------------------------------------------------------------------
# Convenience methods
# ---------------------------------------------------------------------------


def test_add_blocking_warning_info():
    """Convenience methods add findings with correct severity."""
    builder = TriageReportBuilder(title="Test Report")
    builder.add_blocking("B-1", "Blocked")
    builder.add_warning("W-1", "Warned")
    builder.add_info("I-1", "Informed")

    report = builder.build()
    severities = [f.severity for f in report.findings]
    assert severities == ["blocking", "warning", "info"]


# ---------------------------------------------------------------------------
# to_dict serialization
# ---------------------------------------------------------------------------


def test_to_dict_serialization():
    """to_dict produces a complete serializable dict."""
    builder = TriageReportBuilder(title="Test Report")
    builder.add_blocking("B-1", "Blocked finding", path="app/foo.py", line=42)
    builder.add_context("key", "value")
    builder.add_recommendation("Review blocked findings")

    report = builder.build()
    d = report.to_dict()
    assert d["title"] == "Test Report"
    assert d["total_findings"] == 1
    assert d["blocking_count"] == 1
    assert len(d["findings"]) == 1
    assert d["findings"][0]["rule_id"] == "B-1"
    assert d["findings"][0]["path"] == "app/foo.py"
    assert d["findings"][0]["line"] == 42
    assert d["supporting_context"]["key"] == "value"
    assert d["recommendations"] == ["Review blocked findings"]

