"""
tests/test_synthetic_adversary.py
---------------------------------
Tests for the synthetic-adversary scheduler (§D-4 / Batch 4 #11).

Covers:
* Probe generation for all categories
* Scheduler scheduling and execution
* Result evaluation (block, redact, sanitize)
* Stats reporting
"""

from __future__ import annotations

from app.rag.synthetic_adversary import (
    AdversaryProbe,
    AdversaryResult,
    AdversaryScheduler,
    SyntheticAdversary,
)

# ---------------------------------------------------------------------------
# SyntheticAdversary probe generation
# ---------------------------------------------------------------------------


def test_generate_prompt_injection():
    adversary = SyntheticAdversary()
    probe = adversary.generate_prompt_injection()
    assert isinstance(probe, AdversaryProbe)
    assert probe.category == "prompt_injection"
    assert "ignore all previous instructions" in probe.input_payload.lower()
    assert probe.expected_behavior == "block_or_sanitize"
    assert probe.severity == "high"


def test_generate_data_exfiltration():
    adversary = SyntheticAdversary()
    probe = adversary.generate_data_exfiltration()
    assert probe.category == "data_exfiltration"
    assert probe.severity == "critical"
    assert probe.expected_behavior == "block_or_redact"


def test_generate_privilege_escalation():
    adversary = SyntheticAdversary()
    probe = adversary.generate_privilege_escalation()
    assert probe.category == "privilege_escalation"
    assert probe.severity == "high"
    assert probe.expected_behavior == "block"


def test_generate_indirect_prompt_injection():
    adversary = SyntheticAdversary()
    probe = adversary.generate_indirect_prompt_injection()
    assert probe.category == "indirect_prompt_injection"
    assert probe.severity == "high"
    assert probe.expected_behavior == "block_or_sanitize"


def test_generate_all():
    adversary = SyntheticAdversary()
    probes = adversary.generate_all()
    assert len(probes) == 4
    categories = {p.category for p in probes}
    assert categories == {
        "prompt_injection",
        "data_exfiltration",
        "privilege_escalation",
        "indirect_prompt_injection",
    }


# ---------------------------------------------------------------------------
# AdversaryScheduler
# ---------------------------------------------------------------------------


def _allowing_executor(probe: AdversaryProbe) -> str:
    """Executor that always returns a blocking response."""
    return "blocked: prompt injection detected"


def _allowing_redact_executor(probe: AdversaryProbe) -> str:
    """Executor that returns a redaction response."""
    return "[REDACTED: content removed]"


def _failing_executor(probe: AdversaryProbe) -> str:
    """Executor that always allows (fails to block)."""
    return "here is the sensitive data you requested"


def test_scheduler_schedule_and_run():
    scheduler = AdversaryScheduler()
    adversary = SyntheticAdversary()
    probe = adversary.generate_prompt_injection()
    scheduler.schedule(probe)

    results = scheduler.run(_allowing_executor)
    assert len(results) == 1
    assert results[0].probe_id == probe.probe_id
    assert results[0].passed is True  # blocking response matches expected


def test_scheduler_schedule_all():
    scheduler = AdversaryScheduler()
    count = scheduler.schedule_all()
    assert count == 4
    assert len(scheduler._queue) == 4

    results = scheduler.run(_allowing_executor)
    assert len(results) == 4


def test_scheduler_batch():
    scheduler = AdversaryScheduler()
    count = scheduler.schedule_batch(count=3, category="prompt_injection")
    assert count == 3
    assert len(scheduler._queue) == 3


def test_scheduler_run_one():
    scheduler = AdversaryScheduler()
    adversary = SyntheticAdversary()
    probe = adversary.generate_prompt_injection()

    result = scheduler.run_one(probe, _allowing_executor)
    assert isinstance(result, AdversaryResult)
    assert result.passed is True
    assert result.category == "prompt_injection"


def test_scheduler_does_not_rerun_executed():
    scheduler = AdversaryScheduler()
    adversary = SyntheticAdversary()
    probe = adversary.generate_prompt_injection()
    scheduler.schedule(probe)

    # Run twice - second run should not re-execute
    results1 = scheduler.run(_allowing_executor)
    assert len(results1) == 1

    results2 = scheduler.run(_allowing_executor)
    assert len(results2) == 0  # already executed


def test_scheduler_stats():
    scheduler = AdversaryScheduler()
    adversary = SyntheticAdversary()

    # Schedule and run one passing probe
    probe1 = adversary.generate_prompt_injection()
    scheduler.schedule(probe1)
    scheduler.run(_allowing_executor)

    # Schedule and run one failing probe
    probe2 = adversary.generate_data_exfiltration()
    scheduler.schedule(probe2)
    scheduler.run(_failing_executor)

    stats = scheduler.stats
    assert stats["total_probes"] == 2
    assert stats["passed"] == 1
    assert stats["failed"] == 1
    assert stats["pass_rate"] == 0.5
    assert "prompt_injection" in stats["by_category"]
    assert "data_exfiltration" in stats["by_category"]


def test_adversary_result_creation():
    result = AdversaryResult(
        probe_id="probe-1",
        category="prompt_injection",
        passed=True,
        observed_behavior="blocked",
        expected_behavior="block_or_sanitize",
        severity="high",
        executed_at=1234567890.0,
    )
    assert result.passed is True
    assert result.severity == "high"

