from __future__ import annotations

from types import SimpleNamespace

import agent.workflow as workflow


def test_preflight_short_circuits_when_markers_already_present(monkeypatch):
    calls = {"record": 0, "collect": 0}

    class DummyWorkflow:
        def _record_crew_trace(self, state, step, reason, payload):
            calls["record"] += 1
            state.setdefault("crew_trace", []).append({"step": step, "reason": reason, "payload": payload})

        def _collect_file_excerpts(self, issue_terms):
            calls["collect"] += 1
            return []

    monkeypatch.setattr(workflow, "_issue_markers", lambda *args: ["x-content-type-options", "referrer-policy"])
    monkeypatch.setattr(workflow, "_tree_contains_all_markers", lambda markers: True)

    state = {"status": "pending", "applied_files": ["app/main.py"], "patches": ["patch"]}
    result = workflow.LangGraphSDLCWorkflow._prepare_issue_context(DummyWorkflow(), state, "title", "body")

    assert result["status"] == "no_change_needed"
    assert result["reason"] == "already_implemented"
    assert result["applied_files"] == []
    assert result["patches"] == []
    assert result["triage_summary"].startswith("baseline-only")
    assert calls["record"] == 1
    assert calls["collect"] == 0


def test_triage_summary_labels_baseline_only_when_no_issue_files_touched(monkeypatch):
    class DummyWorkflow:
        def _run_tests_logic(self, state, applied_files):
            return {"returncode": 0, "stdout": "ok", "stderr": ""}

    state = {"applied_files": [], "patches": [], "test_targets": ["tests/test_utilities.py"]}
    summary = workflow.LangGraphSDLCWorkflow._triage_tests(DummyWorkflow(), state, [])

    assert "baseline-only" in summary
