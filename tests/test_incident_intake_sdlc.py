"""
tests/test_incident_intake_sdlc.py
-----------------------------------
End-to-end coverage for the unified ASYNC incident intake workflow:

POST /api/v1/incidents  -> 202 Accepted + incident_id (background SDLC task)
GET  /api/v1/sdlc/status/{incident_id}  -> processing / completed / timeout / failed

Every submission type (bug, feature, incident) automatically triggers the
SDLC patch pipeline: propose -> apply -> audit -> test -> repair -> PR
-> HITL (high-risk files). Intake is asynchronous: the request thread is
never blocked on the full workflow; outcomes are polled from the status
endpoint (in-process registry backed durably by sdlc_outbox_events /
sdlc_workflow_checkpoints). The old incident_agent package has been removed;
this suite replaces its test coverage.

All tests are hermetic/offline: LangGraphSDLCWorkflow.run is mocked so no
network, GitHub API, or LLM calls are made, and the outbox enqueue path degrades
gracefully without a database.
"""

from __future__ import annotations

import asyncio
import time
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.main import app

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _client_with_roles(roles: list[str]) -> TestClient:
    """Build a TestClient with the dev X-User-Roles auth header.

    Must be used as a context manager so the portal event loop stays alive
    for the background incident tasks.
    """
    return TestClient(app, headers={"X-User-Roles": str(roles).replace("'", '"')})


def _mock_sdlc_run(return_value: dict) -> AsyncMock:
    return AsyncMock(return_value=return_value)


def _wait_for_final_status(client: TestClient, incident_id: str, timeout_s: float = 10.0) -> dict:
    """Poll the status endpoint until the background task records a final outcome."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = client.get(f"/api/v1/sdlc/status/{incident_id}")
        assert resp.status_code == 200, resp.text
        data = resp.json()
        if data.get("status") != "processing":
            return data
        time.sleep(0.02)
    raise AssertionError(f"incident {incident_id} did not finalize within {timeout_s}s")


_SUBMIT_BODY = {
    "type": "bug",
    "title": "Null pointer in payments",
    "description": "Payment service crashes on null input.",
    "severity": "P1",
}

_SDLC_SUCCESS = {
    "status": "completed",
    "issue_id": "INC-ABCD1234",
    "branch": "fix-inc-abcd1234",
    "pushed": False,
    "pull_request_url": "https://github.com/org/repo/pull/42",
    "approval_card": None,
    "judge_verdict": {"verdict": "PASS", "score": 1.0},
    "crew_trace": [
        {
            "agent_name": "arch-synthesizer",
            "role": "architect",
            "task_name": "propose_patches",
            "status": "completed",
        },
        {
            "agent_name": "cross-model-judge",
            "role": "judge",
            "task_name": "audit_patches",
            "status": "completed",
        },
        {
            "agent_name": "test-triager",
            "role": "triager",
            "task_name": "run_tests",
            "status": "completed",
        },
    ],
    "hermes_skill": {"skill_name": "hermes-inc-abcd1234-fix-bug"},
    "hermes_trajectory": {"format": "sharegpt"},
}

_SDLC_PENDING_HITL = {
    **_SDLC_SUCCESS,
    "status": "pending_approval",
    "approval_card": {
        "risk_tier": "high_risk",
        "status": "pending_human_approval",
        "affected_files": ["app/main.py"],
        "patch_sha256": "deadbeef",
    },
}


# ---------------------------------------------------------------------------
# Auth & authorization
# ---------------------------------------------------------------------------


def test_submit_incident_requires_auth(monkeypatch):
    """Unauthenticated requests must be rejected (401)."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "true")
    app.dependency_overrides.clear()
    with TestClient(app) as client:
        resp = client.post("/api/v1/incidents", json=_SUBMIT_BODY)
        assert resp.status_code == 401


def test_submit_incident_forbidden_role(monkeypatch):
    """Roles without engineer/admin/executive must be rejected (403)."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    with _client_with_roles(["guest"]) as client:
        with patch("agent.workflow.LangGraphSDLCWorkflow.run", _mock_sdlc_run(_SDLC_SUCCESS)):
            resp = client.post("/api/v1/incidents", json=_SUBMIT_BODY)
            assert resp.status_code == 403


@pytest.mark.parametrize("allowed_role", ["engineer", "admin", "executive"])
def test_submit_incident_allowed_roles(monkeypatch, allowed_role):
    """Engineer, admin, and executive may submit incidents (async 202 contract)."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    with _client_with_roles([allowed_role]) as client:
        with patch("agent.workflow.LangGraphSDLCWorkflow.run", _mock_sdlc_run(_SDLC_SUCCESS)):
            body = {**_SUBMIT_BODY, "service": "svc-payments", "source": "alert"}
            resp = client.post("/api/v1/incidents", json=body)
            assert resp.status_code == 202, resp.text
            data = resp.json()
            assert data["status"] == "accepted"
            assert data["type"] == "bug"
            assert data["poll_url"].startswith("/api/v1/sdlc/status/")

            final = _wait_for_final_status(client, data["incident_id"])
            assert final["status"] == "completed"
            assert final["sdlc"]["status"] == "completed"
            assert final["sdlc"]["pull_request_url"] == "https://github.com/org/repo/pull/42"


# ---------------------------------------------------------------------------
# Request validation
# ---------------------------------------------------------------------------


def test_submit_incident_missing_required_fields(monkeypatch):
    """Missing title/description must return 422."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    with _client_with_roles(["engineer"]) as client:
        with patch("agent.workflow.LangGraphSDLCWorkflow.run", _mock_sdlc_run(_SDLC_SUCCESS)):
            resp = client.post(
                "/api/v1/incidents",
                json={
                    "type": "bug",
                    # title and description missing
                    "severity": "P3",
                },
            )
            assert resp.status_code == 422


def test_submit_incident_invalid_type(monkeypatch):
    """Invalid submission type must return 422."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    with _client_with_roles(["engineer"]) as client:
        with patch("agent.workflow.LangGraphSDLCWorkflow.run", _mock_sdlc_run(_SDLC_SUCCESS)):
            resp = client.post(
                "/api/v1/incidents",
                json={
                    "type": "outage",  # not a valid Literal
                    "title": "Something broke",
                    "description": "It broke bad.",
                    "severity": "P1",
                },
            )
            assert resp.status_code == 422


def test_submit_incident_extra_field_rejected(monkeypatch):
    """extra='forbid' rejects unknown fields."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    with _client_with_roles(["engineer"]) as client:
        with patch("agent.workflow.LangGraphSDLCWorkflow.run", _mock_sdlc_run(_SDLC_SUCCESS)):
            resp = client.post(
                "/api/v1/incidents",
                json={
                    "type": "bug",
                    "title": "Bug",
                    "description": "A bug.",
                    "severity": "P3",
                    "unknown_field": "should be rejected",
                },
            )
            assert resp.status_code == 422


# ---------------------------------------------------------------------------
# All submission types trigger SDLC
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("submission_type", ["bug", "feature", "incident"])
def test_all_submission_types_trigger_sdlc(monkeypatch, submission_type):
    """bug, feature, and incident all route into the SDLC pipeline."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    with _client_with_roles(["engineer"]) as client:
        with patch(
            "agent.workflow.LangGraphSDLCWorkflow.run", _mock_sdlc_run(_SDLC_SUCCESS)
        ) as mock_run:
            resp = client.post(
                "/api/v1/incidents",
                json={
                    "type": submission_type,
                    "title": f"Sample {submission_type}",
                    "description": f"This is a {submission_type} description.",
                    "severity": "P2",
                },
            )
            assert resp.status_code == 202, resp.text
            data = resp.json()
            assert data["status"] == "accepted"
            assert data["type"] == submission_type

            final = _wait_for_final_status(client, data["incident_id"])
            assert final["sdlc"]["status"] == "completed"
            # The background workflow ran exactly once per acceptance
            mock_run.assert_called_once()


def test_incident_payload_passes_submission_metadata_to_sdlc(monkeypatch):
    """The SDLC workflow receives the normalized submission payload."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    with _client_with_roles(["engineer"]) as client:
        captured = {}

        async def _capture_run(self, payload):
            captured["payload"] = payload
            return _SDLC_SUCCESS

        with patch("agent.workflow.LangGraphSDLCWorkflow.run", _capture_run):
            resp = client.post(
                "/api/v1/incidents",
                json={
                    "type": "feature",
                    "title": "Add OAuth scope",
                    "description": "Support offline_access scope.",
                    "severity": "P3",
                    "service": "svc-auth",
                    "source": "user",
                },
            )
            assert resp.status_code == 202
            final = _wait_for_final_status(client, resp.json()["incident_id"])
            assert final["status"] == "completed"

        assert captured["payload"]["issue"]["title"] == "Add OAuth scope"
        assert captured["payload"]["issue"]["body"] == "Support offline_access scope."
        assert captured["payload"]["submission"]["type"] == "feature"
        assert captured["payload"]["submission"]["severity"] == "P3"
        assert captured["payload"]["submission"]["service"] == "svc-auth"
        assert captured["payload"]["submission"]["source"] == "user"
        assert captured["payload"]["issue"]["labels"] == ["feature", "P3"]
        assert "issue_id" in captured["payload"]


# ---------------------------------------------------------------------------
# SDLC outcomes (completed vs pending HITL vs timeout vs failed)
# ---------------------------------------------------------------------------


def test_sdlc_completed_returns_pr_url(monkeypatch):
    """A successful SDLC run surfaces the PR URL through status polling."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    with _client_with_roles(["engineer"]) as client:
        with patch("agent.workflow.LangGraphSDLCWorkflow.run", _mock_sdlc_run(_SDLC_SUCCESS)):
            resp = client.post(
                "/api/v1/incidents",
                json={
                    "type": "bug",
                    "title": "Fix login",
                    "description": "Login fails under load.",
                    "severity": "P1",
                },
            )
            final = _wait_for_final_status(client, resp.json()["incident_id"])
            assert final["sdlc"]["status"] == "completed"
            assert final["sdlc"]["pull_request_url"].startswith("https://github.com/")


def test_sdlc_pending_hitl_returns_approval_card(monkeypatch):
    """High-risk patches surface pending_approval with an approval card."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    with _client_with_roles(["engineer"]) as client:
        with patch(
            "agent.workflow.LangGraphSDLCWorkflow.run", _mock_sdlc_run(_SDLC_PENDING_HITL)
        ):
            resp = client.post(
                "/api/v1/incidents",
                json={
                    "type": "bug",
                    "title": "Change schema",
                    "description": "Alter users table.",
                    "severity": "P1",
                },
            )
            final = _wait_for_final_status(client, resp.json()["incident_id"])
            assert final["sdlc"]["status"] == "pending_approval"
            card = final["sdlc"]["approval_card"]
            assert card["risk_tier"] == "high_risk"
            assert card["status"] == "pending_human_approval"
            assert "app/main.py" in card["affected_files"]


def test_sdlc_timeout_returns_timeout_status(monkeypatch):
    """SDLC workflow timeouts are surfaced as a timeout status."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    with _client_with_roles(["engineer"]) as client:

        async def _timeout_run(self, payload):
            raise asyncio.TimeoutError()

        with patch("agent.workflow.LangGraphSDLCWorkflow.run", _timeout_run):
            resp = client.post(
                "/api/v1/incidents",
                json={
                    "type": "bug",
                    "title": "Slow query",
                    "description": "Query times out.",
                    "severity": "P2",
                },
            )
            final = _wait_for_final_status(client, resp.json()["incident_id"])
            assert final["status"] == "timeout"
            assert "timed out" in final["message"]


def test_sdlc_unexpected_failure_is_captured_not_raised(monkeypatch):
    """A workflow exception becomes a 'failed' outcome instead of killing intake."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    with _client_with_roles(["engineer"]) as client:

        async def _boom_run(self, payload):
            raise RuntimeError("checkpoint backend exploded")

        with patch("agent.workflow.LangGraphSDLCWorkflow.run", _boom_run):
            resp = client.post(
                "/api/v1/incidents",
                json={
                    "type": "incident",
                    "title": "Broken worker",
                    "description": "Exercise the failure path.",
                    "severity": "P1",
                },
            )
            assert resp.status_code == 202
            final = _wait_for_final_status(client, resp.json()["incident_id"])
            assert final["status"] == "failed"
            assert "checkpoint backend exploded" in final["error"]


# ---------------------------------------------------------------------------
# Status endpoint behavior
# ---------------------------------------------------------------------------


def test_incident_status_unknown_id_returns_404(monkeypatch):
    """Unknown incident IDs yield 404 with a durable-history hint."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    with _client_with_roles(["engineer"]) as client:
        resp = client.get("/api/v1/sdlc/status/INC-DEADBEEF")
        assert resp.status_code == 404


def test_incident_status_requires_privileged_role(monkeypatch):
    """Guest roles cannot read incident status (403)."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    with _client_with_roles(["guest"]) as client:
        resp = client.get("/api/v1/sdlc/status/INC-DEADBEEF")
        assert resp.status_code == 403


def test_incidents_endpoint_exists(monkeypatch):
    """The /api/v1/incidents route is registered and accepts async (202)."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    with _client_with_roles(["engineer"]) as client:
        with patch("agent.workflow.LangGraphSDLCWorkflow.run", _mock_sdlc_run(_SDLC_SUCCESS)):
            resp = client.post(
                "/api/v1/incidents",
                json={
                    "type": "bug",
                    "title": "Smoke",
                    "description": "Smoke test.",
                    "severity": "P3",
                },
            )
            assert resp.status_code == 202
            _wait_for_final_status(client, resp.json()["incident_id"])
