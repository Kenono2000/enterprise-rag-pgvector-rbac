"""
tests/test_incident_intake_sdlc.py
-----------------------------------
End-to-end coverage for the unified incident intake workflow:

POST /api/v1/incidents  (bug / feature / incident) -> LangGraphSDLCWorkflow

Every submission type (bug, feature, incident) automatically triggers the
SDLC patch pipeline: propose -> apply -> audit -> test -> repair -> PR
-> HITL (high-risk files). The old incident_agent package has been removed;
this suite replaces its test coverage.

All tests are hermetic/offline: LangGraphSDLCWorkflow.run is mocked so no
network, GitHub API, or LLM calls are made.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.main import app

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _client_with_roles(roles: list[str]) -> TestClient:
    """Build a TestClient with the dev X-User-Roles auth header."""
    return TestClient(app, headers={"X-User-Roles": str(roles).replace("'", '"')})


def _mock_sdlc_run(return_value: dict) -> AsyncMock:
    return AsyncMock(return_value=return_value)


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
        resp = client.post(
            "/api/v1/incidents",
            json={
                "type": "bug",
                "title": "Null pointer in payments",
                "description": "Payment service crashes on null input.",
                "severity": "P1",
            },
        )
        assert resp.status_code == 401


def test_submit_incident_forbidden_role(monkeypatch):
    """Roles without engineer/admin/executive must be rejected (403)."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    client = _client_with_roles(["guest"])
    with patch("agent.workflow.LangGraphSDLCWorkflow.run", _mock_sdlc_run(_SDLC_SUCCESS)):
        resp = client.post(
            "/api/v1/incidents",
            json={
                "type": "bug",
                "title": "Null pointer in payments",
                "description": "Payment service crashes on null input.",
                "severity": "P1",
            },
        )
        assert resp.status_code == 403


@pytest.mark.parametrize("allowed_role", ["engineer", "admin", "executive"])
def test_submit_incident_allowed_roles(monkeypatch, allowed_role):
    """Engineer, admin, and executive may submit incidents."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    client = _client_with_roles([allowed_role])
    with patch("agent.workflow.LangGraphSDLCWorkflow.run", _mock_sdlc_run(_SDLC_SUCCESS)):
        resp = client.post(
            "/api/v1/incidents",
            json={
                "type": "bug",
                "title": "Null pointer in payments",
                "description": "Payment service crashes on null input.",
                "severity": "P1",
                "service": "svc-payments",
                "source": "alert",
            },
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["status"] == "accepted"
        assert data["type"] == "bug"
        assert data["sdlc"]["status"] == "completed"
        assert data["sdlc"]["pull_request_url"] == "https://github.com/org/repo/pull/42"


# ---------------------------------------------------------------------------
# Request validation
# ---------------------------------------------------------------------------


def test_submit_incident_missing_required_fields(monkeypatch):
    """Missing title/description must return 422."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    client = _client_with_roles(["engineer"])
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
    client = _client_with_roles(["engineer"])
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
    client = _client_with_roles(["engineer"])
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
    client = _client_with_roles(["engineer"])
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
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["status"] == "accepted"
        assert data["type"] == submission_type
        assert data["sdlc"]["status"] == "completed"
        # The workflow was invoked exactly once
        mock_run.assert_called_once()


def test_incident_payload_passes_submission_metadata_to_sdlc(monkeypatch):
    """The SDLC workflow receives the normalized submission payload."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    client = _client_with_roles(["engineer"])
    captured = {}

    async def _capture_run(self, payload):
        captured["payload"] = payload
        return _SDLC_SUCCESS

    with patch("agent.workflow.LangGraphSDLCWorkflow.run", _capture_run):
        client.post(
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

    assert captured["payload"]["issue"]["title"] == "Add OAuth scope"
    assert captured["payload"]["issue"]["body"] == "Support offline_access scope."
    assert captured["payload"]["submission"]["type"] == "feature"
    assert captured["payload"]["submission"]["severity"] == "P3"
    assert captured["payload"]["submission"]["service"] == "svc-auth"
    assert captured["payload"]["submission"]["source"] == "user"
    assert captured["payload"]["issue"]["labels"] == ["feature", "P3"]
    assert "issue_id" in captured["payload"]


# ---------------------------------------------------------------------------
# SDLC outcomes (completed vs pending HITL vs timeout)
# ---------------------------------------------------------------------------


def test_sdlc_completed_returns_pr_url(monkeypatch):
    """A successful SDLC run returns the PR URL and completed status."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    client = _client_with_roles(["engineer"])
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
        data = resp.json()
        assert data["sdlc"]["status"] == "completed"
        assert data["sdlc"]["pull_request_url"].startswith("https://github.com/")


def test_sdlc_pending_hitl_returns_approval_card(monkeypatch):
    """High-risk patches return pending_approval with an approval card."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    client = _client_with_roles(["engineer"])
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
        data = resp.json()
        assert data["status"] == "accepted"
        assert data["sdlc"]["status"] == "pending_approval"
        card = data["sdlc"]["approval_card"]
        assert card["risk_tier"] == "high_risk"
        assert card["status"] == "pending_human_approval"
        assert "app/main.py" in card["affected_files"]


def test_sdlc_timeout_returns_timeout_status(monkeypatch):
    """SDLC workflow timeouts are surfaced as a timeout status."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    client = _client_with_roles(["engineer"])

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
        data = resp.json()
        assert data["status"] == "timeout"
        assert "timed out" in data["message"]


# ---------------------------------------------------------------------------
# Endpoint is registered (no 404)
# ---------------------------------------------------------------------------


def test_incidents_endpoint_exists(monkeypatch):
    """The /api/v1/incidents route is registered and not a 404."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    client = _client_with_roles(["engineer"])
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
        assert resp.status_code != 404
