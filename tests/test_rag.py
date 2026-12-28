"""
tests/test_rag.py
-----------------
Automated tests for FastAPI endpoints in app/main.py, including strict
extra='forbid' validation, sliding-window rate limiting, and token circuit breakers.
"""

from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.db.manager import DatabaseManager
from app.main import app
from app.rag.runtime import api_rate_limiter, api_token_breaker

client = TestClient(app)


@pytest.fixture(autouse=True)
def _reset_api_guardrails():
    api_rate_limiter.reset()
    api_token_breaker.reset()
    with patch.object(
        DatabaseManager,
        "check_token_limit",
        new_callable=AsyncMock,
        return_value=(True, 0, 50000, True, None),
    ), patch.object(
        DatabaseManager,
        "record_token_consumption",
        new_callable=AsyncMock,
    ):
        yield
    api_rate_limiter.reset()
    api_token_breaker.reset()


def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_query_unauthorized_when_require_google_true(monkeypatch):
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "true")
    response = client.post("/api/v1/query", json={"question": "What are Q3 results?"})
    assert response.status_code == 401
    assert "Authorization header with a Google ID token is required" in response.json()["detail"]


def test_query_rejects_extra_fields_with_422(monkeypatch):
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    response = client.post(
        "/api/v1/query",
        json={"question": "What are the standards?", "unexpected_param": "injected"},
    )
    assert response.status_code == 422


def test_query_rate_limiter_and_token_circuit_breaker(monkeypatch):
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    orig_req_max = api_token_breaker.max_tokens_per_request
    try:
        api_token_breaker.max_tokens_per_request = 3
        response = client.post(
            "/api/v1/query",
            json={"question": "This question has many more than three tokens in it"},
            headers={"X-User-Roles": '["engineer"]'},
        )
        assert response.status_code == 429
        assert "Token circuit breaker tripped" in response.json()["detail"]
    finally:
        api_token_breaker.max_tokens_per_request = orig_req_max


def test_query_with_legacy_header_when_require_google_false(monkeypatch):
    from app.main import UserIdentity, app, get_current_user

    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    monkeypatch.setenv("RAG_STRICT_GROUNDING_GATE", "false")
    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user,
        lambda: UserIdentity(sub="test-user", roles=["engineer"]),
    )
    with patch("app.api.rag.generate_embedding", new_callable=AsyncMock) as mock_emb, \
         patch("app.main.DatabaseManager.hybrid_search", new_callable=AsyncMock) as mock_search, \
         patch("app.api.rag.chat_completion", new_callable=AsyncMock) as mock_llm:

        mock_emb.return_value = [0.1] * 1536
        mock_search.return_value = [
            {
                "document_id": "doc1",
                "title": "Engineering Standards",
                "content": "Standard guidelines",
                "allowed_roles": ["engineer"],
                "similarity": 0.88,
            }
        ]
        mock_llm.return_value = "Follow the standards. [Doc: Engineering Standards, Chunk 0]"

        response = client.post(
            "/api/v1/query",
            json={"question": "What are the standards?"},
            headers={"X-User-Roles": '["engineer"]'},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["answer"] == "Follow the standards. [Doc: Engineering Standards, Chunk 0]"
        assert len(data["citations"]) == 1
        assert data["citations"][0]["document_id"] == "doc1"
        assert data["authorized_roles_evaluated"] == ["engineer"]


def test_query_with_verified_google_token(monkeypatch):
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "true")
    with patch("app.auth.dependencies.verify_google_token") as mock_verify, \
         patch("app.auth.dependencies.extract_roles") as mock_extract, \
         patch("app.api.rag.generate_embedding", new_callable=AsyncMock) as mock_emb, \
         patch("app.main.DatabaseManager.hybrid_search", new_callable=AsyncMock) as mock_search, \
         patch("app.api.rag.chat_completion", new_callable=AsyncMock) as mock_llm:

        mock_verify.return_value = {"sub": "google-user-123", "email": "alice@acme.com"}
        mock_extract.return_value = ["finance_executive"]
        mock_emb.return_value = [0.1] * 1536
        mock_search.return_value = [
            {
                "document_id": "audit-q3",
                "title": "Q3 Financial Audit",
                "content": "Margins were 24%",
                "allowed_roles": ["finance_executive"],
                "similarity": 0.95,
            }
        ]
        mock_llm.return_value = "Q3 margins were 24%. [Doc: Q3 Financial Audit, Chunk 0]"

        response = client.post(
            "/api/v1/query",
            json={"question": "What were the margins?"},
            headers={"Authorization": "Bearer fake.verified.token"},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["answer"] == "Q3 margins were 24%. [Doc: Q3 Financial Audit, Chunk 0]"
        assert data["confidence_score"] == 0.95
        assert data["authorized_roles_evaluated"] == ["finance_executive"]


def test_query_with_thinking_budget_zero(monkeypatch):
    """thinking_budget=0 uses default context budget (fast mode)."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    monkeypatch.setenv("RAG_STRICT_GROUNDING_GATE", "false")
    with patch("app.api.rag.generate_embedding", new_callable=AsyncMock) as mock_emb, \
         patch("app.main.DatabaseManager.hybrid_search", new_callable=AsyncMock) as mock_search, \
         patch("app.api.rag.chat_completion", new_callable=AsyncMock) as mock_llm:

        mock_emb.return_value = [0.1] * 1536
        mock_search.return_value = [
            {
                "document_id": "doc1",
                "title": "Engineering Standards",
                "content": "Standard guidelines",
                "allowed_roles": ["engineer"],
                "similarity": 0.88,
            }
        ]
        mock_llm.return_value = "Follow the standards. [Doc: Engineering Standards, Chunk 0]"

        response = client.post(
            "/api/v1/query",
            json={"question": "What are the standards?", "thinking_budget": 0},
            headers={"X-User-Roles": '["engineer"]'},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["answer"] == "Follow the standards. [Doc: Engineering Standards, Chunk 0]"


def test_query_with_thinking_budget_high(monkeypatch):
    """thinking_budget > 0 scales context token budget for deeper reasoning."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    monkeypatch.setenv("RAG_STRICT_GROUNDING_GATE", "false")
    with patch("app.api.rag.generate_embedding", new_callable=AsyncMock) as mock_emb, \
         patch("app.main.DatabaseManager.hybrid_search", new_callable=AsyncMock) as mock_search, \
         patch("app.api.rag.chat_completion", new_callable=AsyncMock) as mock_llm:

        mock_emb.return_value = [0.1] * 1536
        mock_search.return_value = [
            {
                "document_id": "doc1",
                "title": "Engineering Standards",
                "content": "Standard guidelines",
                "allowed_roles": ["engineer"],
                "similarity": 0.88,
            }
        ]
        mock_llm.return_value = "Follow the standards. [Doc: Engineering Standards, Chunk 0]"

        response = client.post(
            "/api/v1/query",
            json={"question": "What are the standards?", "thinking_budget": 32000},
            headers={"X-User-Roles": '["engineer"]'},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["answer"] == "Follow the standards. [Doc: Engineering Standards, Chunk 0]"


def test_query_thinking_budget_rejected_above_max(monkeypatch):
    """thinking_budget above 128000 is rejected with 422."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    response = client.post(
        "/api/v1/query",
        json={"question": "What are the standards?", "thinking_budget": 200000},
        headers={"X-User-Roles": '["engineer"]'},
    )
    assert response.status_code == 422


def test_query_thinking_budget_negative_rejected(monkeypatch):
    """Negative thinking_budget is rejected with 422."""
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    response = client.post(
        "/api/v1/query",
        json={"question": "What are the standards?", "thinking_budget": -1},
        headers={"X-User-Roles": '["engineer"]'},
    )
    assert response.status_code == 422


def test_query_redacts_secrets_and_records_triad_and_audit(monkeypatch):
    """Verify /api/v1/query redacts accidental secrets and records triad + audit telemetry."""
    from app.observability import tracer

    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    monkeypatch.setenv("RAG_STRICT_GROUNDING_GATE", "false")
    aws_dummy = "AKIA" + "1234567890ABCDEF"
    with patch("app.api.rag.generate_embedding", new_callable=AsyncMock) as mock_emb, \
         patch("app.main.DatabaseManager.hybrid_search", new_callable=AsyncMock) as mock_search, \
         patch("app.api.rag.chat_completion", new_callable=AsyncMock) as mock_llm, \
         patch(
             "app.main.DatabaseManager.record_rag_access_audit",
             new_callable=AsyncMock
         ) as mock_audit:

        mock_emb.return_value = [0.1] * 1536
        mock_search.return_value = [
            {
                "document_id": "doc-sec",
                "title": "Engineering Standards",
                "chunk_index": 0,
                "content": "Never hardcode credentials in Engineering Standards.",
                "allowed_roles": ["engineer"],
                "similarity": 0.92,
            }
        ]
        mock_llm.return_value = f"Never expose {aws_dummy} [Doc: Engineering Standards, Chunk 0]."

        response = client.post(
            "/api/v1/query",
            json={"question": "What are the Engineering Standards on credentials?"},
            headers={"X-User-Roles": '["engineer"]'},
        )
        assert response.status_code == 200
        answer = response.json()["answer"]
        assert aws_dummy not in answer
        assert "[REDACTED:SEC002]" in answer
        assert mock_audit.called
        recent_events = [m.get("event") for m in tracer.get_recent_metrics(limit=15)]
        assert "rag_triad_evaluation" in recent_events
        assert "rag_access_audit" in recent_events
