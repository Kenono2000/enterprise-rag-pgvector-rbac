from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_and_healthz_disable_response_caching():
    health_response = client.get("/health")
    healthz_response = client.get("/healthz")

    assert health_response.status_code == 200
    assert health_response.json() == {
        "status": "healthy",
        "service": "enterprise-rag-pgvector-rbac",
    }
    assert health_response.headers["cache-control"] == "no-store"

    assert healthz_response.status_code == 200
    assert healthz_response.json() == {"status": "alive"}
    assert healthz_response.headers["cache-control"] == "no-store"


def test_readyz_disables_response_caching():
    with patch(
        "app.main.DatabaseManager.check_readiness",
        new_callable=AsyncMock,
        return_value={"database": "ok", "pgvector": "ok"},
    ):
        readyz_response = client.get("/readyz")

    assert readyz_response.status_code == 200
    assert readyz_response.json() == {"status": "ready", "database": "ok", "pgvector": "ok"}
    assert readyz_response.headers["cache-control"] == "no-store"

    with patch(
        "app.main.DatabaseManager.check_readiness",
        new_callable=AsyncMock,
        side_effect=RuntimeError("db down"),
    ):
        readyz_err = client.get("/readyz")

    assert readyz_err.status_code == 503
    assert readyz_err.headers["cache-control"] == "no-store"


def test_health_emits_x_request_id_header():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "healthy", "service": "enterprise-rag-pgvector-rbac"}
    assert response.headers.get("x-request-id")

    echoed = client.get("/health", headers={"X-Request-ID": "req-trace-123"})
    assert echoed.status_code == 200
    assert echoed.headers.get("x-request-id") == "req-trace-123"


def test_health_emits_security_headers():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "no-referrer"


def test_health_emits_security_headers_case_insensitive():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
