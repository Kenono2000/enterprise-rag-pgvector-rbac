from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_health_and_healthz_disable_response_caching():
    health_response = client.get("/health")
    healthz_response = client.get("/healthz")

    assert health_response.status_code == 200
    assert health_response.json() == {"status": "healthy", "service": "enterprise-rag-pgvector-rbac"}
    assert health_response.headers["cache-control"] == "no-store"

    assert healthz_response.status_code == 200
    assert healthz_response.json() == {"status": "alive"}
    assert healthz_response.headers["cache-control"] == "no-store"
