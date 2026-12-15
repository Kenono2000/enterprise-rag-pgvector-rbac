

from fastapi.testclient import TestClient

from app.main import app

# ---------------------------------------------------------------------------
# Explicit HTTP Error Status Tests (401, 422)
# ---------------------------------------------------------------------------


def test_api_unauthenticated_returns_401():
    app.dependency_overrides.clear()
    with TestClient(app) as unauth_client:
        resp = unauth_client.post("/api/v1/query", json={"question": "No auth"})
        assert resp.status_code == 401


def test_api_invalid_payload_returns_422(monkeypatch):
    monkeypatch.setenv("REQUIRE_GOOGLE_AUTH", "false")
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/query",
            json={"unexpected_field": "bad"},
            headers={"X-User-Roles": '["engineer"]'},
        )
        assert resp.status_code == 422
