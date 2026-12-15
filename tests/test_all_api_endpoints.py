

# ---------------------------------------------------------------------------
# Explicit HTTP Error Status Tests (401, 422)
# ---------------------------------------------------------------------------


def test_api_unauthenticated_returns_401():
    app.dependency_overrides.clear()
    with TestClient(app) as unauth_client:
        resp = unauth_client.post("/api/v1/query", json={"question": "No auth"})
        assert resp.status_code == 401


def test_api_invalid_payload_returns_422(client: TestClient):
    resp = client.post("/api/v1/query", json={"unexpected_field": "bad"})
    assert resp.status_code == 422
