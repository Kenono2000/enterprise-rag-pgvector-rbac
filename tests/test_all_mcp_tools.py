

# ---------------------------------------------------------------------------
# HTTP Transport Error Status Tests (/mcp)
# ---------------------------------------------------------------------------


def test_mcp_http_unauthenticated_or_bad_request():
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as client:
        resp = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert resp.status_code in (400, 401, 403, 406)


def test_mcp_http_not_found_returns_404():
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as client:
        resp = client.get("/mcp/nonexistent-endpoint")
        assert resp.status_code == 404
