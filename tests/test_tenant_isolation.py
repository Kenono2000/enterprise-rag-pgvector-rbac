"""Tests for multi-tenant isolation beyond role arrays (tenant_id claims, SQL, and RLS)."""

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.auth.claims import claims_from_payload
from app.db.manager import DatabaseManager


class _FakeConn:
    def __init__(self, rows=None):
        self.executed = []
        self.fetched = []
        self._rows = rows or []

    async def execute(self, sql, *args):
        self.executed.append((sql, args))

    async def fetch(self, sql, *args):
        self.fetched.append((sql, args))
        return self._rows


class _FakePool:
    def __init__(self, conn):
        self._conn = conn

    def acquire(self):
        conn = self._conn

        class _Ctx:
            async def __aenter__(self):
                return conn

            async def __aexit__(self, exc_type, exc, tb):
                return False

        return _Ctx()


def test_claims_extract_tenant_id_variants_and_default():
    """Verify claims_from_payload normalizes tenant_id, tid, org_id, and defaults to 'default'."""
    c1 = claims_from_payload({"sub": "u1", "roles": ["engineer"], "tenant_id": "  ACME-Corp  "})
    assert c1.tenant_id == "acme-corp"

    c2 = claims_from_payload({"sub": "u2", "roles": ["engineer"], "tid": "Tenant-42"})
    assert c2.tenant_id == "tenant-42"

    c3 = claims_from_payload({"sub": "u3", "roles": ["engineer"], "org_id": "Org_Beta"})
    assert c3.tenant_id == "org_beta"

    c_default = claims_from_payload({"sub": "u4", "roles": ["engineer"]})
    assert c_default.tenant_id == "default"


def test_sanitize_tenant_id_fail_closed():
    """Invalid or injection-like tenant IDs must fail closed to ''."""
    assert DatabaseManager.sanitize_tenant_id(None) == "default"
    assert DatabaseManager.sanitize_tenant_id("acme-prod_1.us") == "acme-prod_1.us"
    assert DatabaseManager.sanitize_tenant_id("") == ""
    assert DatabaseManager.sanitize_tenant_id("acme'; DROP TABLE documents;--") == ""
    assert DatabaseManager.sanitize_tenant_id("bad tenant/id") == ""


@pytest.mark.asyncio
async def test_secure_search_enforces_tenant_id_sql_and_rls():
    """secure_search must bind d.tenant_id = $4 and configure app.current_tenant_id."""
    conn = _FakeConn(rows=[])
    pool = _FakePool(conn)
    with patch.object(DatabaseManager, "get_pool", new=AsyncMock(return_value=pool)):
        await DatabaseManager.secure_search(
            [0.1] * 1536, ["engineer"], limit=5, tenant_id="tenant-alpha"
        )

    assert len(conn.fetched) == 1
    sql, args = conn.fetched[0]
    assert "d.tenant_id = $4" in sql
    assert args[1] == ["engineer"]
    assert args[3] == "tenant-alpha"
    assert any(
        "app.current_tenant_id" in call_sql and call_args[0] == "tenant-alpha"
        for call_sql, call_args in conn.executed
    )


@pytest.mark.asyncio
async def test_hybrid_search_and_list_documents_bind_tenant_id():
    """hybrid_search and list_documents must bind d.tenant_id and short-circuit on invalid tenant.
    """
    conn = _FakeConn(rows=[])
    pool = _FakePool(conn)
    with patch.object(DatabaseManager, "get_pool", new=AsyncMock(return_value=pool)):
        await DatabaseManager.hybrid_search(
            "rag query", [0.1] * 1536, ["engineer"], limit=5, tenant_id="tenant-beta"
        )
        await DatabaseManager.list_documents(
            user_roles=["engineer"], limit=10, tenant_id="tenant-beta"
        )

    assert len(conn.fetched) == 2
    hybrid_sql, hybrid_args = conn.fetched[0]
    assert "d.tenant_id = $9" in hybrid_sql
    # Positional binding: the fused query takes 10 args ($1..$10); tenant is $9
    # (index 8) and the embedding model was appended later as $10 (index 9), so
    # asserting on the LAST arg would silently rot whenever the signature grows.
    assert hybrid_args[8] == "tenant-beta"
    assert hybrid_args[9] == DatabaseManager._active_embedding_model()

    list_sql, list_args = conn.fetched[1]
    assert "d.tenant_id = $4" in list_sql
    assert list_args[3] == "tenant-beta"


@pytest.mark.asyncio
async def test_invalid_tenant_short_circuits_without_db_pool():
    """Invalid tenant_id must fail closed without acquiring a DB connection."""
    mock_pool = MagicMock()
    with patch.object(DatabaseManager, "get_pool", new=AsyncMock(return_value=mock_pool)):
        assert await DatabaseManager.secure_search(
            [0.1] * 1536,
            ["engineer"],
            tenant_id="bad;sql"
        ) == []
        assert await DatabaseManager.hybrid_search(
            "q",
            [0.1] * 1536,
            ["engineer"],
            tenant_id=""
        ) == []
        assert await DatabaseManager.list_documents(["engineer"], tenant_id="bad tenant") == []
    mock_pool.acquire.assert_not_called()


def test_schema_sql_defines_tenant_column_index_and_rls():
    """migration/schema.sql and deploy_multi_tenant_rls.sql must define tenant_id + RLS."""
    migration_dir = Path(__file__).resolve().parent.parent / "migration"
    for filename in ("schema.sql", "deploy_multi_tenant_rls.sql"):
        sql = (migration_dir / filename).read_text(encoding="utf-8")
        assert "DROP TABLE" not in sql.upper()
        assert "tenant_id VARCHAR(128) NOT NULL DEFAULT 'default'" in sql
        assert "idx_documents_tenant_id" in sql
        assert "app.current_tenant_id" in sql
        assert "ADD COLUMN IF NOT EXISTS tenant_id" in sql
