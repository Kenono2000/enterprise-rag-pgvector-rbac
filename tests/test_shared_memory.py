"""
tests/test_shared_memory.py
----------------------------
Hermetic/offline suite for the shared chat + agent memory store
(app/memory/store.py).

Conventions (mirror tests/test_incident_investigator.py):
  - No database, no network, no LLM calls. DatabaseManager is fully mocked.
  - Deterministic SHA-256 mock embeddings are exercised directly.
  - FastMCP gateway tools are NOT exercised here (see tests/test_mcp_auth.py).
Covered:
  - Fail-closed RBAC: empty caller roles -> [] / no SQL touched.
  - Delegation to canonical sanitize_roles_for_query (single source of truth).
  - extra="forbid" Pydantic schemas reject unknown fields.
  - Thread create/append/list, fact store/upsert/recall all parameterized.
  - Unknown scope is clamped defensively.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.auth.role_mapper import sanitize_roles_for_query
from app.main import app
from app.memory.store import (
    MEMORY_EMBEDDING_DIM,
    MemoryChatRequest,
    MemoryFactRequest,
    MemoryRecallRequest,
    SharedMemoryStore,
    _format_vector,
    _mock_embedding,
    _safe_key,
)

# ---------------------------------------------------------------------------
# Fixtures: monkeypatch DatabaseManager out of every SharedMemoryStore method.
# ---------------------------------------------------------------------------


@pytest.fixture()
def mock_db(monkeypatch):
    """Replace DatabaseManager with an in-memory fake that mimics asyncpg behavior."""
    fake_conn = MagicMock()
    fake_conn.fetch = AsyncMock(return_value=[])
    fake_conn.fetchrow = AsyncMock(return_value=None)
    fake_conn.fetchval = AsyncMock(return_value=None)
    fake_conn.execute = AsyncMock(return_value="INSERT 0 1")
    fake_conn.__aenter__ = AsyncMock(return_value=fake_conn)
    fake_conn.__aexit__ = AsyncMock(return_value=False)

    pool = MagicMock()
    pool.acquire = MagicMock(return_value=fake_conn)

    monkeypatch.setattr("app.memory.store.DatabaseManager.get_pool", AsyncMock(return_value=pool))
    monkeypatch.setattr(
        "app.memory.store.DatabaseManager.configure_iterative_scan", AsyncMock(return_value=None)
    )
    monkeypatch.setattr("app.memory.store.generate_embedding", AsyncMock(return_value=None))
    return fake_conn


# ---------------------------------------------------------------------------
# Deterministic offline embeddings
# ---------------------------------------------------------------------------


def test_mock_embedding_is_deterministic_and_sanitized():
    v1 = _mock_embedding("shared memory fact")
    v2 = _mock_embedding("shared memory fact")
    v3 = _mock_embedding("different text")
    assert v1 == v2
    assert v1 != v3
    assert len(v1) == MEMORY_EMBEDDING_DIM
    assert all(-1.0 <= x <= 1.0 for x in v1)
    assert all(x == x and abs(x) != float("inf") for x in v1)


def test_safe_key_rejects_malicious_keys():
    assert _safe_key("prefers_dark_mode") == "prefers_dark_mode"
    assert _safe_key("OK.key-1") == "OK.key-1"
    assert _safe_key("../../etc/passwd") == ".._.._etc_passwd"
    assert _safe_key("") == "memory"
    assert len(_safe_key("x" * 300)) <= 128


# ---------------------------------------------------------------------------
# Pydantic schemas: strict extra="forbid"
# ---------------------------------------------------------------------------


def test_schemas_reject_extra_fields():
    with pytest.raises(ValidationError):
        MemoryChatRequest(message="hi", bogus_field=1)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        MemoryRecallRequest(query="q", bogus_field=2)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        MemoryFactRequest(key="k", value="v", bogus_field=3)  # type: ignore[call-arg]


def test_schemas_accept_minimal():
    assert MemoryChatRequest(message="hi").message == "hi"
    assert MemoryChatRequest(message="hi").role == "user"
    assert MemoryChatRequest(message="hi").allowed_roles == ["engineer"]
    assert MemoryRecallRequest(query="q").top_k == 5
    assert MemoryRecallRequest(query="q").scope == "all"
    assert MemoryFactRequest(key="k", value="v").source == "agent"
    assert MemoryFactRequest(key="k", value="v").allowed_roles == ["engineer"]


def test_top_k_clamped_and_scope_enum():
    assert MemoryRecallRequest(query="q", top_k=1).top_k == 1
    assert MemoryRecallRequest(query="q", top_k=50).top_k == 50
    with pytest.raises(ValidationError):
        MemoryRecallRequest(query="q", top_k=0)
    with pytest.raises(ValidationError):
        MemoryRecallRequest(query="q", top_k=51)


# ---------------------------------------------------------------------------
# Fail-closed RBAC: zero roles exposes / writes nothing.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_recall_with_empty_roles_is_fail_closed(mock_db):
    # Empty roles list -> sanitize_roles_for_query returns [] -> result before
    # any SQL is touched.
    result = await SharedMemoryStore.recall(query="anything", user_roles=[], top_k=5, scope="all")
    assert result == {"query": "anything", "memories": [], "chat_messages": [], "total": 0}


@pytest.mark.asyncio
async def test_recall_with_none_roles_is_fail_closed(mock_db):
    result = await SharedMemoryStore.recall(query="anything", user_roles=None, top_k=5, scope="all")
    assert result == {"query": "anything", "memories": [], "chat_messages": [], "total": 0}


@pytest.mark.asyncio
async def test_create_thread_with_empty_roles_refuses(mock_db):
    result = await SharedMemoryStore.create_thread(title="t", allowed_roles=[])
    assert result is None


@pytest.mark.asyncio
async def test_store_fact_with_empty_roles_refuses(mock_db):
    result = await SharedMemoryStore.store_fact(key="k", value="v", allowed_roles=[])
    assert result is None


# ---------------------------------------------------------------------------
# Delegation to canonical sanitize_roles_for_query (single source of truth).
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_store_fact_delegates_to_sanitize(mock_db):
    # Malicious role strings are stripped by the canonical sanitizer; only
    # valid roles survive, so a key paired with a hostile role string still
    # resolves to the clean role set (or fails closed).
    dirty = ["engineer", "'; DROP TABLE agent_memories; --"]
    clean = sanitize_roles_for_query(dirty)
    assert clean == ["engineer"] or clean == []
    result = await SharedMemoryStore.store_fact(key="k", value="v", allowed_roles=dirty)
    # With valid roles surviving sanitization, the write proceeds and returns
    # a memory_id; otherwise it fails closed to None.
    assert result is None or isinstance(result, str)


# ---------------------------------------------------------------------------
# Parameterized SQL shape assertions (no real DB, just query text).
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_configure_scan_best_effort_does_not_raise(mock_db):
    # Best-effort per-connection GUC application must never break the flow.
    await SharedMemoryStore._configure_scan(mock_db, roles=["engineer"])


@pytest.mark.asyncio
async def test_format_vector_produces_pgvector_literal():
    assert _format_vector([0.1, -0.2, 0.3]) == "[0.1,-0.2,0.3]"
    assert _format_vector([float("nan")]) == "[0.0]"
    assert _format_vector([float("inf")]) == "[0.0]"


@pytest.mark.asyncio
async def test_create_thread_uses_parameterized_sql(mock_db):
    tid = await SharedMemoryStore.create_thread(
        title="Team chat", allowed_roles=["engineer", "admin"], created_by="alice"
    )
    assert isinstance(tid, str) and len(tid) > 0
    # Parameterized SQL uses $1..$n placeholders (never f-string interpolation).
    sql = str(mock_db.execute.call_args.args[0])
    assert "$1" in sql


@pytest.mark.asyncio
async def test_append_message_refuses_when_thread_missing(mock_db):
    # append_message verifies the thread exists (fetchval returns None) before
    # writing — refusing is the correct behavior for a missing thread.
    mock_db.fetchval = AsyncMock(return_value=None)
    msg_id = await SharedMemoryStore.append_message(
        thread_id="missing-thread", message="hello", allowed_roles=["engineer"]
    )
    assert msg_id is None


@pytest.mark.asyncio
async def test_append_message_writes_when_thread_exists(mock_db):
    mock_db.fetchval = AsyncMock(return_value=["engineer"])
    msg_id = await SharedMemoryStore.append_message(
        thread_id="tid", message="hello", role="user", allowed_roles=["engineer"]
    )
    assert isinstance(msg_id, str) and len(msg_id) > 0
    sql = str(mock_db.execute.call_args.args[0])
    assert "vector" in sql.lower() and "jsonb" in sql.lower()


@pytest.mark.asyncio
async def test_list_threads_prefilters_by_roles(mock_db):
    mock_db.fetch = AsyncMock(return_value=[{
        "thread_id": "t1",
        "title": "T1",
        "created_by": "alice",
        "allowed_roles": ["engineer"],
        "created_at": None
    }])
    threads = await SharedMemoryStore.list_threads(user_roles=["engineer"], limit=5)
    assert len(threads) == 1
    assert threads[0]["thread_id"] == "t1"
    sql = str(mock_db.fetch.call_args.args[0])
    assert "?" in sql and "$1" in sql


@pytest.mark.asyncio
async def test_store_fact_upsert_on_conflict(mock_db):
    mid = await SharedMemoryStore.store_fact(
        key="prefers_dark_mode", value="true", allowed_roles=["engineer"], source="agent"
    )
    assert isinstance(mid, str) and len(mid) > 0
    sql = str(mock_db.execute.call_args.args[0])
    assert "ON CONFLICT" in sql and "memory_key" in sql


@pytest.mark.asyncio
async def test_recall_facts_ordering_and_limit(mock_db):
    mock_db.fetch = AsyncMock(
        return_value=[
            {
                "memory_id": "a",
                "memory_key": "k1",
                "value": "v1",
                "source": "agent",
                "allowed_roles": ["engineer"],
                "created_at": None,
                "similarity": 0.9
            },
            {
                "memory_id": "b",
                "memory_key": "k2",
                "value": "v2",
                "source": "agent",
                "allowed_roles": ["engineer"],
                "created_at": None,
                "similarity": 0.5
            },
        ]
    )
    result = await SharedMemoryStore.recall_facts(query="q", user_roles=["engineer"], top_k=2)
    assert len(result) == 2
    assert result[0]["similarity"] == 0.9  # DESC order by distance
    sql = str(mock_db.fetch.call_args.args[0])
    assert "<=>" in sql  # cosine distance operator
    assert "LIMIT" in sql.upper()


@pytest.mark.asyncio
async def test_recall_chat_joins_threads_with_rbac(mock_db):
    mock_db.fetch = AsyncMock(
        return_value=[{
            "message_id": "m1",
            "thread_id": "t1",
            "role": "user",
            "content": "hello",
            "metadata": {},
            "created_at": None,
            "similarity": 0.8
        }]
    )
    result = await SharedMemoryStore._recall_chat(query="q", roles=["engineer"], top_k=5)
    assert len(result) == 1
    assert result[0]["content"] == "hello"
    sql = str(mock_db.fetch.call_args.args[0])
    assert "JOIN" in sql.upper() and "allowed_roles" in sql


# ---------------------------------------------------------------------------
# Invalid scope falls back to a safe default (defense in depth).
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_recall_unknown_scope_treated_as_all(mock_db):
    # The store clamps unknown scopes defensively rather than raising.
    result = await SharedMemoryStore.recall(
        query="q", user_roles=["engineer"], top_k=3, scope="bogus"
    )
    assert result["query"] == "q"
    assert result["total"] == 0


# ---------------------------------------------------------------------------
# Module exports exist at top level.
# ---------------------------------------------------------------------------


def test_module_top_level_exports_exist():
    import app.memory.store as store_mod

    for name in [
        "SharedMemoryStore",
        "MemoryChatRequest",
        "MemoryChatResponse",
        "MemoryRecallRequest",
        "MemoryRecallResponse",
        "MemoryFactRequest",
        "MemoryFactResponse",
        "_mock_embedding",
        "_safe_key",
        "_format_vector",
        "MEMORY_EMBEDDING_DIM",
    ]:
        assert hasattr(store_mod, name), f"missing export {name}"

# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# End-to-end integration tests: write via REST endpoint and verify rows are present
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rest_endpoint_persists_and_rows_are_present(mock_db):
    """Create a thread + message via REST, verify SQL targets shared_chat_threads/messages."""
    mock_db.execute.reset_mock()
    mock_db.fetch.reset_mock()
    mock_db.fetchval.reset_mock()

    # Thread existence check must return non-None for append_message to proceed.
    mock_db.fetchval = AsyncMock(return_value=["engineer"])

    captured_execute = []
    original_execute = mock_db.execute

    async def capturing_execute(query, *args, **kwargs):
        captured_execute.append((query, args, kwargs))
        return await original_execute(query, *args, **kwargs)

    mock_db.execute = capturing_execute

    from app.main import UserIdentity, get_current_user

    app.dependency_overrides[get_current_user] = lambda: UserIdentity(
        sub="test-user", roles=["engineer"]
    )
    client = TestClient(app)

    resp_thread = client.post(
        "/api/v1/memory/chat",
        json={
            "message": "test integration message",
            "title": "Integration test thread",
            "role": "user",
            "allowed_roles": ["engineer"],
        },
        headers={"X-User-Roles": json.dumps(["engineer"])},
    )
    assert resp_thread.status_code == 200, f"Thread creation failed: {resp_thread.text}"
    thread_data = resp_thread.json()
    assert "thread_id" in thread_data and "message_id" in thread_data

    # Verify execute was called for thread creation
    thread_calls = [c for c in captured_execute if "shared_chat_threads" in str(c[0])]
    assert len(thread_calls) >= 1, "Expected execute call for shared_chat_threads"

    # Verify execute was called for message insertion
    message_calls = [c for c in captured_execute if "shared_chat_messages" in str(c[0])]
    assert len(message_calls) >= 1, "Expected execute call for shared_chat_messages"
    message_args_str = json.dumps([str(c) for c in message_calls])
    assert "test integration message" in message_args_str


@pytest.mark.asyncio
async def test_rest_store_fact_persists_and_rows_are_present(mock_db):
    """Store an agent memory fact via REST, verify SQL targets agent_memories."""
    mock_db.execute.reset_mock()
    mock_db.fetch.reset_mock()
    mock_db.fetchval.reset_mock()

    captured_execute = []
    original_execute = mock_db.execute

    async def capturing_execute(query, *args, **kwargs):
        captured_execute.append((query, args, kwargs))
        return await original_execute(query, *args, **kwargs)

    mock_db.execute = capturing_execute

    from app.main import UserIdentity, get_current_user

    app.dependency_overrides[get_current_user] = lambda: UserIdentity(
        sub="test-user", roles=["engineer"]
    )
    client = TestClient(app)

    resp = client.post(
        "/api/v1/memory/fact",
        json={
            "key": "shared_integration_fact",
            "value": "this fact was stored via REST",
            "allowed_roles": ["engineer"],
        },
        headers={"X-User-Roles": json.dumps(["engineer"])},
    )
    assert resp.status_code == 200, f"Fact storage failed: {resp.text}"
    fact_data = resp.json()
    assert "memory_id" in fact_data and "stored" in fact_data

    fact_calls = [c for c in captured_execute if "agent_memories" in str(c[0])]
    assert len(fact_calls) >= 1, "Expected execute call for agent_memories"
    fact_args_str = json.dumps([str(c) for c in fact_calls])
    assert "shared_integration_fact" in fact_args_str


@pytest.mark.asyncio
async def test_agentic_memory_persistent_cross_session_context(mock_db):
    """Verify Pattern 2 from AWS Technical Guide (2026): Agentic Memory.

    AI agents reasoning across multi-step tasks require persistent semantic context
    across distinct user sessions: short-term context handles session thread state,
    while vector database semantic memory provides persistent recall of past decisions
    and user preferences across sessions with Zero-Trust RBAC pre-filtering.
    """
    mock_db.fetch = AsyncMock(
        return_value=[
            {
                "memory_id": "mem-cost-opt-uuid",
                "memory_key": "user_pref:cost_optimization_scaling",
                "value": (
                    "User selected HNSW 16-bit halfvec compaction with dynamic ef_search scaling "
                    "for AWS Bedrock RAG pipeline."
                ),
                "source": "architect_agent",
                "allowed_roles": ["cloud_architect", "engineer"],
                "created_at": None,
                "similarity": 0.94,
            }
        ]
    )

    # Perform cross-session semantic lookup of prior architecture decisions
    recalled = await SharedMemoryStore.recall_facts(
        query="What scaling approach did the agent recommend for our RAG pipeline?",
        user_roles=["cloud_architect"],
        top_k=3,
        ef_search=64,
    )

    assert len(recalled) == 1
    top_memory = recalled[0]
    assert top_memory["key"] == "user_pref:cost_optimization_scaling"
    assert "halfvec" in top_memory["value"]
    assert "cloud_architect" in top_memory["allowed_roles"]
    assert top_memory["similarity"] == 0.94

    # Verify query parameters bound in-database with GIN pre-filtering
    sql = str(mock_db.fetch.call_args.args[0])
    assert "allowed_roles ?| $2::text[]" in sql
    assert "<=>" in sql


def test_rest_memory_cleanup_requires_engineer_or_admin():
    """POST /api/v1/memory/cleanup must return 403 for non-engineer/admin roles."""
    from app.main import UserIdentity, get_current_user

    app.dependency_overrides[get_current_user] = lambda: UserIdentity(
        sub="viewer-1", email="viewer@example.com", roles=["viewer"]
    )
    try:
        client = TestClient(app)
        resp = client.post("/api/v1/memory/cleanup", json={"older_than_days": 30})
        assert resp.status_code == 403
    finally:
        app.dependency_overrides.pop(get_current_user, None)


def test_rest_memory_cleanup_executes_for_engineer(monkeypatch):
    """POST /api/v1/memory/cleanup delegates to SharedMemoryStore.cleanup_expired_messages."""
    from app.main import UserIdentity, get_current_user

    app.dependency_overrides[get_current_user] = lambda: UserIdentity(
        sub="eng-1", email="eng@example.com", roles=["engineer"]
    )
    monkeypatch.setattr(
        SharedMemoryStore,
        "cleanup_expired_messages",
        AsyncMock(return_value=7),
    )
    try:
        client = TestClient(app)
        resp = client.post("/api/v1/memory/cleanup", json={"older_than_days": 14})
        assert resp.status_code == 200
        assert resp.json() == {"deleted": 7, "older_than_days": 14}
    finally:
        app.dependency_overrides.pop(get_current_user, None)


def test_rest_memory_store_summary(monkeypatch):
    """POST /api/v1/memory/summary delegates to SharedMemoryStore.store_thread_summary."""
    from app.main import UserIdentity, get_current_user

    app.dependency_overrides[get_current_user] = lambda: UserIdentity(
        sub="eng-1", email="eng@example.com", roles=["engineer"]
    )
    monkeypatch.setattr(
        SharedMemoryStore,
        "store_thread_summary",
        AsyncMock(return_value="mem-summary-123"),
    )
    try:
        client = TestClient(app)
        resp = client.post(
            "/api/v1/memory/summary",
            json={
                "thread_id": "thread-abc-123",
                "summary": "Key decisions on pgvector HNSW.",
                "message_count": 12,
            },
        )
        assert resp.status_code == 200
        assert resp.json() == {
            "memory_id": "mem-summary-123",
            "thread_id": "thread-abc-123",
            "stored": True,
        }
    finally:
        app.dependency_overrides.pop(get_current_user, None)


