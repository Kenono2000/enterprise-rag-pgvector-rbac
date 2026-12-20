"""
tests/test_hybrid_search.py
---------------------------
Unit and integration tests for Hybrid Search (Dense Vector + Sparse Full-Text RRF),
cross-encoder candidate re-ranking, and GroundingGuardrail anti-hallucination checks.
"""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from agent.guardrails import GroundingGuardrail
from app.db.manager import DatabaseManager
from libs.utilities import rerank_candidates


@pytest.mark.asyncio
async def test_database_manager_hybrid_search_rrf_fusion():
    """Verify hybrid_search combines dense and sparse search via Reciprocal Rank Fusion."""
    mock_conn = AsyncMock()

    # Mock dense search rows (HNSW vector similarity)
    dense_results = [
        {
            "chunk_id_pk": "chunk-1-uuid",
            "document_id": "FIN-2026-001",
            "title": "Executive Q3 Financial Audit",
            "chunk_index": 0,
            "content": "Operating margins in Q3 increased by 14.2%.",
            "allowed_roles": ["finance_executive"],
            "similarity": 0.95,
        },
        {
            "chunk_id_pk": "chunk-2-uuid",
            "document_id": "ENG-2026-105",
            "title": "Public Engineering Guidelines",
            "chunk_index": 0,
            "content": "All backend microservices must implement asynchronous I/O.",
            "allowed_roles": ["engineer"],
            "similarity": 0.82,
        },
    ]

    # Mock sparse search rows (GIN full-text search)
    sparse_results = [
        {
            "chunk_id_pk": "chunk-1-uuid",
            "document_id": "FIN-2026-001",
            "title": "Executive Q3 Financial Audit",
            "chunk_index": 0,
            "content": "Operating margins in Q3 increased by 14.2%.",
            "allowed_roles": ["finance_executive"],
            "text_rank": 0.75,
            "similarity": 0.95,
        },
    ]

    mock_conn.fetch.side_effect = [RuntimeError("cte unsupported"), dense_results, sparse_results]

    class MockPoolAcquire:
        async def __aenter__(self):
            return mock_conn
        async def __aexit__(self, exc_type, exc, tb):
            pass

    mock_pool = MagicMock()
    mock_pool.acquire.return_value = MockPoolAcquire()

    with patch.object(DatabaseManager, "get_pool", new_callable=AsyncMock, return_value=mock_pool):
        results = await DatabaseManager.hybrid_search(
            query_text="operating margins Q3",
            query_vector=[0.1] * 1536,
            user_roles=["finance_executive"],
            limit=2,
            rrf_k=60,
        )

        assert len(results) == 2
        # chunk-1 appeared in both dense and sparse, so its RRF score must be highest
        top = results[0]
        assert top["document_id"] == "FIN-2026-001"
        assert top["dense_rank"] == 1
        assert top["sparse_rank"] == 1
        # RRF formula: 1/(60+1) + 1/(60+1) = 2/61 ~ 0.03278
        expected_score = (1.0 / 61) + (1.0 / 61)
        assert pytest.approx(top["rrf_score"], rel=1e-3) == expected_score


@pytest.mark.asyncio
async def test_database_manager_hybrid_search_adaptive_weights():
    """Verify hybrid_search applies dense_weight and sparse_weight in Reciprocal Rank Fusion."""
    mock_conn = AsyncMock()
    dense_results = [
        {
            "chunk_id_pk": "chunk-dense-1",
            "document_id": "DENSE-001",
            "title": "Dense Match",
            "chunk_index": 0,
            "content": "Dense semantic match content.",
            "allowed_roles": ["engineer"],
            "similarity": 0.90,
        }
    ]
    sparse_results = [
        {
            "chunk_id_pk": "chunk-dense-1",
            "document_id": "DENSE-001",
            "title": "Dense Match",
            "chunk_index": 0,
            "content": "Dense semantic match content.",
            "allowed_roles": ["engineer"],
            "text_rank": 0.80,
            "similarity": 0.90,
        }
    ]
    mock_conn.fetch.side_effect = [RuntimeError("cte unsupported"), dense_results, sparse_results]

    class MockPoolAcquire:
        async def __aenter__(self):
            return mock_conn
        async def __aexit__(self, exc_type, exc, tb):
            pass

    mock_pool = MagicMock()
    mock_pool.acquire.return_value = MockPoolAcquire()

    with patch.object(DatabaseManager, "get_pool", new_callable=AsyncMock, return_value=mock_pool):
        results = await DatabaseManager.hybrid_search(
            query_text="semantic match",
            query_vector=[0.1] * 1536,
            user_roles=["engineer"],
            limit=2,
            rrf_k=60,
            dense_weight=2.0,
            sparse_weight=0.5,
        )
        assert len(results) == 1
        # RRF formula: 2.0 / (60 + 1) + 0.5 / (60 + 1) = 2.5 / 61
        expected_score = (2.0 / 61) + (0.5 / 61)
        assert pytest.approx(results[0]["rrf_score"], rel=1e-3) == expected_score


@pytest.mark.asyncio
async def test_database_manager_hybrid_search_zero_trust_empty_roles():
    """Verify hybrid_search returns empty list immediately if caller has no roles."""
    res = await DatabaseManager.hybrid_search(
        query_text="finance margins",
        query_vector=[0.1] * 1536,
        user_roles=[],
    )
    assert res == []


def test_rerank_candidates_deterministic_fallback():
    """Verify rerank_candidates scores candidates combining similarity, query term overlap, and RRF.
    """
    candidates = [
        {
            "document_id": "doc-low",
            "title": "General Topic",
            "content": "Nothing relevant here at all.",
            "similarity": 0.60,
            "rrf_score": 0.01,
        },
        {
            "document_id": "doc-high",
            "title": "Exact Architecture",
            "content": (
                "Detailed microservices architecture and zero-trust authentication guidelines."
            ),
            "similarity": 0.90,
            "rrf_score": 0.03,
        },
    ]

    reranked = rerank_candidates("microservices architecture", candidates, top_k=2)
    assert len(reranked) == 2
    assert reranked[0]["document_id"] == "doc-high"
    assert "rerank_score" in reranked[0]
    assert reranked[0]["rerank_score"] > reranked[1]["rerank_score"]


def test_grounding_guardrail_valid_citation():
    """Verify GroundingGuardrail accepts answers with exact [Doc: <Title>, Chunk <Index>] citations.
    """
    context = [{"title": "Q3 Financial Audit", "chunk_index": 0}]
    answer = "Operating margins increased by 14.2% [Doc: Q3 Financial Audit, Chunk 0]."

    eval_result = GroundingGuardrail.validate_response(answer, context)
    assert eval_result["grounded"] is True
    assert eval_result["violations"] == []
    assert len(eval_result["citations_found"]) == 1


def test_grounding_guardrail_explicit_unknown_admission():
    """Verify GroundingGuardrail accepts explicit admission when information is missing."""
    context = []
    answer = (
        "I do not have sufficient information in the authorized documents to answer this question."
    )

    eval_result = GroundingGuardrail.validate_response(answer, context)
    assert eval_result["grounded"] is True
    assert eval_result["admitted_unknown"] is True
    assert eval_result["violations"] == []


def test_grounding_guardrail_flags_unsupported_citation():
    """Verify GroundingGuardrail flags citations for documents absent from context."""
    context = [{"title": "Public Engineering Guidelines"}]
    answer = "Executive bonuses were doubled [Doc: Unrelated Leak, Chunk 1]."

    eval_result = GroundingGuardrail.validate_response(answer, context)
    assert eval_result["grounded"] is False
    assert any("not found in authorized context" in v for v in eval_result["violations"])


@pytest.mark.asyncio
async def test_hybrid_search_single_pass_sql_rrf():
    """Single-pass CTE RRF returns fused rows in one round trip."""
    mock_conn = AsyncMock()
    mock_conn.fetch.return_value = [{
        "chunk_id_pk": "c1", "document_id": "D1", "title": "T", "chunk_index": None,
        "content": "x", "allowed_roles": ["engineer"], "similarity": 0.9, "text_rank": 0.5,
        "dense_rank": 1, "sparse_rank": 2, "rrf_score": 1 / 61 + 1 / 62,
    }]

    class MockPoolAcquire:
        async def __aenter__(self):
            return mock_conn
        async def __aexit__(self, exc_type, exc, tb):
            pass

    mock_pool = MagicMock()
    mock_pool.acquire.return_value = MockPoolAcquire()
    with patch.object(DatabaseManager, "get_pool", new_callable=AsyncMock, return_value=mock_pool):
        results = await DatabaseManager.hybrid_search("q", [0.1] * 1536, ["engineer"], limit=5)
    assert mock_conn.fetch.await_count == 1
    assert "FULL OUTER JOIN" in mock_conn.fetch.await_args.args[0]
    assert results[0]["dense_rank"] == 1 and results[0]["sparse_rank"] == 2
    assert results[0]["chunk_index"] == 0
    assert pytest.approx(results[0]["rrf_score"]) == 1 / 61 + 1 / 62


@pytest.mark.asyncio
async def test_hybrid_search_prefiltering_prevents_recall_starvation():
    """Verify that in-database RBAC pre-filtering prevents recall starvation.

    Criterion 5 from AWS Technical Guide (2026):
    In-database pre-filtering narrows candidates by tenant/allowed_roles before or during
    vector similarity calculation, ensuring exactly `limit` authorized rows are returned,
    whereas post-filtering in memory risks discarding forbidden rows and starving recall.
    """
    mock_conn = AsyncMock()
    # Mock single-pass CTE query response where all returned candidates are pre-filtered
    # to only contain 'auditor' role
    mock_conn.fetch.return_value = [
        {
            "chunk_id_pk": f"chunk-auditor-{i}",
            "document_id": f"AUD-2026-00{i}",
            "title": f"Compliance Audit Doc {i}",
            "chunk_index": i,
            "content": f"Confidential compliance log entry {i} for audit verification.",
            "allowed_roles": ["auditor"],
            "similarity": 0.92 - (i * 0.05),
            "text_rank": 0.85 - (i * 0.04),
            "dense_rank": i + 1,
            "sparse_rank": i + 1,
            "rrf_score": (1.0 / (60 + i + 1)) + (1.0 / (60 + i + 1)),
        }
        for i in range(5)
    ]

    class MockPoolAcquire:
        async def __aenter__(self):
            return mock_conn
        async def __aexit__(self, exc_type, exc, tb):
            pass

    mock_pool = MagicMock()
    mock_pool.acquire.return_value = MockPoolAcquire()

    with patch.object(
        DatabaseManager,
        "get_pool",
        new_callable=AsyncMock,
        return_value=mock_pool
    ), \
         patch.object(
             DatabaseManager,
             "configure_iterative_scan",
             new_callable=AsyncMock,
             return_value=True
         ):
        results = await DatabaseManager.hybrid_search(
            query_text="compliance verification",
            query_vector=[0.05] * 1536,
            user_roles=["auditor"],
            limit=5,
        )

    assert len(results) == 5
    for row in results:
        assert "auditor" in row["allowed_roles"]
        assert row["rrf_score"] > 0
    # Confirm SQL parameter binds sanitized roles list without memory leakage
    sql_executed, *params = mock_conn.fetch.await_args.args
    assert "allowed_roles ?| $3::text[]" in sql_executed
    assert params[1] == "compliance verification"
    assert params[2] == ["auditor"]

