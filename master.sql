-- ============================================================================
-- Enterprise RAG pgvector RBAC - Master Inspection & Storage Runbook
-- ============================================================================

-- ----------------------------------------------------------------------------
-- Active Inspection Queries
-- ----------------------------------------------------------------------------
SELECT count(*) AS documents_count FROM public.documents;
SELECT count(*) AS document_chunks_count FROM public.document_chunks;

SELECT * FROM public.documents;
SELECT * FROM public.document_chunks;
SELECT * FROM public.token_managed_limits;

/*
-- ----------------------------------------------------------------------------
-- Additional Inspection Queries (Uncomment to Run)
-- ----------------------------------------------------------------------------
SELECT * FROM public.agent_memories;
SELECT * FROM public.shared_chat_messages;
SELECT * FROM public.shared_chat_threads;

SELECT * FROM public.sdlc_outbox_events;
SELECT * FROM public.sdlc_workflow_checkpoints;

SELECT * FROM public.rag_access_audit_log;
SELECT * FROM public.token_consumption_ledger;
SELECT * FROM public.rag_evaluation_scores;

SELECT version();
*/

/*
-- ============================================================================
-- Storage Optimization Runbook (Steps 0-7)
-- ============================================================================

-- ----------------------------------------------------------------------------
-- Step 0: Record Baselines (Run Before Any Changes)
-- ----------------------------------------------------------------------------
-- Table sizes
SELECT
    pg_size_pretty(pg_relation_size('document_chunks'))       AS heap,
    pg_size_pretty(pg_total_relation_size('document_chunks')) AS total,
    pg_size_pretty(pg_indexes_size('document_chunks'))        AS indexes;

-- Index usage stats
SELECT
    indexrelname,
    idx_scan,
    idx_tup_read,
    idx_tup_fetch
FROM pg_stat_user_indexes
WHERE relname = 'document_chunks'
ORDER BY idx_scan DESC;

-- Storage breakdown
SELECT
    count(*)                          AS total_rows,
    sum(pg_column_size(embedding))    AS total_emb_bytes
FROM document_chunks
WHERE embedding IS NOT NULL;

SELECT
    count(*)                          AS total_rows,
    sum(pg_column_size(content))      AS total_content_bytes
FROM document_chunks;

SELECT
    count(*)                          AS total_rows,
    sum(pg_column_size(tsv))          AS total_tsv_bytes
FROM document_chunks
WHERE tsv IS NOT NULL;

-- ----------------------------------------------------------------------------
-- Step 1: Drop Unused Vector Index (Safest First Step)
-- Risk: LOW (0 scans confirmed) | Expected: Frees part of 316 MB index storage
-- ----------------------------------------------------------------------------
DROP INDEX IF EXISTS idx_chunks_embedding_hnsw;

SELECT pg_size_pretty(pg_indexes_size('document_chunks')) AS indexes_after;

-- ----------------------------------------------------------------------------
-- Step 2: Optional - Drop Underused GIN FTS Index
-- Risk: LOW-MEDIUM (FTS falls back to sequential scan) | Expected: ~50-100 MB
-- ----------------------------------------------------------------------------
DROP INDEX IF EXISTS idx_chunks_content_tsv;

-- ----------------------------------------------------------------------------
-- Step 3: Rebuild Used Indexes (Optional, for Bloat Clearance)
-- ----------------------------------------------------------------------------
-- 3a. Drop all indexes on document_chunks
DROP INDEX IF EXISTS idx_chunks_embedding_hnsw;
DROP INDEX IF EXISTS idx_chunks_embedding_halfvec_hnsw;
DROP INDEX IF EXISTS idx_chunks_document_id;
DROP INDEX IF EXISTS idx_chunks_document_seq;
DROP INDEX IF EXISTS idx_chunks_content_tsv;

-- 3b. Recreate only the indexes required for your workload
-- FK index for document joins
CREATE INDEX idx_chunks_document_id
    ON document_chunks (document_id);

-- Document + chunk_index lookup
CREATE INDEX idx_chunks_document_seq
    ON document_chunks (document_id, chunk_index);

-- Halfvec HNSW for vector search (partial filter)
CREATE INDEX idx_chunks_embedding_halfvec_hnsw
    ON document_chunks
    USING hnsw ((embedding::halfvec(1536)) halfvec_cosine_ops)
    WITH (m = 16, ef_construction = 64)
    WHERE embedding_model = 'text-embedding-3-small';

-- Optional: GIN FTS if required
-- CREATE INDEX idx_chunks_content_tsv
--     ON document_chunks USING gin (tsv);

-- ----------------------------------------------------------------------------
-- Step 4: Migrate Embeddings from vector(1536) to halfvec(1536)
-- Risk: MEDIUM (test in staging first; requires pgvector 0.8+ & app changes)
-- Expected: ~73 MB freed (50% of 146 MB) | Quality: <3% cosine degradation
-- App updates: use halfvec_cosine_ops; re-index halfvec HNSW after migration
-- ----------------------------------------------------------------------------
-- 4a. Add new halfvec column
ALTER TABLE document_chunks
    ADD COLUMN embedding_halfvec_new halfvec(1536);

-- 4b. Copy data from vector to halfvec
UPDATE document_chunks
SET embedding_halfvec_new = embedding::halfvec(1536);

-- 4c. Drop old vector column
ALTER TABLE document_chunks
    DROP COLUMN embedding;

-- 4d. Rename new column to embedding
ALTER TABLE document_chunks
    RENAME COLUMN embedding_halfvec_new TO embedding;

-- ----------------------------------------------------------------------------
-- Step 5: Re-measure and Monitor
-- ----------------------------------------------------------------------------
-- Verify new sizes
SELECT
    pg_size_pretty(pg_relation_size('document_chunks'))       AS heap,
    pg_size_pretty(pg_total_relation_size('document_chunks')) AS total,
    pg_size_pretty(pg_indexes_size('document_chunks'))        AS indexes;

-- Verify embedding type (PostgreSQL uses pg_typeof, not typeof)
SELECT pg_typeof(embedding) AS embedding_type
FROM document_chunks
LIMIT 1;

-- Row count (should be unchanged)
SELECT count(*) AS total_rows
FROM document_chunks;

-- ----------------------------------------------------------------------------
-- Step 6: Monitor Query Performance (24-48 Hours)
-- ----------------------------------------------------------------------------
-- - Monitor query latency for vector similarity searches
-- - Tune iterative scan settings (hnsw.iterative_scan, hnsw.ef_search) if needed
-- - Verify no regression in retrieval quality (citation relevance, grounding)
-- - Revert Step 4 if quality degradation is observed

-- ----------------------------------------------------------------------------
-- Step 7: Rollback Plan (If Needed)
-- ----------------------------------------------------------------------------
-- 7a. Revert embedding type change
ALTER TABLE document_chunks
    ADD COLUMN embedding_old vector(1536);

UPDATE document_chunks
SET embedding_old = embedding::vector(1536);

ALTER TABLE document_chunks
    DROP COLUMN embedding;

ALTER TABLE document_chunks
    RENAME COLUMN embedding_old TO embedding;

-- 7b. Recreate dropped indexes
CREATE INDEX idx_chunks_embedding_hnsw
    ON document_chunks
    USING hnsw (embedding vector_cosine_ops)
    WITH (m = 16, ef_construction = 64);

-- Note: GIN FTS index cannot easily be recreated identically; may need re-seed
DROP INDEX IF EXISTS idx_chunks_content_tsv;

-- 7c. Rebuild indexes if bloat returns
REINDEX INDEX idx_chunks_embedding_halfvec_hnsw;
REINDEX INDEX idx_chunks_document_id;
REINDEX INDEX idx_chunks_document_seq;

-- ----------------------------------------------------------------------------
-- Expected Results Summary
-- ----------------------------------------------------------------------------
-- Step                                    | Expected Change        | Est. Total
-- Current baseline                        | -                      | 698 MB
-- Step 1 (drop vector index)              | ~50-150 MB freed       | ~550-650 MB
-- Step 2 (drop GIN FTS)                   | ~50-100 MB freed       | ~450-600 MB
-- Step 3 (REINDEX)                        | ~10-25% reduction      | ~25-79 MB add'l
-- Step 4 (halfvec migration)              | ~73 MB freed           | ~377-527 MB
-- Total potential reduction               | ~200-350 MB            | ~350-498 MB (30-45%)
--
-- Quality Impact:
-- - Halfvec quantization: <3% cosine degradation (text-embedding-3-small)
-- - Index drops: possible latency increase, unchanged result sets
-- - FTS index drop: falls back to sequential scan
--
-- Rollback Confidence:
-- - Dropping indexes: fully reversible via CREATE INDEX
-- - Column type change: reversible via data cast back to vector(1536)
-- - Online ops: PostgreSQL 12+ supports concurrent index operations
-- - Always test in staging before production execution
*/
