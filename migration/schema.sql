-- ============================================================================
-- schema.sql
-- PostgreSQL 18 + pgvector Normalized Architecture with Dual Indexing
-- Consolidated Database Initialization, Migration & Seed Script
-- ============================================================================

-- Set strict search path and error handling
SET client_min_messages = warning;

-- 1. Create Required Extensions (Idempotent)
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- ============================================================================
-- Helper Functions & Triggers for Automatic Timestamp Updates
-- ============================================================================
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- 2. Master Documents Table (Metadata, Governance, De-duplication)
-- Table: documents — Source documents with RBAC allowed_roles and content metadata
CREATE TABLE IF NOT EXISTS documents (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    document_id VARCHAR(100) NOT NULL UNIQUE,
    title VARCHAR(255) NOT NULL,
    source_path TEXT,
    file_hash CHAR(64) UNIQUE,
    file_type VARCHAR(16) DEFAULT 'markdown',
    tenant_id VARCHAR(128) NOT NULL DEFAULT 'default',
    allowed_roles JSONB NOT NULL DEFAULT '[]'::jsonb,
    metadata JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Trigger for documents updated_at
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_documents_updated_at') THEN
        CREATE TRIGGER trg_documents_updated_at
            BEFORE UPDATE ON documents
            FOR EACH ROW
            EXECUTE FUNCTION update_updated_at_column();
    END IF;
END $$;

-- 3. Document Chunks Table (Vector Embeddings, 16-bit halfvec Compaction, Content, Chunk Sequence)
-- Table: document_chunks — Chunked document text, pgvector embeddings, and FTS tsvector
CREATE TABLE IF NOT EXISTS document_chunks (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    chunk_id VARCHAR(128) NOT NULL UNIQUE,
    chunk_index INT NOT NULL DEFAULT 0,
    content TEXT NOT NULL,
    token_count INT,
    embedding vector(1536) NOT NULL,
    embedding_halfvec halfvec(1536) GENERATED ALWAYS AS (embedding::halfvec(1536)) STORED,
    embedding_model VARCHAR(100) DEFAULT 'text-embedding-3-small',
    tsv tsvector GENERATED ALWAYS AS (to_tsvector('english', content)) STORED,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================================
-- 5. High-Performance Dual Indexing & Lookup Indexes
-- ============================================================================

-- 5.1 HNSW Vector Index: sub-millisecond approximate nearest neighbor search
-- NOTE: Runtime analysis (pg_stat_user_indexes) shows 0 scans on this index,
-- meaning vector search is not using the HNSW index, likely due to RBAC filters
-- or query pattern mismatch. This index has been removed from the schema; if
-- vector search is required, it should be re-created with optimized parameters
-- after analyzing the query plan and RBAC filter selectivity.
-- CREATE INDEX IF NOT EXISTS idx_chunks_embedding_hnsw 
-- ON document_chunks 
-- USING hnsw (embedding vector_cosine_ops)
-- WITH (m = 16, ef_construction = 64);

-- 5.1a 16-bit Half-Precision (halfvec) Partial HNSW Index: additional 50% RAM savings (cumulative 75% over 3072-d)
-- Scoped to text-embedding-3-small so queries drop the OR embedding_model IS NULL check
CREATE INDEX IF NOT EXISTS idx_chunks_embedding_halfvec_hnsw
ON document_chunks
USING hnsw ((embedding::halfvec(1536)) halfvec_cosine_ops)
WITH (m = 16, ef_construction = 64)
WHERE embedding_model = 'text-embedding-3-small';

-- 5.1b pgvector 0.8+ Iterative Index Scan Tuning (prevents overfiltering on narrow RBAC roles)
-- NOTE: hnsw.iterative_scan = 'relaxed_order' and hnsw.max_scan_tuples = 20000 are
-- PGC_USERSET session GUCs. They are applied per connection at runtime by
-- DatabaseManager.configure_iterative_scan() (pool init hook + per-query SET) rather
-- than persisted here, because SET inside a DO block only affects the current
-- transaction and never survives into later sessions.

-- 5.2 GIN Role Index: constant-time JSONB role membership pre-filter
-- Uses the default jsonb_ops operator class because the RBAC queries use the
-- key-existence operator ?| (allowed_roles ?| $2::text[]), which jsonb_path_ops
-- does NOT support (path_ops accelerates only @>, @?, @@).
CREATE INDEX IF NOT EXISTS idx_documents_allowed_roles_gin 
ON documents 
USING gin (allowed_roles);

-- 5.2a B-Tree Tenant Index: strict multi-tenant partition key
CREATE INDEX IF NOT EXISTS idx_documents_tenant_id
ON documents (tenant_id);

-- 5.3 Unique / B-Tree Index on file_hash for cryptographic de-duplication
CREATE INDEX IF NOT EXISTS idx_documents_file_hash 
ON documents (file_hash);

-- 5.4 Foreign Key Index for low-latency joins and cascading operations
CREATE INDEX IF NOT EXISTS idx_chunks_document_id 
ON document_chunks (document_id);

-- 5.5 Chunk Sequence Index
CREATE INDEX IF NOT EXISTS idx_chunks_document_seq 
ON document_chunks (document_id, chunk_index);

-- 5.6 GIN Full-Text Search Index: sparse keyword matching and lexical search
-- Runtime note (pg_stat_user_indexes): 33 scans out of 24,894 rows;
-- GIN index maintenance overhead may not justify benefit for primary retrieval path.
-- Consider dropping if full-text search is not a core requirement, or keep for
-- occasional keyword queries with the understanding of potential performance cost.
CREATE INDEX IF NOT EXISTS idx_chunks_content_tsv 
ON document_chunks 
USING gin (tsv);

-- 5.7 Transactional Outbox & Distributed Worker Queue (FOR UPDATE SKIP LOCKED)
-- Table: sdlc_outbox_events — Transactional outbox for reliable SDLC event delivery
CREATE TABLE IF NOT EXISTS sdlc_outbox_events (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    event_key VARCHAR(128) NOT NULL UNIQUE,
    aggregate_type VARCHAR(64) NOT NULL DEFAULT 'sdlc_webhook',
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    locked_by VARCHAR(128),
    locked_at TIMESTAMP WITH TIME ZONE,
    attempts INT NOT NULL DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    processed_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX IF NOT EXISTS idx_sdlc_outbox_pending
ON sdlc_outbox_events (created_at ASC)
WHERE status = 'PENDING';

-- 5.8 LangGraph PostgreSQL Checkpoint Persistence (PostgresSaver Crash-Resilient Resume)
-- Table: sdlc_workflow_checkpoints — Persistent LangGraph/SDLC workflow state snapshots
CREATE TABLE IF NOT EXISTS sdlc_workflow_checkpoints (
    thread_id VARCHAR(255) NOT NULL,
    checkpoint_ns VARCHAR(255) NOT NULL DEFAULT '',
    checkpoint_id VARCHAR(255) NOT NULL,
    parent_checkpoint_id VARCHAR(255),
    checkpoint_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id)
);

CREATE INDEX IF NOT EXISTS idx_sdlc_checkpoints_thread
ON sdlc_workflow_checkpoints (thread_id, created_at DESC);

-- 5.9 Token Consumption Ledger & Managed Budget Limits
-- Table: token_consumption_ledger — Per-request LLM token usage ledger
CREATE TABLE IF NOT EXISTS token_consumption_ledger (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    caller_id VARCHAR(128) NOT NULL,
    model VARCHAR(100) NOT NULL DEFAULT 'gpt-5-mini',
    prompt_tokens INT NOT NULL DEFAULT 0,
    completion_tokens INT NOT NULL DEFAULT 0,
    total_tokens INT NOT NULL,
    operation_type VARCHAR(64) NOT NULL DEFAULT 'rag_query',
    metadata JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_token_ledger_caller_time
ON token_consumption_ledger (caller_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_token_ledger_created_at
ON token_consumption_ledger (created_at DESC);

-- Table: token_managed_limits — Per-caller token budgets and enforcement kill-switches
CREATE TABLE IF NOT EXISTS token_managed_limits (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    caller_id VARCHAR(128) NOT NULL UNIQUE,
    max_budget_tokens BIGINT NOT NULL DEFAULT 50000,
    current_tokens BIGINT NOT NULL DEFAULT 0,
    enforce_limit BOOLEAN NOT NULL DEFAULT FALSE,
    is_blocked BOOLEAN NOT NULL DEFAULT FALSE,
    tier VARCHAR(32) NOT NULL DEFAULT 'standard',
    reset_interval VARCHAR(32) NOT NULL DEFAULT 'cumulative',
    last_reset_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Default managed-limit enforcement is OFF; callers can opt in explicitly.
ALTER TABLE token_managed_limits ALTER COLUMN enforce_limit SET DEFAULT FALSE;

-- Trigger for token_managed_limits updated_at
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_token_managed_limits_updated_at') THEN
        CREATE TRIGGER trg_token_managed_limits_updated_at
            BEFORE UPDATE ON token_managed_limits
            FOR EACH ROW
            EXECUTE FUNCTION update_updated_at_column();
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_token_limits_caller
ON token_managed_limits (caller_id);

-- ============================================================================
-- 5.10 Shared Chat + Agent Memory (free, self-hosted, pgvector-backed)
-- ============================================================================
-- Shared chat threads/messages and cross-agent memory facts. Every row carries
-- an allowed_roles JSONB column served by the same jsonb_ops GIN ?| pre-filter
-- contract as documents, so shared memory inherits the project's zero-trust
-- RBAC invariants (see app/memory/store.py).

-- Shared chat threads: a conversation visible to every role in allowed_roles.
-- Table: shared_chat_threads — Multi-user/shared RAG conversation threads
CREATE TABLE IF NOT EXISTS shared_chat_threads (
    thread_id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    title VARCHAR(255) NOT NULL,
    created_by VARCHAR(128) NOT NULL DEFAULT 'anonymous',
    allowed_roles JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_shared_threads_allowed_roles_gin
    ON shared_chat_threads USING gin (allowed_roles);

CREATE INDEX IF NOT EXISTS idx_shared_threads_created_at
    ON shared_chat_threads (created_at DESC);

-- Shared chat messages: each message embedded for semantic recall.
-- Table: shared_chat_messages — Individual messages within shared chat threads
CREATE TABLE IF NOT EXISTS shared_chat_messages (
    message_id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    thread_id UUID NOT NULL REFERENCES shared_chat_threads(thread_id) ON DELETE CASCADE,
    role VARCHAR(32) NOT NULL DEFAULT 'user',
    content TEXT NOT NULL,
    embedding vector(1536),
    metadata JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_shared_messages_thread
    ON shared_chat_messages (thread_id, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_shared_messages_embedding_hnsw
    ON shared_chat_messages
    USING hnsw (embedding vector_cosine_ops)
    WITH (m = 16, ef_construction = 64);

-- Agent memories: durable cross-agent facts with semantic embeddings.
-- memory_key is unique so re-learning a fact upserts rather than duplicates.
-- Table: agent_memories — Long-term episodic/semantic memory for agents
CREATE TABLE IF NOT EXISTS agent_memories (
    memory_id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    memory_key VARCHAR(128) NOT NULL UNIQUE,
    value TEXT NOT NULL,
    source VARCHAR(64) NOT NULL DEFAULT 'agent',
    allowed_roles JSONB NOT NULL DEFAULT '[]'::jsonb,
    embedding vector(1536),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_agent_memories_allowed_roles_gin
    ON agent_memories USING gin (allowed_roles);

CREATE INDEX IF NOT EXISTS idx_agent_memories_embedding_hnsw
    ON agent_memories
    USING hnsw (embedding vector_cosine_ops)
    WITH (m = 16, ef_construction = 64);

CREATE INDEX IF NOT EXISTS idx_agent_memories_key
    ON agent_memories (memory_key);

-- Trigger for shared_chat_threads updated_at
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_shared_threads_updated_at') THEN
        CREATE TRIGGER trg_shared_threads_updated_at
            BEFORE UPDATE ON shared_chat_threads
            FOR EACH ROW
            EXECUTE FUNCTION update_updated_at_column();
    END IF;
END $$;

-- Trigger for agent_memories updated_at
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_agent_memories_updated_at') THEN
        CREATE TRIGGER trg_agent_memories_updated_at
            BEFORE UPDATE ON agent_memories
            FOR EACH ROW
            EXECUTE FUNCTION update_updated_at_column();
    END IF;
END $$;

-- NOTE: hnsw.iterative_scan / hnsw.max_scan_tuples / hnsw.ef_search are
-- PGC_USERSET session GUCs applied per connection at runtime by
-- DatabaseManager.configure_iterative_scan() (pool init hook + per query).
-- They are deliberately NOT persisted here (see ins_0932def6).

-- Retention support: cleanup of stale shared-chat messages.
-- Call SharedMemoryStore.cleanup_expired_messages(older_than_days) or schedule
-- this as a periodic job (e.g. pg_cron / cron invoking psql) to bound table
-- growth. Uses the covering index idx_shared_messages_thread_cleanup.
CREATE INDEX IF NOT EXISTS idx_shared_messages_thread_cleanup
    ON shared_chat_messages (thread_id, created_at DESC);

CREATE OR REPLACE FUNCTION cleanup_expired_shared_messages(older_than_days INTEGER)
RETURNS INTEGER LANGUAGE plpgsql AS $$
DECLARE
    deleted_count INTEGER;
BEGIN
    DELETE FROM shared_chat_messages
    WHERE created_at < CURRENT_TIMESTAMP - (older_than_days || ' days')::interval;
    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    RETURN deleted_count;
END;
$$;

-- ============================================================================
-- 6. Deterministic Mock Seed Data (100% Offline Testing & Initial Boot)
-- ============================================================================

-- Master Documents Seed
INSERT INTO documents (document_id, title, file_hash, allowed_roles)
VALUES 
(
    'FIN-2026-001',
    'Executive Q3 Financial Audit',
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    '["finance_executive", "compliance_auditor"]'::jsonb
),
(
    'HR-2026-042',
    'Internal Compensation & Benefits Policy',
    'a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0',
    '["hr_manager", "executive"]'::jsonb
),
(
    'ENG-2026-105',
    'Public Engineering Guidelines',
    'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210',
    '["engineer", "finance_executive", "hr_manager"]'::jsonb
)
ON CONFLICT (document_id) DO NOTHING;

-- Chunks Seed (Vectors generated with deterministic formulas)
INSERT INTO document_chunks (document_id, chunk_id, chunk_index, content, embedding)
SELECT 
    d.id,
    'FIN-2026-001_chunk_1',
    0,
    'Operating margins in Q3 increased by 14.2% following the backend modernization and zero-trust identity migration.',
    (SELECT array_agg(0.01 * (i % 5))::vector(1536) FROM generate_series(1, 1536) i)
FROM documents d WHERE d.document_id = 'FIN-2026-001'
ON CONFLICT (chunk_id) DO NOTHING;

INSERT INTO document_chunks (document_id, chunk_id, chunk_index, content, embedding)
SELECT 
    d.id,
    'HR-2026-042_chunk_1',
    0,
    'Annual performance bonuses for senior architects are benchmarked against top-tier FinTech industry percentiles.',
    (SELECT array_agg(0.02 * (i % 3))::vector(1536) FROM generate_series(1, 1536) i)
FROM documents d WHERE d.document_id = 'HR-2026-042'
ON CONFLICT (chunk_id) DO NOTHING;

INSERT INTO document_chunks (document_id, chunk_id, chunk_index, content, embedding)
SELECT 
    d.id,
    'ENG-2026-105_chunk_1',
    0,
    'All backend microservices must implement asynchronous non-blocking I/O and Pydantic DTO validation.',
    (SELECT array_agg(0.015 * (i % 4))::vector(1536) FROM generate_series(1, 1536) i)
FROM documents d WHERE d.document_id = 'ENG-2026-105'
ON CONFLICT (chunk_id) DO NOTHING;

-- Managed Token Limits Seed
INSERT INTO token_managed_limits (caller_id, max_budget_tokens, current_tokens, enforce_limit, is_blocked)
VALUES 
    ('global', 100000, 0, FALSE, FALSE),
    ('anonymous', 25000, 0, FALSE, FALSE),
    ('legacy-header-user', 50000, 0, FALSE, FALSE)
ON CONFLICT (caller_id) DO NOTHING;

-- ============================================================================
-- 7. Compliance Retrieval Audit Log & Kernel Row-Level Security (PG16 RLS)
-- ============================================================================
-- Table: rag_access_audit_log — Append-only compliance provenance for RBAC retrievals
CREATE TABLE IF NOT EXISTS rag_access_audit_log (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    caller_id VARCHAR(128) NOT NULL,
    roles JSONB NOT NULL DEFAULT '[]'::jsonb,
    query_sha256 CHAR(64) NOT NULL,
    document_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    chunk_indices JSONB NOT NULL DEFAULT '[]'::jsonb,
    retrieval_backend VARCHAR(32) NOT NULL DEFAULT 'pgvector',
    triad_status VARCHAR(16) NOT NULL DEFAULT 'UNVERIFIED',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_rag_audit_caller_time
    ON rag_access_audit_log (caller_id, created_at DESC);

-- Defense-in-depth PostgreSQL 18 Row-Level Security (fail-closed on empty/unset app.current_user_roles)
-- Write policies are explicitly scoped to INSERT/UPDATE/DELETE (never FOR ALL) so they cannot OR-bypass SELECT RLS.
ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_documents_select ON documents;
CREATE POLICY rls_documents_select ON documents
    FOR SELECT
    USING (
        allowed_roles ?| string_to_array(NULLIF(current_setting('app.current_user_roles', true), ''), ',')
        AND tenant_id = COALESCE(NULLIF(current_setting('app.current_tenant_id', true), ''), 'default')
    );
DROP POLICY IF EXISTS rls_documents_write ON documents;
DROP POLICY IF EXISTS rls_documents_insert ON documents;
CREATE POLICY rls_documents_insert ON documents
    FOR INSERT
    WITH CHECK (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only');
DROP POLICY IF EXISTS rls_documents_update ON documents;
CREATE POLICY rls_documents_update ON documents
    FOR UPDATE
    USING (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only')
    WITH CHECK (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only');
DROP POLICY IF EXISTS rls_documents_delete ON documents;
CREATE POLICY rls_documents_delete ON documents
    FOR DELETE
    USING (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only');

ALTER TABLE document_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE document_chunks FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_document_chunks_select ON document_chunks;
CREATE POLICY rls_document_chunks_select ON document_chunks
    FOR SELECT
    USING (
        EXISTS (
            SELECT 1 FROM documents d
            WHERE d.id = document_chunks.document_id
              AND d.allowed_roles ?| string_to_array(NULLIF(current_setting('app.current_user_roles', true), ''), ',')
              AND d.tenant_id = COALESCE(NULLIF(current_setting('app.current_tenant_id', true), ''), 'default')
        )
    );
DROP POLICY IF EXISTS rls_document_chunks_write ON document_chunks;
DROP POLICY IF EXISTS rls_document_chunks_insert ON document_chunks;
CREATE POLICY rls_document_chunks_insert ON document_chunks
    FOR INSERT
    WITH CHECK (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only');
DROP POLICY IF EXISTS rls_document_chunks_update ON document_chunks;
CREATE POLICY rls_document_chunks_update ON document_chunks
    FOR UPDATE
    USING (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only')
    WITH CHECK (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only');
DROP POLICY IF EXISTS rls_document_chunks_delete ON document_chunks;
CREATE POLICY rls_document_chunks_delete ON document_chunks
    FOR DELETE
    USING (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only');

ALTER TABLE shared_chat_threads ENABLE ROW LEVEL SECURITY;
ALTER TABLE shared_chat_threads FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_shared_threads_select ON shared_chat_threads;
CREATE POLICY rls_shared_threads_select ON shared_chat_threads
    FOR SELECT
    USING (
        allowed_roles ?| string_to_array(NULLIF(current_setting('app.current_user_roles', true), ''), ',')
    );
DROP POLICY IF EXISTS rls_shared_threads_write ON shared_chat_threads;
DROP POLICY IF EXISTS rls_shared_threads_insert ON shared_chat_threads;
CREATE POLICY rls_shared_threads_insert ON shared_chat_threads
    FOR INSERT
    WITH CHECK (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only');
DROP POLICY IF EXISTS rls_shared_threads_update ON shared_chat_threads;
CREATE POLICY rls_shared_threads_update ON shared_chat_threads
    FOR UPDATE
    USING (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only')
    WITH CHECK (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only');
DROP POLICY IF EXISTS rls_shared_threads_delete ON shared_chat_threads;
CREATE POLICY rls_shared_threads_delete ON shared_chat_threads
    FOR DELETE
    USING (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only');

ALTER TABLE shared_chat_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE shared_chat_messages FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_shared_messages_select ON shared_chat_messages;
CREATE POLICY rls_shared_messages_select ON shared_chat_messages
    FOR SELECT
    USING (
        EXISTS (
            SELECT 1 FROM shared_chat_threads t
            WHERE t.thread_id = shared_chat_messages.thread_id
              AND t.allowed_roles ?| string_to_array(NULLIF(current_setting('app.current_user_roles', true), ''), ',')
        )
    );
DROP POLICY IF EXISTS rls_shared_messages_write ON shared_chat_messages;
DROP POLICY IF EXISTS rls_shared_messages_insert ON shared_chat_messages;
CREATE POLICY rls_shared_messages_insert ON shared_chat_messages
    FOR INSERT
    WITH CHECK (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only');
DROP POLICY IF EXISTS rls_shared_messages_update ON shared_chat_messages;
CREATE POLICY rls_shared_messages_update ON shared_chat_messages
    FOR UPDATE
    USING (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only')
    WITH CHECK (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only');
DROP POLICY IF EXISTS rls_shared_messages_delete ON shared_chat_messages;
CREATE POLICY rls_shared_messages_delete ON shared_chat_messages
    FOR DELETE
    USING (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only');

ALTER TABLE agent_memories ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_memories FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_agent_memories_select ON agent_memories;
CREATE POLICY rls_agent_memories_select ON agent_memories
    FOR SELECT
    USING (
        allowed_roles ?| string_to_array(NULLIF(current_setting('app.current_user_roles', true), ''), ',')
    );
DROP POLICY IF EXISTS rls_agent_memories_write ON agent_memories;
DROP POLICY IF EXISTS rls_agent_memories_insert ON agent_memories;
CREATE POLICY rls_agent_memories_insert ON agent_memories
    FOR INSERT
    WITH CHECK (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only');
DROP POLICY IF EXISTS rls_agent_memories_update ON agent_memories;
CREATE POLICY rls_agent_memories_update ON agent_memories
    FOR UPDATE
    USING (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only')
    WITH CHECK (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only');
DROP POLICY IF EXISTS rls_agent_memories_delete ON agent_memories;
CREATE POLICY rls_agent_memories_delete ON agent_memories
    FOR DELETE
    USING (current_setting('app.rls_mode', true) IS DISTINCT FROM 'read_only');

-- ============================================================================
-- 7b. RAG Evaluation Scores (Observability & Audit)
-- ============================================================================
-- Table: rag_evaluation_scores — Per-request RAG Triad scores and grounding gate verdicts
CREATE TABLE IF NOT EXISTS rag_evaluation_scores (
    id BIGSERIAL PRIMARY KEY,
    caller_id TEXT NOT NULL DEFAULT 'anonymous',
    roles JSONB NOT NULL DEFAULT '[]'::jsonb,
    layer TEXT NOT NULL DEFAULT 'api',
    model TEXT NOT NULL DEFAULT 'unknown',
    query_sha256 TEXT NOT NULL DEFAULT '',
    context_relevance DOUBLE PRECISION NOT NULL,
    faithfulness DOUBLE PRECISION NOT NULL,
    answer_relevance DOUBLE PRECISION NOT NULL,
    composite_score DOUBLE PRECISION NOT NULL,
    status TEXT NOT NULL,
    gate_blocked BOOLEAN NOT NULL DEFAULT FALSE,
    diagnostics JSONB NOT NULL DEFAULT '[]'::jsonb,
    duration_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_rag_eval_scores_created_at ON rag_evaluation_scores (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_rag_eval_scores_status ON rag_evaluation_scores (status);

-- ============================================================================
-- 8. Idempotent Backfill & Partial HNSW Index Migration (ALTER OBJECT)
-- ============================================================================
-- Runtime index usage reference (pg_stat_user_indexes, relname = 'document_chunks'):
--   idx_chunks_embedding_hnsw:   0 scans   -> REMOVED from schema (see section 5.1 above)
--   idx_chunks_embedding_halfvec_hnsw: 36 scans   -> kept, halfvec-optimized path
--   idx_chunks_document_id:      36 scans   -> FK index, kept
--   idx_chunks_document_seq:     184 scans  -> kept, most-used schema index
--   idx_chunks_content_tsv:      33 scans   -> GIN FTS, maintained per decision above
--   document_chunks_pkey:        24,912 scans   -> auto-created by PK constraint
--   document_chunks_chunk_id_key: 24,914 scans   -> auto-created by UNIQUE constraint
--
ALTER TABLE documents ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(128) NOT NULL DEFAULT 'default';

UPDATE document_chunks
SET embedding_model = 'text-embedding-3-small'
WHERE embedding_model IS NULL;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_indexes
        WHERE schemaname = 'public'
          AND tablename = 'document_chunks'
          AND indexname = 'idx_chunks_embedding_halfvec_hnsw'
          AND indexdef NOT LIKE '%WHERE%'
    ) THEN
        DROP INDEX idx_chunks_embedding_halfvec_hnsw;
        CREATE INDEX idx_chunks_embedding_halfvec_hnsw
        ON document_chunks
        USING hnsw ((embedding::halfvec(1536)) halfvec_cosine_ops)
        WITH (m = 16, ef_construction = 64)
        WHERE embedding_model = 'text-embedding-3-small';
    END IF;
END $$;

-- ============================================================================
-- 9. Runtime Index Usage Documentation
-- ============================================================================
-- This section documents the pg_stat_user_indexes analysis that informed the
-- index decisions above. Future migrations should re-query pg_stat_user_indexes
-- before adding new indexes to avoid creating unused structures.
--
-- Analysis performed against production dataset of 24,894 chunks:
--   - Vector HNSW index (idx_chunks_embedding_hnsw) had 0 scans, indicating
--     that ANN search was not leveraging the index, likely due to RBAC filters
--     or iterative scan configuration.
--   - GIN FTS index (idx_chunks_content_tsv) had 33 scans; maintenance cost
--     of GIN indexes may not justify benefit for primary retrieval paths.
--   - All other schema-defined indexes had moderate usage (36-184 scans).
--   - Auto-created PK/unique constraint indexes always have high scan counts.

