SELECT count(*) FROM public.documents;
SELECT count(*) FROM public.document_chunks;


SELECT * FROM public.documents;
SELECT * FROM public.document_chunks;

SELECT * FROM public.token_managed_limits;

/*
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
### Step 0: Record Baselines (Run Before Any Changes)

```sql
-- Table sizes
SELECT 
    pg_size_pretty(pg_relation_size('document_chunks')) AS heap,
    pg_size_pretty(pg_total_relation_size('document_chunks')) AS total,
    pg_size_pretty(pg_indexes_size('document_chunks')) AS indexes;

-- Index usage stats
SELECT indexrelname, idx_scan, idx_tup_read, idx_tup_fetch
FROM pg_stat_user_indexes
WHERE relname = 'document_chunks'
ORDER BY idx_scan DESC;

-- Storage breakdown
SELECT 
    count(*) as total_rows,
    sum(pg_column_size(embedding)) as total_emb_bytes
FROM document_chunks
WHERE embedding IS NOT NULL;

SELECT 
    count(*),
    sum(pg_column_size(content)) as total_content_bytes
FROM document_chunks;

SELECT 
    count(*),
    sum(pg_column_size(tsv)) as total_tsv_bytes
FROM document_chunks
WHERE tsv IS NOT NULL;
```

### Step 1: Drop Unused Vector Index (Safest First Step)

```sql
-- Drop idx_chunks_embedding_hnsw (0 scans confirmed - never used)
DROP INDEX IF EXISTS idx_chunks_embedding_hnsw;

-- Verify
SELECT pg_size_pretty(pg_indexes_size('document_chunks')) AS indexes_after;
```

**Risk**: LOW - 0 scans means index was never used for queries  
**Expected**: Frees portion of the 316 MB indexes storage
---

### Step 2: Optional - Drop Underused GIN FTS Index

```sql
-- Only if full-text search is not a core retrieval path
DROP INDEX IF EXISTS idx_chunks_content_tsv;

-- Or keep it (default) if FTS is required
-- Index will fallback to sequential scan on content column
```

**Risk**: LOW-MEDIUM - FTS queries will be slower but functionally equivalent  
**Expected**: ~50-100 MB savings from GIN overhead
---

### Step 3: Rebuild Used Indexes (Optional, for Bloat Clearance)

-- Step 1: Drop all indexes on document_chunks
DROP INDEX IF EXISTS idx_chunks_embedding_hnsw;
DROP INDEX IF EXISTS idx_chunks_embedding_halfvec_hnsw;
DROP INDEX IF EXISTS idx_chunks_document_id;
DROP INDEX IF EXISTS idx_chunks_document_seq;
DROP INDEX IF EXISTS idx_chunks_content_tsv;

-- Step 2: Recreate only the indexes you need
-- (Pick the ones relevant for your workload)

-- FK index for document joins
CREATE INDEX idx_chunks_document_id
ON document_chunks (document_id);

-- Document+chunk_index lookup
CREATE INDEX idx_chunks_document_seq
ON document_chunks (document_id, chunk_index);

-- Halfvec HNSW for vector search (with partial filter)
CREATE INDEX idx_chunks_embedding_halfvec_hnsw
ON document_chunks
USING hnsw ((embedding::halfvec(1536)) halfvec_cosine_ops)
WITH (m = 16, ef_construction = 64)
WHERE embedding_model = 'text-embedding-3-small';

-- Optional: GIN FTS if required
-- CREATE INDEX idx_chunks_content_tsv
-- ON document_chunks USING gin (tsv);
---

### Step 4: Migrate Embeddings from vector(1536) to halfvec(1536) 
**(Largest change - test in staging first!)**

```sql
-- Step 4a: Add new halfvec column
ALTER TABLE document_chunks ADD COLUMN embedding_halfvec_new halfvec(1536);

-- Step 4b: Copy data from vector to halfvec
UPDATE document_chunks SET embedding_halfvec_new = embedding::halfvec(1536);

-- Step 4c: Drop old vector column
ALTER TABLE document_chunks DROP COLUMN embedding;

-- Step 4d: Rename new column to embedding
ALTER TABLE document_chunks RENAME COLUMN embedding_halfvec_new TO embedding;
```

**Risk**: MEDIUM - requires application code changes for similarity search  
**Estimated savings**: ~73 MB (50% of 146 MB embedding storage)  
**Quality impact**: <3% cosine similarity degradation with text-embedding-3-small  

**⚠️ Strongly recommended: Test steps 4a-4d in staging environment first!**

Application code changes needed:
- Update similarity search to use `halfvec_cosine_ops` instead of `vector_cosine_ops`
- Ensure pgvector 0.8+ is installed (halfvec type support)
- Re-index the halfvec HNSW index after migration
---

### Step 5: Re-measure and Monitor

```sql
-- Verify new sizes
SELECT 
    pg_size_pretty(pg_relation_size('document_chunks')) AS heap,
    pg_size_pretty(pg_total_relation_size('document_chunks')) AS total,
    pg_size_pretty(pg_indexes_size('document_chunks')) AS indexes;

-- Verify embedding type
SELECT typeof(embedding) as embedding_type FROM document_chunks LIMIT 1;

-- Row count (should be unchanged)
SELECT count(*) FROM document_chunks;
```

### Step 6: Monitor Query Performance (24-48 hours)

- Monitor query latency for vector similarity searches
- Check if iterative scan settings (`hnsw.iterative_scan`, `hnsw.ef_search`) need tuning
- Verify no regression in retrieval quality (citation relevance, grounding gates)
- If quality degradation observed, consider reverting step 4
---

### Step 7: Rollback Plan (If Needed)

**Step 7a: Revert embedding type change**
```sql
-- Add back vector column
ALTER TABLE document_chunks ADD COLUMN embedding_old vector(1536);

-- Copy data back
UPDATE document_chunks SET embedding_old = embedding::vector(1536);

-- Drop halfvec column
ALTER TABLE document_chunks DROP COLUMN embedding;

-- Rename back
ALTER TABLE document_chunks RENAME COLUMN embedding_old TO embedding;
```

**Step 7b: Recreate dropped indexes**
```sql
-- Recreate vector index
CREATE INDEX idx_chunks_embedding_hnsw 
ON document_chunks USING hnsw (embedding vector_cosine_ops)
WITH (m = 16, ef_construction = 64);

-- Recreate GIN FTS index (if dropped)
DROP INDEX IF EXISTS idx_chunks_content_tsv;
-- Note: Cannot easily recreate exact GIN index, may need re-seeding
```

**Step 7c: Rebuild indexes if bloat returns**
```sql
REINDEX INDEX idx_chunks_embedding_halfvec_hnsw;
REINDEX INDEX idx_chunks_document_id;
REINDEX INDEX idx_chunks_document_seq;
```
---


## Expected Results Summary

| Step | Expected Change | New Total (est.) |
|---|---|---|
| Current baseline | - | 698 MB |
| After Step 1 (drop vector index) | ~50-150 MB freed | ~550-650 MB |
| After Step 2 (drop GIN FTS) | ~50-100 MB freed | ~450-600 MB |
| After Step 3 (REINDEX) | ~10-25% reduction | ~25-79 MB additional |
| After Step 4 (halfvec migration) | ~73 MB freed | ~377-527 MB |
| **Total potential reduction** | **~200-350 MB** | **~350-498 MB** (~30-45% reduction) |

### Quality Impact Assessment
- **Halfvec quantization**: <3% cosine similarity degradation expected with text-embedding-3-small
- **Index drops**: May increase query latency for affected queries, but should not change result sets
- **FTS index drop**: Full-text search will fallback to sequential scan; may be slower but functionally equivalent

### Rollback Confidence
- **Dropping indexes**: Fully reversible with `CREATE INDEX ...`
- **Changing column type**: Reversible but requires data conversion back from halfvec to vector
- **All changes are online**: PostgreSQL v12+ supports concurrent index operations without table-level locks
- **Test in staging**: Strongly recommended before production execution
---
*/