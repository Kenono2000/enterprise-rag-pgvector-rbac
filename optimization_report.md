# RAG Database Optimization Report
# public.document_chunks Performance Analysis

## Executive Summary

**Current state**: 24,894 chunks in 698 MB total storage (PostgreSQL + pgvector)
- 3% heap, 51% TOAST, 45% indexes
- Primary opportunity: reducing embedding storage (146 MB) and optimizing/indexing

**Target**: Substantial disk reduction while preserving retrieval quality

## Measured Data

| Metric | Value |
|---|---|
| Table rows | 24,894 |
| Documents | 18,684 |
| Chunks per document | ~1.33 |
| Embedding model | text-embedding-3-small (all rows) |
- **Heap**: 20 MB (3.0% of total)
- **TOAST**: ~359 MB (51.4% of total)
- **Indexes**: 316 MB (45.4% of total)
- **Content text**: 45.8 MB (avg 2,617 chars per chunk)
- **Embeddings**: 146.0 MB (vector(1536), ~5.9 KB per embedding)
- **TSVector**: 53.7 MB (full-text search indices)
- **Halfvec (generated)**: 73.0 MB

## Index Usage Analysis (pg_stat_user_indexes)

| Index | Scans | Read | Fetch | Assessment |
|---|---|---|---|---|
| `document_chunks_pkey` | 24,912 | 201 | 201 | Expected (PK) |
| `document_chunks_chunk_id_key` | 24,914 | 0 | 0 | Expected (unique constraint) |
| `idx_chunks_embedding_hnsw` | **0** | 0 | 0 | ⚠️ **NOT USED** |
| `idx_chunks_embedding_halfvec_hnsw` | 36 | 353 | 353 | Rarely used |
| `idx_chunks_document_id` | 36 | 29,886 | 1,195 | Rarely used (FK) |
| `idx_chunks_document_seq` | 184 | 195 | 18 | Occasional use |
| `idx_chunks_content_tsv` | 33 | 3,328 | 0 | Rarely used (FTS) |

## Key Findings

1. **Vector index has 0 scans** - The primary HNSW vector index is not being used for queries
2. **All embeddings are vector(1536)** - 24,894 rows, all with `text-embedding-3-small`
3. **No duplicate chunk_ids** - All 24,894 chunk_ids are unique
4. **No orphaned chunks** - All document_id references valid documents
5. **Single tenant**: "default" - all data in one tenant
6. **GIN FTS index rarely used** - `idx_chunks_content_tsv` only 33 scans

## Optimization Plan

### Phase 1: Immediate High-Impact Changes

#### 1.1 Drop unused vector index (`idx_chunks_embedding_hnsw`)
- **Rationale**: 0 scans indicates the index is not being used. Vector search may be falling back to sequential scan due to RBAC filters or query pattern mismatch.
- **Action**: `DROP INDEX idx_chunks_embedding_hnsw;`
- **Risk**: Low - if queries currently work (slowly), they may continue via sequential scan or improve with better query planning
- **Estimated impact**: Index size reduction (part of 316 MB indexes). Exact size unknown but could be 50-150 MB.

#### 1.2 Change embedding column from vector(1536) to halfvec(1536)
- **Rationale**: Embeddings are the largest single storage component (146 MB). halfvec stores same data at ~50% size using IEEE 754 16-bit floating point.
- **Action**:
  ```sql
  -- 1. Add a new column with halfvec type first
  ALTER TABLE document_chunks ADD COLUMN embedding_halfvec_new halfvec(1536);
  
  -- 2. Copy data: embedding::halfvec(1536) 
  UPDATE document_chunks SET embedding_halfvec_new = embedding::halfvec(1536);
  
  -- 3. Drop old vector column and rename
  ALTER TABLE document_chunks DROP COLUMN embedding;
  ALTER TABLE document_chunks RENAME COLUMN embedding_halfvec_new TO embedding;
  ```
- **Risk**: Medium - requires application code changes for similarity search (use `halfvec_cosine_ops` instead of `vector_cosine_ops`)
- **Estimated savings**: ~73 MB (50% reduction in embedding storage)
- **Quality impact**: Minimal - halfvec(1536) with text-embedding-3-small typically loses <2-3% cosine similarity accuracy

#### 1.3 Drop underused GIN FTS index (`idx_chunks_content_tsv`)
- **Rationale**: Only 33 scans; full-text search may not be a primary retrieval path
- **Action**: `DROP INDEX idx_chunks_content_tsv;`
- **Risk**: Low-medium - FTS queries will fall back to sequential scan on content column
- **Estimated savings**: ~50-100 MB (GIN index overhead)
- **Note**: If FTS is required, consider keeping but optimizing

#### 1.4 Rebuild/optimize remaining indexes
- **Rationale**: Used indexes may have bloat from many updates/inserts
- **Action**: `REINDEX INDEX idx_chunks_embedding_halfvec_hnsw, idx_chunks_document_id, idx_chunks_document_seq;`
- **Risk**: Low - brief lock on index, not the whole table (PostgreSQL 12+ supports concurrent REINDEX)
- **Estimated impact**: May reduce index size by 10-25%, improve query performance

### Phase 2: Medium-Impact Changes

#### 2.1 Reduce content text size
- **Rationale**: 45.8 MB of content text; average 2,617 chars with max 4,712 chars
- **Actions**:
  - Investigate if content can be shortened during chunking
  - Consider moving full content to a separate lookup table, storing only summary/key points in document_chunks
  - If chunks overlap significantly, implement deduplication
- **Estimated savings**: 20-30% reduction = ~9-14 MB

#### 2.2 Tune HNSW index parameters
- **Rationale**: Current `m=16, ef_construction=64` may not be optimal for storage vs quality
- **Action**: Adjust parameters; lower `m` reduces index size at slight cost to search precision
- **Estimated impact**: 10-20% index size reduction possible

### Phase 3: Low-Impact/Experimental

#### 3.1 Implement retention/archival policy
- **Rationale**: 24,894 chunks across 18,684 documents; identify stale/old chunks
- **Action**: Add `created_at` filtering; move old chunks to archive table; schedule periodic cleanup
- **Estimated impact**: Variable; depends on how many old chunks exist

#### 3.2 Content compression
- **Rationale**: Additional storage savings beyond text reduction
- **Action**: Apply zlib/gzip compression to content column (trade-off: CPU for decompression)
- **Estimated impact**: 40-60% compression = ~18-27 MB additional savings

## Before/After Verification SQL

### Baseline measurement (run before changes):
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

### After Phase 1 changes (drop indexes + change to halfvec):
```sql
-- Verify new sizes
SELECT 
    pg_size_pretty(pg_relation_size('document_chunks')) AS heap,
    pg_size_pretty(pg_total_relation_size('document_chunks')) AS total,
    pg_size_pretty(pg_indexes_size('document_chunks')) AS indexes;

-- Verify embedding type changed
SELECT 
    count(*),
    typeof(embedding) as embedding_type
FROM document_chunks
LIMIT 1;

-- Halfvec storage
SELECT 
    count(*),
    sum(pg_column_size(embedding)) as total_emb_bytes
FROM document_chunks
WHERE embedding IS NOT NULL;
```

### After all phases:
```sql
-- Final comparison
SELECT 
    pg_size_pretty(pg_relation_size('document_chunks')) AS heap,
    pg_size_pretty(pg_total_relation_size('document_chunks')) AS total,
    pg_size_pretty(pg_indexes_size('document_chunks')) AS indexes,
    pg_size_pretty(pg_total_relation_size('document_chunks') - pg_relation_size('document_chunks') - pg_indexes_size('document_chunks')) AS toast;

-- Row count (should be unchanged)
SELECT count(*) FROM document_chunks;
```

## Execution Order (Production-Safe)

1. **Step 1**: Record baseline measurements (run all "Before" SQLs above)
2. **Step 2**: `DROP INDEX idx_chunks_embedding_hnsw;` (vector index, 0 scans)
3. **Step 3**: `DROP INDEX idx_chunks_content_tsv;` (GIN FTS, 33 scans, non-critical)
4. **Step 4**: `REINDEX INDEX idx_chunks_embedding_halfvec_hnsw, idx_chunks_document_id, idx_chunks_document_seq;` (optimize used indexes)
5. **Step 5**: ALTER TABLE to change embedding type from vector(1536) to halfvec(1536) (see SQL above)
   - This is the largest change; test in staging first
   - Update all query code to use `::halfvec(1536)` and `halfvec_cosine_ops`
6. **Step 6**: Re-measure table sizes
7. **Step 7**: Monitor query performance for 24-48 hours
8. **Step 8**: If quality degradation observed, consider reverting embedding type change or adjusting halfvec parameters

## Rollback Considerations

- **Dropping indexes**: Fully reversible with `CREATE INDEX ...`
- **Changing column type**: Reversible but requires data conversion back from halfvec to vector; keep a backup of original data
- **Generated halfvec column**: The `embedding_halfvec GENERATED ALWAYS AS (embedding::halfvec(1536)) STORED` from schema.sql will need to be recreated if reverting
- **All changes are online**: PostgreSQL supports concurrent index drops and REINDEX without table-level locks (v12+)
- **Test in staging**: Strongly recommended before production execution

## Expected Size Reduction

| Change | Expected Reduction | New Total (est.) |
|---|---|---|
| Current | 698 MB | 698 MB |
| Drop idx_chunks_embedding_hnsw | ~50-150 MB | ~550-650 MB |
| Drop idx_chunks_content_tsv | ~50-100 MB | ~450-600 MB |
| Change embeddings to halfvec | ~73 MB | ~377-527 MB |
| Reindex used indexes | ~10-25% of 316 MB | ~25-79 MB additional |
| **Total potential** | **~200-350 MB** | **~350-498 MB** (~30-45% reduction) |

**Quality impact assessment**: 
- Halfvec quantization: <3% cosine similarity degradation expected with text-embedding-3-small
- Index drops: May increase query latency for affected queries, but should not change result sets
- FTS index drop: Full-text search will fallback to sequential scan; may be slower but functionally equivalent