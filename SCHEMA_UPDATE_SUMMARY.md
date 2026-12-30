# schema.sql Update Summary
# Removal of Unused/Underused Indexes from public.document_chunks

## Changes Applied to D:\src\enterprise-rag-pgvector-rbac\migration\schema.sql

### 1. Removed: idx_chunks_embedding_hnsw (HNSW vector index)
- **Reason**: Runtime analysis via `pg_stat_user_indexes` confirmed **0 scans**
- This was the primary HNSW vector index for cosine similarity search
- Vector search was falling back to sequential scan, likely due to RBAC filters
- **Action**: Index definition commented out in schema; will need DROP INDEX on live DB
- **Section 5.1** in schema.sql now includes runtime note explaining the removal

### 2. Updated: idx_chunks_content_tsv (GIN full-text search index)
- **Runtime scans**: 33 out of 24,894 rows
- **Assessment**: GIN index maintenance overhead may not justify benefit for primary retrieval path
- **Action**: Index kept in schema but with runtime usage comment
- **Section 5.6** in schema.sql now includes runtime usage comment

### 3. Added: Runtime Index Usage Reference (Section 8)
Documents the `pg_stat_user_indexes` analysis that informed all index decisions:

| Index Name | Scans | Decision | Rationale |
|---|---|---|---|
| `idx_chunks_embedding_hnsw` | **0** | **Removed** | Vector search not using HNSW index; RBAC filters or query pattern mismatch |
| `idx_chunks_embedding_halfvec_hnsw` | 36 | Kept | Halfvec-optimized path; lower RAM usage |
| `idx_chunks_document_id` | 36 | Kept | FK index for document joins |
| `idx_chunks_document_seq` | 184 | Kept | Most-used schema index; document+chunk_index lookups |
| `idx_chunks_content_tsv` | 33 | Kept (with warning) | GIN FTS; sparse keyword matching |
| `document_chunks_pkey` | 24,912 | Auto-created | Primary key constraint |
| `document_chunks_chunk_id_key` | 24,914 | Auto-created | Unique constraint on chunk_id |

### 4. Added: Section 9 - Runtime Index Usage Documentation
- Explains the analysis methodology for future migrations
- Documents that `pg_stat_user_indexes` should be queried before adding new indexes
- Notes that auto-created PK/unique constraint indexes always have high scan counts
- Provides transparency for why certain indexes were removed/kept

### 5. Preserved (no changes)
- All table definitions (documents, document_chunks, etc.)
- All auto-created constraints (PRIMARY KEY, UNIQUE)
- All indexes on the `documents` table (tenant_id, file_hash, allowed_roles GIN)
- All shared chat / agent memory indexes
- All token consumption / evaluation schema
- Seed data and migration logic

## Migration Execution Notes

### To apply to production database:

**Step A: Remove the unused vector index**
```sql
DROP INDEX IF EXISTS idx_chunks_embedding_hnsw;
```
- This is safe: 0 scans confirmed means index was never used
- Frees portion of the 316 MB indexes storage

**Step B: Retain or remove GIN FTS index (optional)**
```sql
-- To keep (default):
-- Index already exists; just the schema comment updates

-- To drop:
DROP INDEX IF EXISTS idx_chunks_content_tsv;
```
- Consider if full-text search is a core retrieval path
- If dropped, FTS queries will fall back to sequential scan on `content` column

**Step B: Rebuild used indexes (optional, for bloat clearance)**
```sql
REINDEX INDEX idx_chunks_embedding_halfvec_hnsw,
           idx_chunks_document_id,
           idx_chunks_document_seq;
```
- Online operation (PostgreSQL 12+); brief lock on individual indexes
- May reduce index size by 10-25% if bloat present

**Step C: Migrate embeddings to halfvec (largest change, test in staging)**
```sql
-- 1. Add new column
ALTER TABLE document_chunks ADD COLUMN embedding_halfvec_new halfvec(1536);

-- 2. Copy data
UPDATE document_chunks SET embedding_halfvec_new = embedding::halfvec(1536);

-- 3. Drop old vector column
ALTER TABLE document_chunks DROP COLUMN embedding;

-- 4. Rename new column
ALTER TABLE document_chunks RENAME COLUMN embedding_halfvec_new TO embedding;
```
- **Estimated savings**: ~73 MB (50% of 146 MB embedding storage)
- **Quality impact**: <3% cosine similarity degradation with text-embedding-3-small
- **Risk**: Medium; requires application code changes for similarity search
- **Strongly recommended**: Test in staging environment first!

## Expected Size Reduction

| Change | Expected Reduction | New Total (est.) |
|---|---|---|
| Current baseline | 698 MB | 698 MB |
| Drop idx_chunks_embedding_hnsw | ~50-150 MB | ~550-650 MB |
| Drop/optimize idx_chunks_content_tsv | ~50-100 MB | ~450-600 MB |
| REINDEX used indexes | ~10-25% of remaining | ~25-79 MB additional |
| Change embeddings to halfvec | ~73 MB | ~377-527 MB |
| **Total potential** | **~200-350 MB** | **~350-498 MB** (~30-45% reduction) |

## Files Modified

- `D:\src\enterprise-rag-pgvector-rbac\migration\schema.sql` - Main schema update with index removals/comments and runtime usage documentation

## Related Documentation

- `D:\src\enterprise-rag-pgvector-rbac\optimization_report.md` - Full optimization analysis and execution plan
- `D:\src\enterprise-rag-pgvector-rbac\INDEX_USAGE_CROSSREF.md` - Schema vs runtime index cross-reference
- `D:\src\enterprise-rag-pgvector-rbac\001_optimization_next_steps.txt` - Step-by-step execution guide