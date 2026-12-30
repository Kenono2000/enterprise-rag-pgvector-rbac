# Schema Index vs Runtime Usage Cross-Reference

## Schema-Defined Indexes (from migration/schema.sql)

The following indexes are explicitly created in `migration/schema.sql` on `public.document_chunks`:

| # | Index Name | Type | Definition |
|---|---|---|---|
| 1 | `idx_chunks_embedding_hnsw` | HNSW vector | `USING hnsw (embedding vector_cosine_ops) WITH (m = 16, ef_construction = 64)` |
| 2 | `idx_chunks_embedding_halfvec_hnsw` | HNSW halfvec | `USING hnsw ((embedding::halfvec(1536)) halfvec_cosine_ops) WITH (m = 16, ef_construction = 64) WHERE embedding_model = 'text-embedding-3-small'` |
| 3 | `idx_chunks_document_id` | B-tree | `ON document_chunks (document_id)` |
| 4 | `idx_chunks_document_seq` | B-tree | `ON document_chunks (document_id, chunk_index)` |
| 5 | `idx_chunks_content_tsv` | GIN tsvector | `ON document_chunks USING gin (tsv)` |

**Also defined (but on `documents` table):**
- `idx_documents_allowed_roles_gin` - GIN on `allowed_roles`
- `idx_documents_tenant_id` - B-tree on `tenant_id`
- `idx_documents_file_hash` - B-tree on `file_hash`

## Runtime Index Usage (from pg_stat_user_indexes)

The following actual usage was measured (scans count):

| Index Name | Scans | Read | Fetch | Assessment |
|---|---|---|---|---|
| `document_chunks_pkey` | 24,912 | 201 | 201 | Auto-created by PRIMARY KEY |
| `document_chunks_chunk_id_key` | 24,914 | 0 | 0 | Auto-created by UNIQUE constraint |
| `idx_chunks_embedding_hnsw` | **0** | 0 | 0 | ⚠️ **NOT USED** |
| `idx_chunks_embedding_halfvec_hnsw` | 36 | 353 | 353 | Rarely used |
| `idx_chunks_document_id` | 36 | 29,886 | 1,195 | Rarely used (FK) |
| `idx_chunks_document_seq` | 184 | 195 | 18 | Occasional use |
| `idx_chunks_content_tsv` | 33 | 3,328 | 0 | Rarely used (FTS) |

## Cross-Reference Analysis

### Matching Schema-Defined to Runtime Usage

| Schema Index | Runtime Usage | Action Recommendation |
|---|---|---|
| `idx_chunks_embedding_hnsw` | **0 scans** | **DROP** - not used for any queries |
| `idx_chunks_embedding_halfvec_hnsw` | 36 scans | Keep but monitor; consider rebuilding for optimization |
| `idx_chunks_document_id` | 36 scans | Keep (FK index); consider rebuilding if bloat suspected |
| `idx_chunks_document_seq` | 184 scans | Keep (document sequence); considered well-used enough |
| `idx_chunks_content_tsv` | 33 scans | **DROP or optimize** - FTS rarely used; GIN expensive to maintain |

### Key Observations

1. **Zero-usage index**: `idx_chunks_embedding_hnsw` has 0 scans despite being the primary vector search index. This is the most important finding - the vector HNSW index is not being used, likely because:
   - RBAC filters (`d.allowed_roles ?| $2::text[]`) may force sequential scan
   - Query pattern may not align with the index
   - Iterative scan settings may not be optimal

2. **Low-usage indexes**: Three of five schema-defined indexes have <40 scans each:
   - `idx_chunks_embedding_halfvec_hnsw`: 36 scans
   - `idx_chunks_document_id`: 36 scans
   - `idx_chunks_content_tsv`: 33 scans
   
   These may provide marginal benefit relative to their maintenance overhead (GIN indexes especially).

3. **Auto-created indexes always used**: The `document_chunks_pkey` and `document_chunks_chunk_id_key` (auto-created by PRIMARY KEY and UNIQUE constraints) always show high scan counts - these should NEVER be dropped.

4. **Well-used index**: `idx_chunks_document_seq` with 184 scans is the most actively used schema-defined index, supporting document+chunk_index lookups.

## Recommendations Validated

The optimization plan's Phase 1 actions are validated by this cross-reference:

- **Drop `idx_chunks_embedding_hnsw`**: Confirmed 0 scans - safe to drop
- **Drop/reconsider `idx_chunks_content_tsv`**: Only 33 scans; GIN maintenance cost may not justify benefit
- **Keep but rebuild `idx_chunks_embedding_halfvec_hnsw`**: 36 scans but halfvec is the optimized path forward
- **Keep `idx_chunks_document_id` and `idx_chunks_document_seq`**: 36 and 184 scans respectively - valuable for document-level queries

## Execution Order Rationale

1. **Drop `idx_chunks_embedding_hnsw` first** - 0 scans, absolutely unused, highest certainty of safe removal
2. **Drop/reconsider `idx_chunks_content_tsv` second** - low scans, GIN overhead; if FTS needed, rebuild instead
3. **REINDEX remaining used indexes** - `idx_chunks_embedding_halfvec_hnsw`, `idx_chunks_document_id`, `idx_chunks_document_seq` may have bloat from many writes
4. **Migrate embeddings to halfvec** - makes the halfvec HNSW index the primary vector path, renders the old vector index obsolete