SELECT * FROM public.sdlc_workflow_checkpoints;
SELECT * FROM public.agent_memories;
SELECT * FROM public.shared_chat_messages;
SELECT * FROM public.shared_chat_threads;
SELECT * FROM public.rag_access_audit_log;

SELECT count(*) FROM public.documents;
SELECT count(*) FROM public.document_chunks;

SELECT * FROM public.documents;
SELECT * FROM public.document_chunks;

SELECT * FROM public.rag_evaluation_scores;

/*
SELECT * FROM public.sdlc_outbox_events;
SELECT * FROM public.token_consumption_ledger;
SELECT * FROM public.token_managed_limits;
*/

/*
SELECT version();
*/

/*
SET maintenance_work_mem = '512MB'; -- or '1GB' if you have the RAM

UPDATE document_chunks
SET embedding_model = 'text-embedding-3-small'
WHERE embedding_model IS NULL;

DROP INDEX IF EXISTS idx_chunks_embedding_halfvec_hnsw;

CREATE INDEX idx_chunks_embedding_halfvec_hnsw
ON document_chunks
USING hnsw ((embedding::halfvec(1536)) halfvec_cosine_ops)
WITH (m = 16, ef_construction = 64)
WHERE embedding_model = 'text-embedding-3-small';
*/
