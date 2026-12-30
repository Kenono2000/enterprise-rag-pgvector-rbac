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
*/

/*
SELECT version();
*/

SELECT
  pg_size_pretty(pg_relation_size(c.oid))                         AS heap,
  pg_size_pretty(pg_table_size(c.oid) - pg_relation_size(c.oid)) AS toast,
  pg_size_pretty(pg_indexes_size(c.oid))                         AS indexes,
  pg_size_pretty(pg_total_relation_size(c.oid))                  AS total
FROM pg_class c
WHERE c.oid = 'public.document_chunks'::regclass;