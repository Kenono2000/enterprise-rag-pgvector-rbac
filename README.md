# 🛡️ Enterprise Zero-Trust RAG (pgvector + RBAC)
**One-liner:** A production RAG platform that enforces role-based access control *inside PostgreSQL, before vector ranking* — so restricted chunks never reach app memory or the LLM prompt — plus guarded autonomous SDLC and incident agents.
> Companion toolkit: [`quality-gate`](../quality-gate/README.md) supplies the shared contracts, AST policy, and runtime governance used here.
## Why it exists
- **Problem:** filtering vector results in Python *after* retrieval causes **recall starvation** (top-k misses valid docs) and leaks restricted data into the app/prompt.
- **Fix:** push RBAC into the SQL pre-filter, make every default fail-closed, and guard the agents that run on top.
## Architecture (simple flow)
```
OAuth 2.0 PKCE / JWKS  →  FastAPI + FastMCP  →  PostgreSQL + pgvector  →  Hybrid RAG + grounding  →  SDLC / Incident agents
   (stateless, signed)      (RBAC, 429s)        (in-DB RBAC pre-filter)    (citations + triad)        (budgets, HITL)
```
![Zero-Trust Enterprise AI Control Planes](images/Zero-Trust_Enterprise_AI_Control_Planes.png)
## Core design decisions (and why)
| Decision | What it does | Why it matters |
|---|---|---|
| **In-DB RBAC pre-filter** | `WHERE d.allowed_roles ?\| $2::text[]` before `ORDER BY` similarity, backed by a `jsonb_ops` GIN index | Unauthorized rows never enter ranking or RAM; `jsonb_ops` (not `jsonb_path_ops`) is what accelerates `?\|` |
| **`halfvec(1536)` + iterative HNSW** | 16-bit vectors; HNSW `iterative_scan = 'relaxed_order'` | ~50% vector RAM savings (~75% with truncation), zero recall starvation on narrow roles |
| **Single-pass SQL RRF** | Dense (`halfvec`) + sparse (`tsvector`) merged with Reciprocal Rank Fusion (`k=60`) in one CTE | The two scores have incompatible scales; rank fusion is scale-free and one round-trip |
| **Empty-role short-circuit** | Empty roles return `[]` without touching the DB pool | Fail-closed and cheap |
| **Multi-tenant isolation** | `tenant_id` + PostgreSQL RLS (`app.current_tenant_id`) | Strict tenant boundaries on every query path |
| **Loop-scoped async pools** | Cache the pool per running event loop | Prevents `Event loop is closed` across Streamlit reruns |
| **Strict Pydantic v2** | `extra="forbid"` on all REST/MCP/JWT models | Unknown fields rejected (422); secure by default |

**The centerpiece SQL:**
```sql
SELECT d.document_id, d.title, c.chunk_index, c.content,
       1 - (c.embedding::halfvec(1536) <=> $1::vector::halfvec(1536)) AS similarity
FROM document_chunks c
JOIN documents d ON c.document_id = d.id
WHERE d.allowed_roles ?| $2::text[]        -- RBAC enforced here, before ranking
  AND d.tenant_id = $4
ORDER BY c.embedding::halfvec(1536) <=> $1::vector::halfvec(1536)
LIMIT $3;
```
## Security & guardrails
- **Identity:** OAuth 2.0 PKCE + stateless HMAC-signed sessions (zero Redis; 15-min idle / 12-h max), JWKS RS256 verification with `issuer=iss` binding, strict `UserClaims`.
- **RBAC:** one canonical `sanitize_roles_for_query()` used across pgvector, all cloud adapters, shared memory, and REST/MCP paths; `@secured_mcp_tool` + `require_roles()` guards.
- **Zero AST dynamic execution:** no `eval`/`exec`/`compile`/`__import__`/`os.system`/`pickle.loads` (scanned via `quality_gate.ai_governance.ast_policy`).
- **Prompt-injection defense:** retrieved chunks are untrusted — fenced with source tags, `PromptInjectionGuard` sanitizes, `GroundingGuardrail` rejects answers without verifiable `[Doc, Chunk]` citations.
- **Agent brakes:** 60 req/min rate limit, 8K/request + 50K/issue token circuit breakers (DB ledger), 12-step loop cap, repeat-tool guard, `is_blocked` emergency kill switch, hard `asyncio.wait_for` timeouts.
- **Output governance:** moderation, PII redaction, domain disclaimers (`healthcare`/`legal`/`financial`), and `X-AI-Generated` / `X-AI-Model` provenance headers.
- **Framework alignment:** SOC-2 / HIPAA controls, NIST AI RMF, ISO/IEC 42001, EU AI Act (EN 18286:2026), and OWASP LLM Top 10 / ASI01–ASI10 mapped to deterministic controls.
## Subsystems
- **Hybrid ingestion & RAG:** 64KB SHA-256 de-dup (unchanged files skipped), contextual chunk headers, 800-token chunks, batch embeddings with backoff, RRF hybrid search, optional CrossEncoder re-rank, `reorder_chunks_extremities()` anti-"lost in the middle", and `thinking_budget` context scaling (up to 32K).
- **RAG Triad evaluator:** Context Relevance / Faithfulness / Answer Relevance; `PASS ≥ 0.70`, `WARNING ≥ 0.45`, else `FAIL`.
- **FastMCP gateway:** Streamable HTTP (MCP 2025-03-26), RFC 9728 metadata, RFC 8707 resource binding, strict schemas, rate limiter + token breakers.
- **Observability:** OpenTelemetry (OTLP gRPC + Jaeger + Azure App Insights) with `rag_triad_evaluation` / `rag_access_audit` spans, plus audit tables.
- **Autonomous SDLC:** LangGraph `PostgresCheckpointSaver` (time-travel replay), CrewAI tiered roles (`arch-synthesizer` / `cross-model-judge` / `test-triager`), Hermes skills — runs under `autonomous_pr_review` (bounded by AST checks + tests).
- **Incident investigator:** fixed triage pipeline escalating to a 12-step Reason-Act-Observe loop; 6 read-only MCP tools; logs/metrics/changes analysts; `oncall-lead` HITL approval before rollback or flag-flip; 30-case replay suite (**1.000** pass rate).
- **Multi-cloud:** `RETRIEVAL_BACKEND` switches between `pgvector` / `azure` / `gcp` / `databricks`; all adapters share the `VectorSearchProvider` protocol and `sanitize_roles_for_query()` across quad-mode adapters.
## Tech stack
Python · FastAPI · FastMCP · Streamlit · PostgreSQL 18 + pgvector · OpenTelemetry · LangGraph · CrewAI · OAuth 2.0 PKCE / JWKS · Docker Compose / Kubernetes.
## Testing
- `python -m pytest -q` → **400 passed** (offline test config in `tests/conftest.py`).
- `tests/test_architectural_invariants.py` pins the six invariants (in-DB RBAC, empty-role short-circuit, structural subtyping, loop-scoped pools, strict Pydantic, zero AST execution).
## Interview Q&A
| Question | Answer |
|---|---|
| Why filter in the DB instead of Python? | Post-filtering top-k causes recall starvation and leaks restricted data into RAM/prompt. The pre-filter excludes rows before ranking. |
| Why `jsonb_ops` over `jsonb_path_ops`? | `jsonb_path_ops` only speeds up containment (`@>`); `?\|` needs `jsonb_ops`. |
| Why RRF for hybrid search? | Dense and sparse scores are on different scales; rank-based fusion avoids distortion. |
| How do you stop an agent looping or overspending? | Rate limit + token budgets + step cap + repeat guard + kill switch. |
| Why autonomous SDLC but HITL in incidents? | SDLC runs on an isolated branch/PR bounded by tests; incident remediation mutates live production, so it defaults read-only and needs approval. |
| How do you defend against poisoned documents? | Treat chunks as untrusted: fence with source tags, sanitize, and require verifiable citations. |

## Key numbers
~50–75% vector RAM savings · 60 req/min · 8K/req & 50K/issue token budgets · 12-step cap · **400 tests pass** · 30-case replay **1.000** · AMM maturity **86/100 (Level 4)**.
## Quick start
```bash
pip install -r requirements.txt
python -m pytest -q                    # 1. test suite
docker compose up -d                   # 2. PG18 + pgvector (auto-loads schema.sql)
python -m uvicorn app.main:app --port 8000   # 3. FastAPI + FastMCP (/mcp)
python -m streamlit run streamlit_app.py     # 4. Streamlit UI (:8501)
python -m agent status                 # 5. SDLC CLI
```
