# 🛡️ Enterprise Zero-Trust RAG (pgvector + RBAC)
**One-liner:** A production RAG platform that enforces role-based access control *inside PostgreSQL, before vector ranking* — so restricted chunks never reach app memory or the LLM prompt — plus guarded autonomous SDLC and incident agents.
> Companion toolkit: [`quality-gate`](../quality-gate/README.md) supplies the shared contracts, AST policy, and runtime governance used here.
## Table of Contents
- [1. Why It Exists](#1-why-it-exists)
- [2. Architecture and Simple Flow](#2-architecture-and-simple-flow)
- [3. Core Design Decisions and Why](#3-core-design-decisions-and-why)
  - [Single-Pass SQL RRF Dense Halfvec and Sparse Tsvector in One CTE](#single-pass-sql-rrf-dense-halfvec-and-sparse-tsvector-in-one-cte)
- [4. Security and Guardrails](#4-security-and-guardrails)
- [5. Subsystems](#5-subsystems)
- [6. Tech Stack](#6-tech-stack)
- [7. Testing](#7-testing)
- [8. Interview Q and A](#8-interview-q-and-a)
- [9. Key Numbers](#9-key-numbers)
- [10. Quick Start](#10-quick-start)
- [11. Verification and Test Suite](#11-verification-and-test-suite)
## 1. Why It Exists
- **Problem:** filtering vector results in Python *after* retrieval causes **recall starvation** (top-k misses valid docs) and leaks restricted data into the app/prompt.
- **Fix:** push RBAC into the SQL pre-filter, make every default fail-closed, and guard the agents that run on top.
## 2. Architecture and Simple Flow
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
  Auth["OAuth 2.0 PKCE / JWKS<br/>(stateless, signed)"] -->|"JWT + roles"| Gateway["FastAPI + FastMCP<br/>(RBAC, 429s)"]
  Gateway -->|"SQL pre-filter"| DB["PostgreSQL 18 + pgvector<br/>(in-DB RBAC)"]
  DB -->|"halfvec + tsvector"| RAG["Hybrid RAG + Grounding<br/>(citations + triad)"]
  RAG -->|"verified context"| Agents["SDLC / Incident Agents<br/>(budgets, HITL)"]
  style Auth fill:#0f1623,stroke:#06b6d4,color:#e2e8f0
  style Gateway fill:#0f1623,stroke:#06b6d4,color:#e2e8f0
  style DB fill:#0f1623,stroke:#10b981,color:#e2e8f0
  style RAG fill:#0f1623,stroke:#06b6d4,color:#e2e8f0
  style Agents fill:#0f1623,stroke:#10b981,color:#e2e8f0
```
![Zero-Trust Enterprise AI Control Planes](images/Zero-Trust_Enterprise_AI_Control_Planes.png)
## 3. Core Design Decisions and Why
| Decision | What it does | Why it matters |
|---|---|---|
| **In-DB RBAC pre-filter** | `WHERE d.allowed_roles ?\| $2::text[]` before `ORDER BY` similarity, backed by a `jsonb_ops` GIN index | Unauthorized rows never enter ranking or RAM; `jsonb_ops` (not `jsonb_path_ops`) is what accelerates `?\|` |
| **`halfvec(1536)` + iterative HNSW** | 16-bit vectors; HNSW `iterative_scan = 'relaxed_order'` | ~50% vector RAM savings (~75% with truncation), zero recall starvation on narrow roles |
| **Single-pass SQL RRF** | Dense (`halfvec`) + sparse (`tsvector`) merged with Reciprocal Rank Fusion (`k=60`) in one CTE | The two scores have incompatible scales; rank fusion is scale-free and one round-trip |
| **Empty-role short-circuit** | Empty roles return `[]` without touching the DB pool | Fail-closed and cheap |
| **Multi-tenant isolation** | `tenant_id` + PostgreSQL RLS (`app.current_tenant_id`) | Strict tenant boundaries on every query path |
| **Loop-scoped async pools** | Cache the pool per running event loop | Prevents `Event loop is closed` across Streamlit reruns |
| **Strict Pydantic v2** | `extra="forbid"` on all REST/MCP/JWT models | Unknown fields rejected (422); secure by default |
**The centerpiece SQL** (`$1 = query vector`, `$2 = user roles`, `$3 = limit`, `$4 = tenant_id`):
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
### Single-Pass SQL RRF Dense Halfvec and Sparse Tsvector in One CTE
Hybrid retrieval fuses semantic (dense) and keyword (sparse) signals without leaving the database:
```sql
-- Single-pass hybrid retrieval: dense halfvec cosine + sparse GIN tsvector,
-- fused with Reciprocal Rank Fusion (k=60) in ONE CTE, ONE round-trip.
--
-- $1 = query vector            $2 = query text
-- $3 = user roles              $4 = tenant_id
-- $5 = dense_weight            $6 = sparse_weight
-- $7 = rrf_k (default 60)      $8 = final limit
-- $9 = per-leg pool (limit per leg)
--
-- Two score types live on incompatible scales:
--   * cosine similarity ~ 0..1 (bounded, same range for every query)
--   * ts_rank            ~ 0..N (unbounded, term-frequency dependent)
-- A raw weighted sum would let the larger-magnitude signal dominate.
-- RRF is scale-free: it fuses RANKS, not scores -- rank 1 -> 1/(60+1),
-- rank 2 -> 1/(60+2), etc. -- so dense and sparse combine fairly.
WITH dense AS (
    -- Leg 1: semantic (dense) retrieval. 1 - distance = cosine similarity.
    -- RBAC pre-filter (`allowed_roles ?|`) runs BEFORE ranking, so restricted
    -- chunks never enter the ranking or leave PostgreSQL.
    SELECT c.id::text AS chunk_id,
           d.document_id, d.title, c.chunk_index, c.content,
           1 - (c.embedding::halfvec(1536) <=> $1::vector::halfvec(1536)) AS similarity,
           ROW_NUMBER() OVER (
               ORDER BY c.embedding::halfvec(1536) <=> $1::vector::halfvec(1536)
           ) AS rnk                                 -- dense rank (1 = best)
    FROM document_chunks c
    JOIN documents d ON c.document_id = d.id
    WHERE d.allowed_roles ?| $3::text[]            -- in-DB RBAC pre-filter
      AND d.tenant_id = $4                          -- multi-tenant isolation
      AND c.embedding_model = 'text-embedding-3-small'
    ORDER BY c.embedding::halfvec(1536) <=> $1::vector::halfvec(1536)
    LIMIT $9                                        -- cap dense candidate pool
),
sparse AS (
    -- Leg 2: keyword (sparse) retrieval via PostgreSQL full-text search.
    -- ts_rank scores term matches; we rank rows descending by that score.
    -- Same RBAC + tenant pre-filter, applied before ranking.
    SELECT c.id::text AS chunk_id,
           d.document_id, d.title, c.chunk_index, c.content,
           ts_rank(c.tsv, plainto_tsquery('english', $2)) AS text_rank,
           ROW_NUMBER() OVER (
               ORDER BY ts_rank(c.tsv, plainto_tsquery('english', $2)) DESC
           ) AS rnk                                 -- sparse rank (1 = best)
    FROM document_chunks c
    JOIN documents d ON c.document_id = d.id
    WHERE d.allowed_roles ?| $3::text[]            -- in-DB RBAC pre-filter
      AND d.tenant_id = $4                          -- multi-tenant isolation
      AND c.tsv @@ plainto_tsquery('english', $2)   -- keyword match (GIN index)
    ORDER BY text_rank DESC
    LIMIT $9                                        -- cap sparse candidate pool
)
-- Fuse the two ranked lists with a FULL OUTER JOIN on chunk_id.
--   * chunk in both lists   -> both RRF terms added
--   * chunk in only one list-> single RRF term (missing rank -> 0 via COALESCE)
SELECT COALESCE(dn.chunk_id, sp.chunk_id) AS chunk_id,
       COALESCE(dn.document_id, sp.document_id) AS document_id,
       COALESCE(dn.title, sp.title) AS title,
       COALESCE(dn.chunk_index, sp.chunk_index) AS chunk_index,
       COALESCE(dn.content, sp.content) AS content,
       COALESCE(dn.similarity, 0.0) AS similarity,
       COALESCE(sp.text_rank, 0.0) AS text_rank,
       dn.rnk AS dense_rank, sp.rnk AS sparse_rank,
       -- RRF score = dense_weight/(k + dense_rank) + sparse_weight/(k + sparse_rank)
       COALESCE($5::float8 / ($7::int + dn.rnk), 0.0)
         + COALESCE($6::float8 / ($7::int + sp.rnk), 0.0) AS rrf_score   -- k=60
FROM dense dn
FULL OUTER JOIN sparse sp ON dn.chunk_id = sp.chunk_id
ORDER BY rrf_score DESC
LIMIT $8;                                           -- final fused top-k
```
**Why this way:**
- **Incompatible scales.** Cosine similarity is bounded (≈0–1 for `halfvec`), while `ts_rank` is unbounded and term-frequency dependent. A weighted sum of raw scores would let the larger-magnitude signal dominate and require constant re-calibration. RRF is **scale-free**: it fuses *ranks*, not scores — rank 1 contributes `1/(60+1)`, rank 2 contributes `1/(60+2)`, etc. — so dense and sparse results combine fairly with no cross-model tuning.
- **One round-trip.** Both legs run in a single CTE in one query; the RBAC pre-filter (`allowed_roles ?|`) and tenant filter are applied inside each leg *before* ranking, so restricted chunks never leave PostgreSQL and the app receives one fused, ranked result set per network round-trip.
- **FULL OUTER JOIN.** A chunk in both lists gets both RRF terms; a chunk in only one list gets a single term (a missing rank contributes `0` via `COALESCE`). Default `k=60` dampens top-rank dominance and is tunable via `rrf_k`. If the `tsv` column is missing or Postgres is too old, the code falls back to dual-query Python RRF.

## 4. Security and Guardrails
- **Identity:** OAuth 2.0 PKCE + stateless HMAC-signed sessions (zero Redis; 15-min idle / 12-h max), JWKS RS256 verification with `issuer=iss` binding, strict `UserClaims`.
- **RBAC:** one canonical `sanitize_roles_for_query()` used across pgvector, all cloud adapters, shared memory, and REST/MCP paths; `@secured_mcp_tool` + `require_roles()` guards.
- **Zero AST dynamic execution:** no `eval`/`exec`/`compile`/`__import__`/`os.system`/`pickle.loads` (scanned via `quality_gate.ai_governance.ast_policy`).
- **Prompt-injection defense:** retrieved chunks are untrusted — fenced with source tags, `PromptInjectionGuard` sanitizes, `GroundingGuardrail` rejects answers without verifiable `[Doc, Chunk]` citations.
- **Agent brakes:** 60 req/min rate limit, 8K/request + 50K/issue token circuit breakers (DB ledger), `is_blocked` emergency kill switch, hard `asyncio.wait_for` timeouts. *The SDLC pipeline is a fixed LangGraph state machine bounded by `max_repairs` (default 1), sandbox isolation, AST policy, and HITL sign-off on high-risk files.*
- **Output governance:** moderation, PII redaction, domain disclaimers (`healthcare`/`legal`/`financial`), and `X-AI-Generated` / `X-AI-Model` provenance headers. SSE `/query/stream` supports fail-closed buffered mode via `RAG_STREAM_BUFFER_GATE=true` — raw tokens are withheld until grounding/citation/governance gates pass, so blocked answers never leak mid-stream (they surface only as a `guardrail` event).
- **Framework alignment:** SOC-2 / HIPAA controls, NIST AI RMF, ISO/IEC 42001, EU AI Act (EN 18286:2026), and OWASP LLM Top 10 / ASI01–ASI10 mapped to deterministic controls. Full crosswalk against the official **2026 editions** (LLM01–10:2026 incl. Hidden Context Exposure & Vector Weaknesses, ASI01–10:2026, GenAI Data Security Best Practices v2.0): [`docs/OWASP_2026_ALIGNMENT.md`](docs/OWASP_2026_ALIGNMENT.md).
## 5. Subsystems
- **Hybrid ingestion & RAG:** 64KB SHA-256 de-dup (unchanged files skipped), contextual chunk headers, 800-token chunks, batch embeddings with backoff, RRF hybrid search, optional CrossEncoder re-rank, `reorder_chunks_extremities()` anti-"lost in the middle", and `thinking_budget` context scaling (up to 32K).
- **RAG Triad evaluator:** Context Relevance / Faithfulness / Answer Relevance; `PASS ≥ 0.70`, `WARNING ≥ 0.45`, else `FAIL`.
- **FastMCP gateway:** Streamable HTTP (MCP 2025-03-26), RFC 9728 metadata, RFC 8707 resource binding, strict schemas, rate limiter + token breakers.
- **Observability:** OpenTelemetry (OTLP gRPC + Jaeger + Azure App Insights) with `rag_triad_evaluation` / `rag_access_audit` spans, `X-Request-ID` response header propagation via `trace_http_requests` middleware, `Cache-Control: no-store` on `/health`, `/healthz`, and `/readyz` probes, plus audit tables.
- **Single incident intake:** `POST /api/v1/incidents` accepts bugs, features, and incidents — **asynchronously** (202 + `incident_id`, durable outbox record, background LangGraph SDLC patch pipeline: propose → audit → test → PR → HITL on high-risk files) with outcome polling via `GET /api/v1/sdlc/status/{incident_id}`; the request thread is never blocked on the workflow.
- **Autonomous SDLC:** LangGraph `PostgresCheckpointSaver` (time-travel replay), CrewAI tiered roles (`arch-synthesizer` / `cross-model-judge` / `test-triager`), Hermes skills — runs under `autonomous_pr_review` (bounded by AST checks + tests).
- **Multi-cloud:** `RETRIEVAL_BACKEND` switches between `pgvector` / `azure` / `gcp` / `databricks`; all adapters share the `VectorSearchProvider` protocol and `sanitize_roles_for_query()` across quad-mode adapters.
- **Dependency supply-chain hygiene:** quality-gate pinned to one immutable 40-hex SHA across four surfaces (`requirements*.txt`, `.pre-commit-config.yaml`, CI reusable-workflow ref) bumped atomically and guarded by `tests/test_dependency_hygiene_2026.py`; boot-time provenance logging; weekly staleness-issue bot; `scripts/check_quality_gate_sync.py` drift gate; requirements-as-truth doctrine (`audit/uv.lock` = non-authoritative scanner snapshot, kept out of the repo root so hosters like Streamlit Cloud cannot auto-select it as an installer input).
## 6. Tech Stack
Python · FastAPI · FastMCP · Streamlit · PostgreSQL 18 + pgvector · OpenTelemetry · LangGraph · CrewAI · OAuth 2.0 PKCE / JWKS · Docker Compose / Kubernetes.
## 7. Testing
- `python -m pytest -q` → **599 passed, 1 deselected** (`@pytest.mark.integration` deselected by default via `pytest.ini`; run `pytest -m integration` for the Docker pgvector container check; offline test config in `tests/conftest.py` sets `SKIP_STARTUP_SCAN=true`; retry backoff sleep and streaming LLM test are mocked offline; de-vendoring is complete - the entire suite runs against the pinned installed `quality-gate` v0.2.1+, with pin consistency, shadow resolution, and a re-vendoring detector guarded by `tests/test_dependency_hygiene_2026.py`).
- `tests/test_architectural_invariants.py` pins the six invariants (in-DB RBAC, empty-role short-circuit, structural subtyping, loop-scoped pools, strict Pydantic, zero AST execution via `quality_gate/ai_governance/validators.py` `os.walk` pruning of `SKIP_DIRS`).
## 8. Interview Q and A
| Question | Answer |
|---|---|
| Why filter in the DB instead of Python? | Post-filtering top-k causes recall starvation and leaks restricted data into RAM/prompt. The pre-filter excludes rows before ranking. |
| Why `jsonb_ops` over `jsonb_path_ops`? | `jsonb_path_ops` only speeds up containment (`@>`); `?\|` needs `jsonb_ops`. |
| Why RRF for hybrid search? | Dense and sparse scores are on different scales; rank-based fusion avoids distortion. |
| How do you stop an agent looping or overspending? | Rate limit + token budgets + step cap + repeat guard + kill switch. |
| Why HITL in SDLC? | Code patches run on an isolated branch/PR bounded by tests; high-risk files require human approval before merge. |
| How do you defend against poisoned documents? | Treat chunks as untrusted: fence with source tags, sanitize, and require verifiable citations. |
## 9. Key Numbers
~50–75% vector RAM savings · 60 req/min · 8K/req & 50K/issue token budgets · 12-step cap · **599 tests pass** · 30-case replay **1.000** · AMM maturity **100/100 (Level 5)**.
## 10. Quick Start
Configure `.env` (e.g., `DATABASE_URL`, OAuth/JWKS, and embedding API keys) before starting the API/UI:
```bash
pip install -r requirements.txt
python -m pytest -q                    # 1. test suite
docker compose up -d                   # 2. PG18 + pgvector (auto-loads schema.sql)
python -m uvicorn app.main:app --port 8000   # 3. FastAPI + FastMCP (/mcp)
python -m streamlit run streamlit_app.py     # 4. Streamlit UI (:8501)
python -m agent status                 # 5. SDLC CLI
```
## 11. Verification and Test Suite
Note: Commit `66e86eb` condensed prior `## 2.c`/`## 7.c` tables (`1f77a91`, rows 1–10); rows below track new material gaps identified in the Dec 20–22, 2026 safeguard review (no source edits applied).
| # | Safeguard / Gap (Dec 20–22, 2026) | Status vs Repo A | Recommended Control and Target | Source |
|---|---|---|---|---|
| 1 | **FastMCP `enabled` auth bypass (`CVE-2026-156830`, `<=4.2.7`)** | Floor raised Dec 2026 to `fastmcp>=3.4.17,<4` (patches the four GHSA bundle advisories on 3.x, verified against the installed 3.4.17); residual: `CVE-2026-156830` still requires `>=4.2.8` - mitigated structurally (`gateway.py` does not call `from_function(enabled=...)`); risk note inline in both requirements files | Re-validate gateway against FastMCP 4 API, then raise floor to `>=4.2.11` and add auth-flag regression test | [NVD CVE-2026-156830](https://nvd.nist.gov/vuln/detail/CVE-2026-156830) |
| 2 | **MCP interpreter unauth HTTP RCE (`CVE-2026-155815`, `1.2.4–1.2.5`)** | Mitigated structurally (`CVE-2026-95858` non-loopback bind guard + `ASTPolicyGate`), gap: not listed in `SupplyChainAuditGate` / `tests/test_safeguards_2026_daily.py` | Add `mcp-python-interpreter` `1.2.4–1.2.5` to supply-chain scan + test | [NVD CVE-2026-155815](https://nvd.nist.gov/vuln/detail/CVE-2026-155815) |
| 3 | **MCP CLI sibling-prefix path escape (`CVE-2026-155816`, `CVE-2026-25871`, `<=0.2.5`)** | Partial: `tests/*2026*.py` test `../` and encoded traversal, gap: no sibling-prefix confinement test (`/app` vs `/app2`) | Add sibling-prefix path-jail test to `tests/test_safeguards_2026_daily.py` | [NVD CVE-2026-155816](https://nvd.nist.gov/vuln/detail/CVE-2026-155816), [NVD CVE-2026-25871](https://nvd.nist.gov/vuln/detail/CVE-2026-25871) |
| 4 | **LangGraph Postgres/SQLite dotted namespace crossover (`CVE-2026-115883`)** | Partial: `langgraph-checkpoint==4.3.2` in `uv.lock`; custom `PostgresCheckpointSaver` validates `thread_id`, gap: no dotted-namespace test or `langgraph-checkpoint-postgres<3.1.3` supply-chain rule | Add namespace-label isolation test + `DEP` check for `<3.1.3` | [NVD CVE-2026-115883](https://nvd.nist.gov/vuln/detail/CVE-2026-115883) |
| 5 | **MCP Atlassian SSE auth bypass, SSRF and JQLi (`CVE-2026-152979`, `152952`, `145476`)** | Package not used in Repo A, gap: `tests/*2026*.py` lack explicit `/sse` and `/messages` auth-middleware parity check and `mcp-atlassian<0.24.9` block rule | Add SSE transport auth parity check + supply-chain range rule | [CVE-2026-152979](https://www.cve.org/CVERecord?id=CVE-2026-152979), [CVE-2026-152952](https://www.cve.org/CVERecord?id=CVE-2026-152952), [CVE-2026-145476](https://www.cve.org/CVERecord?id=CVE-2026-145476) |
| 6 | **Spoofed `skills.sh` setup scripts (`dxgibudget.exe` / EtherHiding) and `ePCA` formal checks** | Partial: container `@sha256:` pinning enforced (`validate_delegated_agent_spec`), gap: no `SKILL.md` auto-exec/script provenance check (open lockfile item: `orjson==3.13.0` still in `uv.lock` under existing `CVE-2026-120505`/`120506`) | Add `SKILL.md` provenance/script gate; evaluate SMT/precondition checks (`ePCA`) for high-risk actions | JFrog Security Research (Dec 2026); alphaXiv `ePCA` |
| 7 | **MCP cross-connection response forgery (`CVE-2026-157949`, Dec 22, 2026)** | Partial: `Mcp-Session-Id` bound to `principal_id` (`CVE-2026-52869` in `tests/test_safeguards_2026_daily.py`), gap: no JSON-RPC request-ID unpredictability/cross-session correlation test | Add session-scoped JSON-RPC request-ID isolation test + `quarkus-mcp-server-core` note | [CVE-2026-157949](https://www.cve.org/CVERecord?id=CVE-2026-157949) |
| 8 | **`AI-Hulud` coding-agent config worm (Dec 2026)** | Partial: `.env` patch guard and `@sha256:` image pinning exist, gap: no protected-path or hook scan for `.claude/`, `.cursor/`, `.vscode/tasks.json`, `CLAUDE.md`, `AGENTS.md` | Block untrusted agent/PR mutations to editor/agent auto-exec config files + regression test | Air Security / TechCrunch / CSO Online (Dec 2026) |
| 9 | **Windows/WSL URL launcher subexpression injection (`CVE-2026-119025`, `open 7.2.0–11.0.0`) and CLI token leak (`CVE-2026-115885`, `langgraph-cli 0.4.15–0.4.32`)** | Partial: `validate_shell_command()` blocks `$()`, and `open`/`langgraph-cli` absent from `uv.lock`, gap: no URL-embedded `$(...)` check or `langgraph-cli` `DEP` / verbose stdin-secret redaction test | Reject `$(...)` in URLs handed to OS launchers; add `langgraph-cli` `0.4.15–0.4.32` supply-chain rule | [NVD CVE-2026-119025](https://nvd.nist.gov/vuln/detail/CVE-2026-119025), [CVE-2026-115885](https://www.cve.org/CVERecord?id=CVE-2026-115885) |
| 10 | **MCP tool-metadata poisoning (`MCPTox`, arXiv:2508.14925) and multi-stage gateway (`MCP-Guard`, arXiv:2508.10991)** | Partial: `verify_tool_manifest_integrity()` pins manifest hashes (`tests/test_enterprise_rag_guardrails_2026_v2.py`), gap: no docstring/description indirect-injection test | Add `MCPTox`-style tool-description sanitization test and evaluate syntactic-neural-arbitrator pipeline | [arXiv:2508.14925](https://arxiv.org/abs/2508.14925), [arXiv:2508.10991](https://arxiv.org/abs/2508.10991) |
| 11 | **Cedar Policy-as-Code autoformalization (ICML AIWILD 2026, arXiv:2606.26649)** | Reference update: runtime policy relies on Python/AST/regex checks and `PolicyBundle`, gap: no formal policy compilation/verification stage for natural-language tool rules | Evaluate generator-critic policy compilation (e.g. Cedar) for high-stakes tool actions | [arXiv:2606.26649](https://arxiv.org/abs/2606.26649) |
| 12 | **Agent Mesh MCP header spoofing and JSON-RPC parsing conflict (`CVE-2026-158226`, `158227`, `158228`, Dec 23, 2026)** | Partial: `app/mcp/gateway.py` validates `Origin`/`Host`/`Sec-Fetch-Site`/`Content-Type` and binds `Mcp-Session-Id`, gap: no untrusted proxy tool-header stripping (`X-Mesh-Mcp-Tool` class) or duplicate/mixed-case JSON-RPC key rejection test in `tests/*2026*.py` | Strip/ignore client-supplied MCP routing headers and add strict case-sensitive duplicate-key JSON-RPC test | [NVD CVE-2026-158226](https://nvd.nist.gov/vuln/detail/CVE-2026-158226), [NVD CVE-2026-158227](https://nvd.nist.gov/vuln/detail/CVE-2026-158227), [CVE-2026-158228](https://www.cve.org/CVERecord?id=CVE-2026-158228) |
| 13 | **`one-mcp` installed-tool credential disclosure (`CVE-2026-159135`, `<=1.0.13`, Dec 24, 2026)** | Package not used; `@secured_mcp_tool` / `require_roles()` enforced, gap: `tests/*2026*.py` lack an RBAC/redaction test for MCP metadata/registry endpoints (`default_envs_json`, `headers_json`, `args_json`) and `one-mcp<=1.0.13` `DEP` rule | Add secret-redaction + admin-only regression test on gateway metadata/registry paths and `one-mcp<=1.0.13` rule | [CVE-2026-159135](https://www.cve.org/CVERecord?id=CVE-2026-159135) |
| 14 | **`mcp-memory-service` loopback HTTP/SSE CSRF (`CVE-2026-157289`, `<12.6.0`, Dec 22, 2026)** | Partial: `validate_mcp_origin()` checks `Host`/`Origin`/`Sec-Fetch-Site`, gap: `MCP_REQUIRE_ORIGIN` defaults `false` and `validate_mcp_auth_bind_posture()` (`app/mcp/gateway.py`) exempts loopback from `REQUIRE_GOOGLE_AUTH`; no wildcard-CORS loopback CSRF test or `mcp-memory-service<12.6.0` rule | Test rejecting wildcard CORS / unauthenticated cross-site `tools/call` on loopback `/mcp` and add `mcp-memory-service<12.6.0` rule | [NVD CVE-2026-157289](https://nvd.nist.gov/vuln/detail/CVE-2026-157289) |
| 15 | **`mongodb-mcp-server` multi-user export disclosure (`CVE-2026-159017`, `3.0.0–3.5.999`, Dec 23, 2026)** | Package not used; `tenant_id` + `Mcp-Session-Id` principal binding exist (`CVE-2026-52869`), gap: no cross-user exported artifact listing test in `tests/*2026*.py` or `mongodb-mcp-server` range rule | Add multi-user export/artifact isolation test and `mongodb-mcp-server` `3.0.0–3.5.999` `DEP` rule | [CVE-2026-159017](https://www.cve.org/CVERecord?id=CVE-2026-159017) |
| 16 | **`n8n` LangChain node `base_url` header exfiltration (`CVE-2026-159204`, `2.22.0–2.50.18`/`3.0–3.7.4`/`3.8.0`)** | Package not used, gap: `tests/*2026*.py` lack an outbound LLM `base_url` allowlist test verifying custom/auth headers (`OPENAI_CUSTOM_HEADERS`, `Authorization`) are never sent to redirected hosts | Add LLM endpoint `base_url` allowlist and header-forwarding regression test | [CVE-2026-159204](https://www.cve.org/CVERecord?id=CVE-2026-159204) |
| 17 | **`AgentCrew` MCP tool `inputSchema` `$ref` SSRF/LFR (`CVE-2026-144453`, `<0.25.1`, Dec 3, 2026 — prior advisory, newly flagged gap)** | Partial: `verify_tool_manifest_integrity()` pins manifest hashes, gap: no regression test or schema sanitizer rejecting external/`file://` `$ref` pointers during MCP tool ingestion | Reject external and `file://` `$ref` pointers in MCP `inputSchema` parsing + regression test | [CVE-2026-144453](https://www.cve.org/CVERecord?id=CVE-2026-144453) |
| 18 | **`@yawlabs/fetch-mcp` literal-IP redirect-hop SSRF (`CVE-2026-159632`, `0.3.0–<0.7.1`, Dec 25, 2026)** | Partial: `verify_safe_url_and_traversal()` (`agent/guardrails.py:238`) inspects `redirect_chain` and `_is_non_public_ip_host()` (`tests/test_safeguards_2026_daily.py`), gap: runtime outbound HTTP clients (`app/db/databricks_search.py:91`, `app/db/gcp_search.py:152`, `app/mcp/gateway.py:1245`) lack tests pinning `follow_redirects=False` or per-hop literal-IP validation, and `@yawlabs/fetch-mcp` is unlisted in supply-chain rules | Add redirect-disabled/per-hop literal-IP SSRF regression tests for outbound HTTP clients + `@yawlabs/fetch-mcp<0.7.1` `DEP` note | [CVE-2026-159632](https://www.cve.org/CVERecord?id=CVE-2026-159632) |
| 19 | **OpenClaw `mcporter` `/mcp` Host/Origin DNS rebinding (`CVE-2026-159434`, `0.11.0–<0.20.1`, Dec 24, 2026)** | Partial: `validate_mcp_origin()` (`app/mcp/gateway.py:400`) checks `Host`/`Origin` when configured, gap: `MCP_REQUIRE_ORIGIN` defaults `false`, empty `MCP_ALLOWED_HOSTS` skips host allowlisting, and `validate_mcp_auth_bind_posture()` (`app/mcp/gateway.py:751`) permits non-loopback bind when `MCP_ALLOWED_HOSTS` is set even with `REQUIRE_GOOGLE_AUTH=false`; `mcporter` unlisted | Test fail-closed default `Host`/`Origin` + auth enforcement on `/mcp` HTTP serving + `mcporter<0.20.1` `DEP` note | [NVD CVE-2026-159434](https://nvd.nist.gov/vuln/detail/CVE-2026-159434) |
| 20 | **Quarkus MCP predictable transient notification IDs (`CVE-2026-157950`, Dec 24, 2026)** | Partial: `MCPSessionGuard` (`app/mcp/gateway.py:523`) binds `Mcp-Session-Id` to `principal_id` (`CVE-2026-52869`, `CVE-2026-59951`), gap: no regression test verifies transient SSE/notification subscription IDs are CSPRNG-generated (non-sequential) and ownership-checked against cross-user interception or termination (complements Row 7) | Add CSPRNG entropy + principal-ownership test for transient notification/subscription IDs | [NVD CVE-2026-157950](https://nvd.nist.gov/vuln/detail/CVE-2026-157950) |
| 21 | **`mcp-for-stata` Windows subprocess `dofile_path` OS command injection (`CVE-2026-159269`, `<=1.22.0`, Dec 24, 2026)** | Package not used; `app/mcp/gateway.py:1250,1266` uses list-form `subprocess.run` without `shell=True`, gap: `tests/*2026*.py` lack a Windows argument/metacharacter injection regression test (`%VAR%`, `^`, `&`, quoted filenames) and `mcp-for-stata<=1.22.0` `DEP` rule | Add Windows path/arg sanitization test for subprocess/launcher helpers + `mcp-for-stata<=1.22.0` `DEP` rule | [CVE-2026-159269](https://www.cve.org/CVERecord?id=CVE-2026-159269) |
| 22 | **Decoupled ontology runtime policy authorization (`AgenticRei`, arXiv:2612.04095, Dec 2026)** | Reference update: runtime policy relies on procedural Python/AST/regex checks (`agent/guardrails.py`, `quality_gate.guardrails.RuntimeToolPEP`), gap: no externalized declarative/ontology policy reasoner separating action authorization from application code (complements Row 11 Cedar) | Evaluate decoupled ontology/declarative PDP for high-impact tool authorization | [arXiv:2612.04095](https://arxiv.org/abs/2612.04095) |
| 23 | **Future AGI `MCPConnectorOAuthCallbackView` reflected XSS (`CVE-2026-160107`, `<1.64.0`, Dec 26, 2026)** | Package not used; `streamlit_app.py:_handle_oauth_callback()` (`L231–264`) reads `code`/`state` only and does not render `error`/`error_description`, gap: no regression test guards against unescaped OAuth callback `error`/`error_description` rendering in future HTML handlers, and `future-agi<1.64.0` is unlisted in supply-chain scan rules | Add `html.escape()` / safe-text regression test for OAuth callback error parameters + `future-agi<1.64.0` `DEP` note | [NVD CVE-2026-160107](https://nvd.nist.gov/vuln/detail/CVE-2026-160107), [CVE-2026-160107](https://www.cve.org/CVERecord?id=CVE-2026-160107) |
| 24 | **AtlasAiDev MCP Server for WordPress Stored XSS (`CVE-2026-159313`, `<2.0.10`, Dec 25, 2026)** | Package not used; `streamlit_app.py` uses `unsafe_allow_html=True` at multiple sites (`L801, 849, 865, 939, 1572, 1643`), and `tests/test_security_guardrails_2026.py` tests Markdown exfil link neutralization, gap: no regression test verifies HTML-escaping of MCP-returned/persisted content before rendering inside `unsafe_allow_html=True` blocks, and `ai-workflow-automation-ai-agent-hub<2.0.10` is unlisted | Add stored-XSS HTML-neutralization test for persisted/MCP-sourced content rendered in UI HTML blocks + `DEP` note | [CVE-2026-159313](https://www.cve.org/CVERecord?id=CVE-2026-159313) |
| 25 | **MCP implicit cross-object over-reach (`OverReach`, arXiv:2612.04826, Dec 4, 2026 — prior paper, newly flagged gap)** | Partial: `pgvector` enforces in-DB `allowed_roles ?|` and `tenant_id` FORCE RLS, and `app/mcp/gateway.py` binds explicit `allowed_roles` and `Mcp-Session-Id` principal (`CVE-2026-52869`), gap: no regression test in `tests/*2026*.py` verifies implicit/nested object expansion (related records, summaries, cross-referenced memories) satisfies caller `allowed_roles` and `tenant_id` | Add database-oracle over-reach regression test asserting nested/referenced items returned by MCP tools remain within caller grant | [arXiv:2612.04826](https://arxiv.org/abs/2612.04826) |
| 26 | **Formally verified harness guards (`TAP`, arXiv:2612.19882, Dec 12, 2026) and meta-reasoning guardrails (`MetaGrail`, arXiv:2612.28644, Dec 17, 2026)** | Reference update: extends Rows 11 (Cedar) and 22 (`AgenticRei`); runtime policy relies on procedural Python/AST checks (`agent/guardrails.py`, `quality_gate.guardrails.RuntimeToolPEP`), gap: no Lean/SMT machine-checked tool-call reference monitor or structured security-knowledge meta-reasoning auditor for multi-turn trajectories | Evaluate Lean-verified harness reference monitors (`TAP`) for irreversible SDLC actions and `MetaGrail`-style condition auditing on high-impact tool chains | [arXiv:2612.19882](https://arxiv.org/abs/2612.19882), [arXiv:2612.28644](https://arxiv.org/abs/2612.28644) |
| 27 | **EMCP Tools / EMCP Lite leading-whitespace protected-meta auth bypass (`CVE-2026-160407`, `<3.23.5` / `<1.0.20`, Dec 26, 2026)** | Package not used; `app/memory/store.py:_safe_key` (`L198–201`) strips leading/trailing whitespace, gap: `tests/*2026*.py` lack a regression test verifying keys/paths are normalized *before* protected-key/path authorization checks (e.g., `" .env"`, `" _protected"`), and `emcp-tools`/`emcp-lite` are unlisted in supply-chain scan rules | Normalize/strip keys and paths strictly before auth/denylist checks; add leading-whitespace bypass test + `DEP` note | [NVD CVE-2026-160407](https://nvd.nist.gov/vuln/detail/CVE-2026-160407) |
| 28 | **FastMCP Dec 22, 2026 GHSA bundle (`GHSA-6hqr-xhrp-282v`, `GHSA-c2xp-w798-5c6j`, `GHSA-qj57-rjw3-rgx3`, `GHSA-rr78-9cpj-xghq` — prior advisories, newly flagged gap)** | Open floor: `requirements.txt:28` and `requirements-gateway.txt:3` allow `fastmcp>=3.2.0` (admitting `<3.4.17` and `<4.2.11`); Streamlit Cloud installs `fastmcp==3.4.17` (patches these 4 GHSAs on 3.x only; Row 1's `CVE-2026-156830` still requires `>=4.2.8`); `MCPSessionGuard` binds `Mcp-Session-Id` (`CVE-2026-52869`), gap: no OAuth body-size cap test (`GHSA-qj57-rjw3-rgx3`), root JSON-Schema `$ref`/`title` confusion test (`GHSA-c2xp-w798-5c6j`), or mounted background-task middleware parity test (`GHSA-rr78-9cpj-xghq`) | Raise floor to `fastmcp>=4.2.11` (or `>=3.4.17,<4` with explicit Row 1 risk note) and add OAuth body-cap, schema `$ref`/`title`, and task-middleware tests | [PrefectHQ/fastmcp advisories](https://github.com/PrefectHQ/fastmcp/security/advisories) |
| 29 | **Authenticated delegation and JIT policy synthesis (`AgentGuard`, `arXiv:2612.36688`, Dec 22, 2026 — prior paper, newly flagged gap)** | Reference update: extends Rows 11 (Cedar), 22 (`AgenticRei`), and 26 (`TAP`/`MetaGrail`); `app/mcp/gateway.py` binds Google OAuth bearer auth (`RFC 8707`/`9728`) and static `TOOL_REQUIRED_ROLES`, gap: no task-scoped delegated agent credential or JIT formally verified authorization policy synthesized separately from the caller's standing bearer token | Evaluate separating standing user auth from per-task delegated agent identity and verified JIT policy synthesis for high-impact tool chains | [arXiv:2612.36688](https://arxiv.org/abs/2612.36688) |
| 30 | **Introspective serving IPI firewall (`SafeServe`, `arXiv:2612.25579`, Dec 15, 2026 — prior paper, newly flagged gap)** | Reference update: `PromptInjectionSanitizer` and `ContextAssembler` defend strictly at text/HTML/Unicode layers (no activation or page-level attention telemetry from inference serving), gap: multi-turn reasoning over external chunks lacks decode-time attention attribution to flagged pages or KV-prefix clean rollback | Track for self-hosted inference tiers (vLLM/open-weight reasoning models); keep text/fence/RBAC/GroundingGuardrail controls authoritative on hosted APIs | [arXiv:2612.25579](https://arxiv.org/abs/2612.25579) |
| 31 | **VoiceMode MCP `install_dir` arbitrary deletion / `git reset --hard` (`CVE-2026-160699`, `<9.2.0`, Dec 28, 2026)** | Package not used; `agent/workflow.py:2606,2620` confines `shutil.rmtree` cleanup to `self.root` (`pytest-of-*`, `__pycache__`, `.pytest_cache`) and `SKIP_DIRS`, gap: `tests/*2026*.py` lack a regression test verifying destructive directory/git-reset helpers reject caller-supplied paths outside workspace root or enclosing git repos, and `voicemode<9.2.0` is unlisted in supply-chain rules | Add workspace-root + git-root confinement test for destructive cleanup/reset helpers + `voicemode<9.2.0` `DEP` note | [NVD CVE-2026-160699](https://nvd.nist.gov/vuln/detail/CVE-2026-160699) |
| 32 | **Magic Cloud MCP (`polterguy/mcp`) role-check bypass (`CVE-2026-160676`, `<1.0.1`, Dec 28, 2026)** | Package not used; `app/main.py:536` (`_MCPAuthMiddleware`, commit `2f46747`) enforces Bearer auth when `REQUIRE_GOOGLE_AUTH=true` and `app/mcp/gateway.py` maps all 12 tools in `TOOL_REQUIRED_ROLES`, gap: `tests/*2026*.py` lack a dispatch-parity test verifying no dynamic/direct module endpoint bypasses `TOOL_REQUIRED_ROLES` / `require_roles()`, and `polterguy-mcp<1.0.1` is unlisted | Add MCP dispatch-to-RBAC parity regression test + `polterguy-mcp<1.0.1` `DEP` note | [CVE-2026-160676](https://www.cve.org/CVERecord?id=CVE-2026-160676) |
| 33 | **`drawio-mcp-server` WebSocket missing `Host`/`Origin` validation (`CVE-2026-160652`, `<2.6.0`, Dec 28, 2026)** | Package not used; `validate_mcp_origin()` (`app/mcp/gateway.py:400`) validates HTTP `Host`/`Origin`/`Sec-Fetch-Site` on Streamable HTTP `/mcp` only (`MCP_REQUIRE_ORIGIN` defaults `false`, per Row 19), gap: no WebSocket upgrade `Host`/`Origin` parity test guarding against CSWSH/DNS-rebinding if WS transport is introduced, and `drawio-mcp-server<2.6.0` is unlisted | Add WS upgrade `Host`/`Origin` parity check/test for future WS MCP transports + `drawio-mcp-server<2.6.0` `DEP` note | [NVD CVE-2026-160652](https://nvd.nist.gov/vuln/detail/CVE-2026-160652) |
| 34 | **ECC (`ecc-universal`) MCP server-name OS command injection (`CVE-2026-160584`, `1.10.0–<2.2.2`, Dec 27, 2026)** | Package not used; `PolicyEngine.validate_mcp_stdio_config()` (`agent/guardrails.py:298`) checks command/arg metacharacters and `validate_safe_identifier()` exists, gap: `tests/*2026*.py` lack a regression test verifying MCP server names/identifiers from configs or prompt context are validated before health-check/reconnect hook execution, and `ecc-universal` `1.10.0–2.2.1` is unlisted | Require strict identifier validation for MCP server names entering lifecycle/health-check hooks + `ecc-universal` range note | [CVE-2026-160584](https://www.cve.org/CVERecord?id=CVE-2026-160584) |
| 35 | **Recovery-aware prompt injection surviving rollback (`arXiv:2612.31782`, Dec 2026)** | Reference update: `LangGraphSDLCWorkflow` provides `rollback_patches` and `PostgresCheckpointSaver` HMAC integrity (`tests/test_security_guardrails_2026.py`), gap: no regression test asserts recovery/rollback scans for latent persistent side effects (scheduled jobs, queued outbox rows, altered memory summaries, or external webhooks) created before rollback | Add post-rollback persistence audit verifying no dormant scheduled/outbox/memory side effects survive recovery | [arXiv:2612.31782](https://arxiv.org/abs/2612.31782) |
| 36 | **MCP stale authority under name-keyed approvals (`arXiv:2612.25397`, Dec 2026 — tracked in `docs/OWASP_2026_ALIGNMENT.md` §D-4 / `docs/MASTER_BACKLOG.md` #3)** | Partial: `verify_tool_manifest_integrity()` (`app/mcp/gateway.py:2813`) computes a SHA-256 digest over `name`, `required_roles`, `annotations`, `description`, and JSON schema, gap: HITL approval decisions are not yet bound per-tool to individual tool-definition digests so silent schema/description widening (>25% of logged updates in paper) forces re-approval | Bind HITL approvals to per-tool `schema+description` SHA-256 digest and invalidate on drift | [arXiv:2612.25397](https://arxiv.org/abs/2612.25397) |
| 37 | **Multi-agent prompt infection / taint loss across handoffs (`MASIF`, `arXiv:2612.37946`, Dec 2026 — tracked in `docs/OWASP_2026_ALIGNMENT.md` §D-8 / `docs/MASTER_BACKLOG.md` #8)** | Partial: `compact_agent_context()` fences/redacts traces (`tests/test_agentic_ai_2026_updates.py`) and `validate_inter_agent_message()` blocks opaque blobs, gap: no global attribute-based taint propagation or opaque variable-reference boundary across LangGraph/CrewAI handoffs preventing tainted data from losing its untrusted label when passed to privileged nodes | Evaluate `MASIF`-style opaque reference store + persistent taint labels across multi-agent handoff schemas | [arXiv:2612.37946](https://arxiv.org/abs/2612.37946) |
> **Addendum (Dec 24-25, 2026 - dependency-drift remediation):** Phase 1 landed - immutable SHA pin across all four consumption surfaces, `DEPENDENCY SOURCE OF TRUTH` doctrine headers in `requirements*.txt`, demotion banner on `uv.lock` (scanner input only; deliberate rebuild deferred until after Phase 3), `quality_gate/_SYNC_STAMP.json`, boot provenance log, weekly staleness bot, actions-only Dependabot, drift script, and hygiene tests. Phase 2 upstreamed the SOC-2/HIPAA control validators (plus rules-dispatch, HITL token-budget fallback, and SKIP_DIRS improvements) into quality-gate **v0.2.0** (local tag; push pending review) and removed the forked AMM evaluator duplicate from `agent/workflow.py` in favor of the canonical `quality_gate.maturity` re-export. Phase 3 (vendored-tree removal + `ENFORCE_NO_SHADOW=1`) remains. Table rows above stay open; their `uv.lock` observations (rows 1, 4, 6, 9) are intentionally preserved until the deliberate lock rebuild.
>
> **Phase 3 landed (Dec 25, 2026 - de-vendoring):** the vendored `quality_gate/` tree is deleted; the app now consumes the pip-installed **v0.2.0** (`4db59fdd8328dc94a0fdff40af88b69c99de70e2`, pushed and tagged) pinned atomically across the four surfaces. `_SYNC_STAMP.json` retired per plan; anti-shadow enforcement is default-on via `tests/test_dependency_hygiene_2026.py`; `check_quality_gate_sync.py` became a single-source sentinel; the `cli.py`/`governance.py` fail-open hazards are closed (Streamlit `GovernancePipeline` now activates). The deliberate `uv.lock` rebuild remains queued pending confirmation of its original generation command.
>
> **Streamlit Cloud deploy fix (Dec 25, 2026):** the community-cloud app crashed with `ModuleNotFoundError: No module named 'quality_gate'` because Streamlit auto-selected `uv.lock` over `requirements.txt` ("Used: uv-sync with .../uv.lock") and the non-authoritative snapshot omits the git-pinned `quality-gate`. `uv.lock` moved to `audit/uv.lock` (out of the installer-detection surface; scanner/test consumers updated - `SupplyChainAuditGate.scan_manifest` is content-based and unaffected), so cloud installs now resolve from `requirements.txt`, which carries the immutable `quality-gate@2611292` pin. Note: cloud will now also install `fastmcp==3.4.17` (previously omitted by the lock) - Row 1's open floor still applies, though `streamlit_app.py` never imports the MCP gateway. The deliberate lock rebuild remains queued.
