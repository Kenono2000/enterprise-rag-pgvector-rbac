# 🛡️ Enterprise Zero-Trust RAG (pgvector + RBAC)
**One-liner:** A production RAG platform that enforces role-based access control *inside PostgreSQL, before vector ranking* — so restricted chunks never reach app memory or the LLM prompt — plus guarded autonomous SDLC and incident agents.
> Companion toolkit: [`quality-gate`](../quality-gate/README.md) supplies the shared contracts, AST policy, and runtime governance used here.
## Table of Contents
- [1. Why It Exists](#1-why-it-exists)
- [2. Quick Start](#2-quick-start)
- [3. Architecture and Simple Flow](#3-architecture-and-simple-flow)
- [4. Core Design Decisions and Why](#4-core-design-decisions-and-why)
  - [4.1 Core Design Decisions Table](#41-core-design-decisions-table)
  - [4.2 Single-Pass SQL RRF Dense Halfvec and Sparse Tsvector in One CTE](#42-single-pass-sql-rrf-dense-halfvec-and-sparse-tsvector-in-one-cte)
- [5. Security and Guardrails](#5-security-and-guardrails)
- [6. Subsystems](#6-subsystems)
- [7. Tech Stack](#7-tech-stack)
- [8. Testing](#8-testing)
- [9. Key Numbers](#9-key-numbers)
- [10. Interview Q and A](#10-interview-q-and-a)
## 1. Why It Exists
- **Problem:** filtering vector results in Python *after* retrieval causes **recall starvation** (top-k misses valid docs) and leaks restricted data into the app/prompt.
- **Fix:** push RBAC into the SQL pre-filter, make every default fail-closed, and guard the agents that run on top.
## 2. Quick Start
Configure `.env` (e.g., `DATABASE_URL`, OAuth/JWKS, and embedding API keys) before starting the API/UI:
```bash
pip install -r requirements.txt
python -m pytest -q                    # 1. test suite
docker compose up -d                   # 2. PG18 + pgvector (auto-loads schema.sql)
python -m uvicorn app.main:app --port 8000   # 3. FastAPI + FastMCP (/mcp)
python -m streamlit run streamlit_app.py     # 4. Streamlit UI (:8501)
python -m agent status                 # 5. SDLC CLI
```
## 3. Architecture and Simple Flow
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
## 4. Core Design Decisions and Why
### 4.1 Core Design Decisions Table
**Table 4.1 — Core design decisions, mechanisms, and architectural rationale.**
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
### 4.2 Single-Pass SQL RRF Dense Halfvec and Sparse Tsvector in One CTE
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

## 5. Security and Guardrails
- **Identity:** OAuth 2.0 PKCE + stateless HMAC-signed sessions (zero Redis; 15-min idle / 12-h max), JWKS RS256 verification with `issuer=iss` binding, strict `UserClaims`.
- **RBAC:** one canonical `sanitize_roles_for_query()` used across pgvector, all cloud adapters, shared memory, and REST/MCP paths; `@secured_mcp_tool` + `require_roles()` guards.
- **Zero AST dynamic execution:** no `eval`/`exec`/`compile`/`__import__`/`os.system`/`pickle.loads` (scanned via `quality_gate.ai_governance.ast_policy`).
- **Runtime tool PEP (`quality_gate.guardrails.RuntimeToolPEP`):** unified via `app/services/runtime_guard.py` (`validate_runtime_input` / `sanitize_runtime_output`) across `app/api/rag.py`, `app/main.py` (all shared memory routes), `app/mcp/gateway.py` (`pre_mcp_call_guard`, `post_mcp_call_guard`, `validate_mcp_tool_auth_posture`, and all free-text MCP tools), `agent/guardrails.py` (`PolicyEngine.validate_*` / `filter_tools_for_phase`), `agent/policy_governance.py` (`verify_node_tool_privilege`), and `app/mcp/taint_firewall.py` (`validate_handoff`).
- **Prompt-injection defense:** retrieved chunks are untrusted — fenced with source tags, `PromptInjectionGuard` sanitizes, `GroundingGuardrail` rejects answers without verifiable `[Doc, Chunk]` citations.
- **Agent brakes:** 60 req/min rate limit, 8K/request + 50K/issue token circuit breakers (DB ledger), `is_blocked` emergency kill switch, hard `asyncio.wait_for` timeouts. *The SDLC pipeline is a fixed LangGraph state machine bounded by `max_repairs` (default 1), sandbox isolation, AST policy, and HITL sign-off on high-risk files.*
- **Output governance:** moderation, PII redaction, domain disclaimers (`healthcare`/`legal`/`financial`), and `X-AI-Generated` / `X-AI-Model` provenance headers. SSE `/query/stream` supports fail-closed buffered mode via `RAG_STREAM_BUFFER_GATE=true` — raw tokens are withheld until grounding/citation/governance gates pass, so blocked answers never leak mid-stream (they surface only as a `guardrail` event).
- **Framework alignment:** SOC-2 / HIPAA controls, NIST AI RMF, ISO/IEC 42001, EU AI Act (EN 18286:2026), and OWASP LLM Top 10 / ASI01–ASI10 mapped to deterministic controls. Full crosswalk against the official **2026 editions** (LLM01–10:2026 incl. Hidden Context Exposure & Vector Weaknesses, ASI01–10:2026, GenAI Data Security Best Practices v2.0): [`docs/OWASP_2026_ALIGNMENT.md`](docs/OWASP_2026_ALIGNMENT.md).
**Table 5.1 — Daily AI safeguard and advisory gap review (Dec 29, 2026; no brand-new core LangChain/LangGraph/FastMCP/MCP CVEs published Dec 28–29, 2026; no source edits applied; commit `608ea3c` previously condensed the prior `§11` table from `c724a4e`).**
| # | Safeguard / Gap | Status vs Repo A | Recommended Control and Target | Source |
|---|---|---|---|---|
| 1 | **`quality-gate` four-surface SHA pin lag (`4764364` vs `v0.2.2+` / `20cb98a`)** | **Open (material drift)** — local `.venv` resolves editable `quality-gate` `0.2.2` (with `skill_scanner.py`), but `requirements.txt`, `requirements-gateway.txt`, `.pre-commit-config.yaml`, and `.github/workflows/quality-gate.yml` still pin `4764364b752e1986112a5c40a90c376a7b16dec5` (ancestor of `v0.2.2`), omitting the `+15` Dec-2026 CVE ranges, `normalize-before-authorize`, attribution-vs-endorsement shield, and `SKILL.md` scanner on clean installs | Atomically bump all 4 surfaces to the immutable 40-hex commit SHA for `v0.2.2+` and re-run `tests/test_dependency_hygiene_2026.py` + `scripts/check_quality_gate_sync.py --strict` | `requirements.txt:65`, `tests/test_dependency_hygiene_2026.py` |
| 2 | **F5 AI Guardrails / Red Team management-plane SSRF (`CVE-2026-144435`, CISA KEV Dec 9, 2026; prior advisory, newly flagged)** | **Open (regression gap)** — inline guardrail platforms can become SSRF pivot points when private URL flags (`CAI_MODERATOR_ALLOW_WORKFLOW_PRIVATE_URL=True`) are enabled; `RuntimeToolPEP`/`PolicyEngine.verify_safe_url_and_traversal` cover agent/tool URLs, gap: `tests/*2026*.py` lack an explicit management-plane/callback config test confirming no env/flag enables private-IP egress bypass | Add management-plane SSRF regression test asserting private/metadata URLs remain blocked across all config flags and document CISA KEV baseline | [NVD CVE-2026-144435](https://nvd.nist.gov/vuln/detail/CVE-2026-144435), [CSA Analysis](https://cloudsecurityalliance.org/blog/2026/12/09/f5-ai-guardrails-ssrf/) |
| 3 | **`agentic-flow` MCP tool OS command injection (`CVE-2026-58195`, `<2.0.14`, CVSS 8.8; prior advisory, newly flagged)** | **Not used / watchlist** — `ruvnet/agentic-flow` interpolated MCP tool args into `execSync()`; Repo A enforces `validate_mcp_stdio_config`/`validate_shell_command`, gap: `agentic-flow<2.0.14` is unlisted in supply-chain rules | Add `agentic-flow<2.0.14` `DEP` note and keep zero-shell-interpolation invariant in MCP tools | [NVD CVE-2026-58195](https://nvd.nist.gov/vuln/detail/CVE-2026-58195) |
| 4 | **LiteLLM `/public/mcp_hub` unauthenticated MCP enumeration (`CVE-2026-147683`, `1.81.9–<1.89.0`, CVSS 6.9; prior advisory, newly flagged)** | **Not used / test gap** — LiteLLM exposed internal MCP URLs/transports/auth types on `/public/mcp_hub`; Repo A mounts `/api/v1/gateway/metadata` on `@secured_router` (`app/main.py:1617`), gap: `tests/*2026*.py` assert 401 on `/api/v1/documents` only, not `/api/v1/gateway/metadata` | Add unauthenticated `401` regression check for `/api/v1/gateway/metadata` when `REQUIRE_GOOGLE_AUTH=true` + `litellm` range note | [NVD CVE-2026-147683](https://nvd.nist.gov/vuln/detail/CVE-2026-147683) |
| 5 | **FastMCP M2M OAuth issuer binding (`GHSA-vqqp-x5qm-5qp4`, `<4.1.2`, Oct 2026; prior advisory)** | **Mitigated by floor** — `requirements.txt` and `requirements-gateway.txt` pin `fastmcp>=4.2.11` (closes `<4.1.2` and `CVE-2026-156830`); `PolicyEngine.validate_oauth_server_metadata` enforces issuer pinning | Retain floor `>=4.2.11` and track in `tests/test_safeguards_2026_daily.py` | [GHSA-vqqp-x5qm-5qp4](https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-vqqp-x5qm-5qp4) |
| 6 | **Restored Dec 27–28 MCP advisories (`CVE-2026-160699` VoiceMode `<9.2.0`, `CVE-2026-160676` Magic Cloud MCP `<1.0.1`, `CVE-2026-160652` `drawio-mcp-server<2.6.0`, `CVE-2026-160584` `ecc-universal` `1.10.0–2.2.1`)** | **Open (restored from `c724a4e` rows 31–34)** — packages not used; `tests/*2026*.py` still lack (a) destructive `rmtree`/git-reset workspace+git-root confinement test (`agent/workflow.py:2629,2643`), (b) MCP dispatch-to-`TOOL_REQUIRED_ROLES` parity test, (c) WebSocket upgrade `Host`/`Origin` CSWSH parity test, and (d) MCP server-name strict-identifier hook test | Add the 4 regression tests in `tests/test_safeguards_2026_daily.py` and supply-chain range notes | [CVE-2026-160699](https://nvd.nist.gov/vuln/detail/CVE-2026-160699), [CVE-2026-160676](https://www.cve.org/CVERecord?id=CVE-2026-160676), [CVE-2026-160652](https://nvd.nist.gov/vuln/detail/CVE-2026-160652), [CVE-2026-160584](https://www.cve.org/CVERecord?id=CVE-2026-160584) |
| 7 | **Recovery-aware prompt injection surviving rollback (`arXiv:2612.31782`, Dec 2026)** | **Open (restored from `c724a4e` row 35)** — `LangGraphSDLCWorkflow.rollback_patches` (`agent/workflow.py:2539`) and HMAC checkpoints exist, gap: no regression test asserts recovery scans for latent persistent side effects (scheduled jobs, outbox rows, altered memory summaries, or webhooks) created before rollback | Add post-rollback persistence audit verifying no dormant side effects survive recovery | [arXiv:2612.31782](https://arxiv.org/abs/2612.31782) |
| 8 | **Cross-doc metric and status drift (`README.md` §8/§9 & `docs/OWASP_2026_ALIGNMENT.md`)** | **Open (doc hygiene)** — `pytest --collect-only -q` collects **781/782 tests (1 deselected)** vs stale `599` in §8/§9; `docs/OWASP_2026_ALIGNMENT.md` §A still cites removed `README §11 row 24` and lists §D-3 Stages 3–5 as pending while `docs/MASTER_BACKLOG.md` marks Batch-4 #5 done (and prior `c724a4e` rows 36–37 `arXiv:2612.25397`/`2612.37946` are now marked done in §D-4/§D-8) | Reconcile §8/§9 after next full `pytest -q` run and align `docs/OWASP_2026_ALIGNMENT.md` cross-references | `docs/OWASP_2026_ALIGNMENT.md`, `docs/MASTER_BACKLOG.md` |
## 6. Subsystems
- **Hybrid ingestion & RAG:** 64KB SHA-256 de-dup (unchanged files skipped), contextual chunk headers, 800-token chunks, batch embeddings with backoff, RRF hybrid search, optional CrossEncoder re-rank, `reorder_chunks_extremities()` anti-"lost in the middle", and `thinking_budget` context scaling (up to 32K).
- **RAG Triad evaluator:** Context Relevance / Faithfulness / Answer Relevance; `PASS ≥ 0.70`, `WARNING ≥ 0.45`, else `FAIL`.
- **FastMCP gateway:** Streamable HTTP (MCP 2025-03-26), RFC 9728 metadata, RFC 8707 resource binding, strict schemas, rate limiter + token breakers, and **22-method 1:1 functional parity** with the REST API across `RAG`, `Documents`, `Shared Memory`, `SDLC Agent`, `Observability`, and `Token Budget` (synced in both `migration/*.postman_collection.json` files).
- **Observability:** OpenTelemetry (OTLP gRPC + Jaeger + Azure App Insights) with `rag_triad_evaluation` / `rag_access_audit` spans, `X-Request-ID` response header propagation via `trace_http_requests` middleware, `Cache-Control: no-store` on `/health`, `/healthz`, and `/readyz` probes, plus audit tables.
- **Single incident intake:** `POST /api/v1/incidents` accepts bugs, features, and incidents — **asynchronously** (202 + `incident_id`, durable outbox record, background LangGraph SDLC patch pipeline: propose → audit → test → PR → HITL on high-risk files) with outcome polling via `GET /api/v1/sdlc/status/{incident_id}`; the request thread is never blocked on the workflow.
- **Autonomous SDLC:** LangGraph `PostgresCheckpointSaver` (time-travel replay), CrewAI tiered roles (`arch-synthesizer` / `cross-model-judge` / `test-triager`), Hermes skills — runs under `autonomous_pr_review` (bounded by AST checks + tests).
- **Multi-cloud:** `RETRIEVAL_BACKEND` switches between `pgvector` / `azure` / `gcp` / `databricks`; all adapters share the `VectorSearchProvider` protocol and `sanitize_roles_for_query()` across quad-mode adapters.
- **Dependency supply-chain hygiene:** quality-gate pinned to one immutable 40-hex SHA across four surfaces (`requirements*.txt`, `.pre-commit-config.yaml`, CI reusable-workflow ref) bumped atomically and guarded by `tests/test_dependency_hygiene_2026.py`; boot-time provenance logging; weekly staleness-issue bot; `scripts/check_quality_gate_sync.py` drift gate; requirements-as-truth doctrine (`audit/uv.lock` = non-authoritative scanner snapshot, kept out of the repo root so hosters like Streamlit Cloud cannot auto-select it as an installer input).
## 7. Tech Stack
Python · FastAPI · FastMCP · Streamlit · PostgreSQL 18 + pgvector · OpenTelemetry · LangGraph · CrewAI · OAuth 2.0 PKCE / JWKS · Docker Compose / Kubernetes.
## 8. Testing
- `python -m pytest -q` → **599 passed, 1 deselected** (`@pytest.mark.integration` deselected by default via `pytest.ini`; run `pytest -m integration` for the Docker pgvector container check; offline test config in `tests/conftest.py` sets `SKIP_STARTUP_SCAN=true`; retry backoff sleep and streaming LLM test are mocked offline; de-vendoring is complete - the entire suite runs against the pinned installed `quality-gate` v0.2.1+, with pin consistency, shadow resolution, and a re-vendoring detector guarded by `tests/test_dependency_hygiene_2026.py`).
- `tests/test_architectural_invariants.py` pins the six invariants (in-DB RBAC, empty-role short-circuit, structural subtyping, loop-scoped pools, strict Pydantic, zero AST execution via `quality_gate/ai_governance/validators.py` `os.walk` pruning of `SKIP_DIRS`).
## 9. Key Numbers
~50–75% vector RAM savings · 60 req/min · 8K/req & 50K/issue token budgets · 12-step cap · **599 tests pass** · 30-case replay **1.000** · AMM maturity **100/100 (Level 5)**.
## 10. Interview Q and A
**Table 10.1 — Frequently asked architecture, security, and RAG evaluation questions.**
| Question | Answer |
|---|---|
| Why filter in the DB instead of Python? | Post-filtering top-k causes recall starvation (valid docs miss the cutoff) and leaks restricted rows into app RAM or the LLM prompt. `WHERE d.allowed_roles ?\| $2::text[]` excludes unauthorized chunks before vector ranking. |
| Why `jsonb_ops` over `jsonb_path_ops`? | `jsonb_path_ops` is smaller but only accelerates containment (`@>`). The any-role operator `?\|` requires `jsonb_ops` on the GIN index. |
| Why `halfvec(1536)` with HNSW `iterative_scan`? | 16-bit vectors cut RAM by ~50% (~75% with truncation) with minimal accuracy loss, while `iterative_scan = 'relaxed_order'` keeps scanning past filtered rows so narrow roles do not hit recall starvation. |
| Why RRF for hybrid search? | Cosine similarity (~0–1) and `ts_rank` (unbounded, term-frequency dependent) live on incompatible scales. Reciprocal Rank Fusion (`k=60`) merges ranks in one CTE round-trip with `FULL OUTER JOIN` and no cross-model tuning. |
| How do you prevent cross-tenant leaks or empty-role queries? | Empty roles short-circuit immediately to `[]` without touching the DB pool. Every query enforces both `d.allowed_roles ?\|` and PostgreSQL RLS (`app.current_tenant_id`) via one canonical `sanitize_roles_for_query()` helper across pgvector, cloud adapters, REST, and MCP. |
| Why stateless HMAC sessions instead of Redis? | OAuth 2.0 PKCE + HMAC-signed session cookies (15-min idle / 12-h max) and JWKS RS256 verification with `issuer=iss` binding avoid a stateful session store, removing a failure point and keeping auth horizontally scalable. |
| Why loop-scoped async pools? | Streamlit reruns and async test runners can create/close event loops; caching the DB pool per running event loop prevents `Event loop is closed` errors across requests. |
| How do you stop an agent looping or overspending? | Layered brakes: 60 req/min rate limit, 8K/req and 50K/issue DB-backed token circuit breakers, 12-step loop cap, repeat-tool guard, `is_blocked` kill switch, and hard `asyncio.wait_for` timeouts. |
| Why HITL in SDLC? | The LangGraph SDLC pipeline runs on an isolated branch/PR bounded by `max_repairs` (default 1), AST policy, and automated tests; high-risk files still require human approval before merge. |
| How do you defend against poisoned documents? | Treat retrieved chunks as untrusted: fence with source tags, run `PromptInjectionGuard` sanitization, and enforce `GroundingGuardrail` so answers without verifiable `[Doc, Chunk]` citations are rejected. |
| How do you evaluate RAG quality and avoid "lost in the middle"? | `reorder_chunks_extremities()` places the highest-ranked chunks at the start and end of context, and the RAG Triad evaluator scores Context Relevance, Faithfulness, and Answer Relevance (`PASS ≥ 0.70`, `WARNING ≥ 0.45`, else `FAIL`). |
| Why keep `audit/uv.lock` out of the repo root? | `requirements*.txt` is the authoritative install source pinned to one immutable 40-hex `quality-gate` SHA across four surfaces; moving the non-authoritative lockfile prevents hosters like Streamlit Cloud from auto-selecting it and dropping the pinned package. |
