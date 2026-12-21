# 🛡️ Enterprise Zero-Trust RAG & Autonomous SDLC
Production-grade, asynchronous RAG and multi-agent platform reference implementation. Built around fail-closed in-database JSONB RBAC filtering, loop-scoped async concurrency, Pydantic v2 deterministic output contracts (`extra="forbid"`), OpenTelemetry observability, and governed autonomous SDLC/incident agents.
**Navigation:** [1. Architecture and Governance](#1-architecture-and-ai-governance-cheat-sheet) | [2. Invariants and Ownership](#2-architectural-invariants-and-engineering-ownership) | [3. In-DB RBAC and Storage](#3-in-database-rbac-and-vector-storage) | [4. Quickstart and Runtime](#4-5-minute-quickstart-and-runtime-stack) | [5. Identity and PKCE](#5-identity-and-oauth-20-pkce-security) | [6. Ingestion and Hybrid RAG](#6-ingestion-pipeline-and-hybrid-rag-quality) | [7. Gateways, OTel and SDLC](#7-gateways-observability-and-autonomous-sdlc) | [8. Multi-Cloud Runbook](#8-multi-cloud-strategy-and-runbook) | [9. Incident Investigator](#9-incident-investigator-agent) | [10. Reference and Diagnostics](#10-reference-and-diagnostics)
## 1. Architecture and AI Governance Cheat Sheet
### 1.a AI Governance and Safety Guardrails
| Component / Control | Details |
| :--- | :--- |
| `app/services/governance_guard.py` | Adds `evaluate_rag_response()`, `redact_pii()`, `sanitize_untrusted_chunk()`, `verify_groundedness()`, `provenance_headers()`, and domain compliance disclaimers. |
| `tests/test_governance_guard.py` | Unit tests covering groundedness, PII redaction, prompt-injection quarantine, content moderation, and AI provenance headers. |
| **Dynamic Context & Domain Control** | `app/services/governance_guard.py::evaluate_rag_response()` applies output moderation, PII redaction, and optional `GOVERNANCE_DOMAIN` (`healthcare`, `legal`, `financial`) disclaimers in REST (`app/main.py`, `app/api/rag.py`) and Streamlit (`streamlit_app.py`); `provenance_headers()` emits `X-AI-Generated` / `X-AI-Model` response headers. The Streamlit UI also delegates to [`quality-gate`](../quality-gate/README.md#6-ai-agent-guardrail-design-and-governance)'s `GovernancePipeline` when installed. |
| **Cross-Repo `quality-gate` Wiring** | Delegates pre-commit/CI scanning, runtime `GovernancePipeline` presets, `GroundingGuardrail`, `RAGTriadEvaluator`, `reorder_chunks_extremities()`, `AgentLoopGuard`, `truncate_tool_output()`, `UserClaims`, `sanitize_roles_for_query()`, and AMM scoring to [`quality-gate`](../quality-gate/README.md). Additionally imports `VectorSearchProvider` protocol, `PromptInjectionGuard`, `ast_policy` zero-dynamic-execution scanner, and `InvestigationGuardrails` HITL gate from `quality_gate.ai_governance` (see **7.i**). |
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 20}}}%%
flowchart LR
    subgraph Identity ["Identity and Auth"]
        direction TB
        UI["Streamlit UI"] --> PKCE["OAuth 2.0 PKCE + JWKS<br/>and HMAC Cookie"]
    end
    subgraph Gateways ["Gateways and Observability"]
        direction TB
        API["FastAPI and FastMCP<br/>(RFC 9728 and ACLs)"] --> OTel["OpenTelemetry SDK<br/>(OTLP gRPC / App Insights)"]
    end
    subgraph SharedMem ["Shared Chat + Agent Memory"]
        direction TB
        SM["pgvector Threads + Facts<br/>(RBAC-pre-filtered, halfvec)"]
    end
    subgraph RAGCore ["Ingest and In-DB RBAC"]
        direction TB
        PG["PostgreSQL GIN RBAC + HNSW<br/>(Contextual Chunk Ingest)"] --> RRF["Adaptive Hybrid RRF<br/>+ Grounding Guard"]
    end
    subgraph CloudAndSDLC ["SDLC and Multi-Cloud"]
        direction TB
        SDLC["LangGraph PostgresSaver<br/>(Lineage + CrewAI + Hermes)"]
        Clouds["Multi-Cloud Vector<br/>(Azure / GCP / Databricks)"]
    end
    Identity --> Gateways
    Gateways --> SharedMem
    SharedMem --> RAGCore
    RAGCore --> CloudAndSDLC
    style Identity fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style Gateways fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
    style SharedMem fill:#fffbeb,stroke:#d97706,stroke-width:1.5px
    style RAGCore fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style CloudAndSDLC fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```
### 1.b 🏗️ Architectural Pillars Overview
| # | Pillar | Core Focus | Key Outcome |
| :--- | :--- | :--- | :--- |
| **1** | **In-DB RBAC & Storage** | Pre-filtered `jsonb_ops` GIN + HNSW iterative scan | **~75% RAM savings**, zero recall starvation, in-DB token audit |
| **2** | **Quickstart & Runtime** | Event-loop-scoped async pools, `SKIP LOCKED` outbox, Settings pool sizing | Kubernetes probe ready, **390 tests pass (1 skipped, 0 warnings)** |
| **3** | **Identity & Sessions** | Stateless OAuth 2.0 PKCE, HMAC state & encrypted cookies | F5 reload resilience, multi-worker scale-out, zero Redis, SOC-2 bounds |
| **4** | **Ingestion & Hybrid RAG** | Contextual headers, 64KB SHA-256 de-dup, Adaptive RRF | **>0.90 Context Precision**, $O(1)$ skip for unchanged files |
| **5** | **Gateways, OTel & SDLC** | Zero-Trust FastMCP Gateway, token budgets, OpenTelemetry, SDLC workflow | 60 req/min limits, JWT/TLS auth, 8K/50K token circuit breakers |
| **6** | **Multi-Cloud & Runbook** | Quad-mode strategy (`pgvector`, `azure`, `gcp`, `databricks`) | Zero-downtime `.env` switching, native pre-filtering across 4 engines |
### 1.c 🛡️ AI Governance & Control Matrix (60-Second Interview Cheat Sheet)
| Governance Risk | Enforcement Mechanism in Code | Exact File / Symbol | Plain-Spoken Interview Answer |
| :--- | :--- | :--- | :--- |
| **Unauthorized Data Exposure** | Fail-closed role sanitization + SQL `allowed_roles ?\| $2::text[]` pre-filter before vector ranking | `app/auth/role_mapper.py::sanitize_roles_for_query`, `app/db/manager.py` | "Permissions are enforced in SQL before vectors are ranked, so restricted chunks never enter the prompt." |
| **Hallucination / Ungrounded Claims** | Citation-tagged context assembly (`[Doc: <Title>, Chunk <N>]`) + regex grounding check + RAG Triad eval | `app/rag/context.py::ContextAssembler`, `agent/guardrails.py::GroundingGuardrail`, `app/rag/evaluator.py` | "Every chunk carries a source tag, and answers without verifiable `[Doc, Chunk]` citations are rejected." |
| **Runaway Agent Loops / Spend** | Sliding-window rate limit (60/min), token circuit breakers (8K/50K), 12-step cap, DB kill switch (`is_blocked`), webhook timeout | `app/mcp/gateway.py`, `token_managed_limits.is_blocked`, `incident_agent/loop.py` | "Agents hit hard token, step, and rate ceilings plus a DB kill switch before cost or loops can spiral." |
| **Unsafe Tool Calls / Prompt Drift** | Strict Pydantic v2 `extra="forbid"`, JWT `UserClaims` validation, read-only default tools | `app/auth/claims.py::UserClaims`, `app/mcp/gateway.py`, `incident_agent/tools.py` | "Every REST and MCP contract rejects unknown fields with 422 and defaults to least-privilege read-only access." |
| **Unverified AI-Generated Code** | AST static analysis (`exec`/`eval`/`__import__`), secret/quality gate, hermetic `pytest -W error` | `agent/guardrails.py::PolicyEngine` (delegates to `quality_gate.ai_governance.ast_policy.scan_source`), `quality-gate`, `tests/test_architectural_invariants.py` | "Generated patches are treated as untrusted until they pass AST checks, zero-warning tests, and architectural invariants." |
### 1.d 15-Minute Reviewer Walkthrough
| Focus Area | Entry Point | What to Inspect | Verification |
| :--- | :--- | :--- | :--- |
| **In-DB RBAC & HNSW** | `app/db/manager.py` | `allowed_roles ?\| $2::text[]` GIN pre-filter, `halfvec(1536)`, `configure_iterative_scan()`, CTE RRF | `tests/test_security_rbac.py`, `tests/test_hybrid_search.py` |
| **Auth, Claims & Roles** | `app/auth/claims.py`, `app/auth/role_mapper.py` | Strict `UserClaims` (`extra="forbid"`), `sanitize_roles_for_query()`, JWKS `exp`/`iat`/`iss`/`aud` | `tests/test_auth.py`, `tests/test_role_sanitization_contract.py` |
| **FastMCP Gateway** | `app/mcp/gateway.py` | Zero-Trust MCP tools, 60 req/min limiter, 8K/50K token circuit breakers, `/api/v1/memory/*` parity | `tests/test_all_mcp_tools.py`, `tests/test_shared_memory.py` |
| **RAG Triad Evaluator** | `app/rag/evaluator.py`, `app/rag/context.py` | Context Relevance, Faithfulness, Answer Relevance, `[Doc, Chunk]` citation grounding | `tests/test_deep_eval.py`, `tests/test_context_assembly.py` |
| **Autonomous SDLC** | `agent/workflow.py`, `agent/guardrails.py` | LangGraph `PostgresCheckpointSaver`, CrewAI tiered roles, Hermes skills, AST `PolicyEngine` | `tests/test_agent.py`, `tests/test_architectural_invariants.py` |
| **Incident Replay Suite** | `incident_agent/eval.py`, `incident_agent/guardrails.py` | 30-case replay (10 incidents $\times$ 3 permutations $\times$ 3 runs), `requires_human_approval` gate | `tests/test_incident_investigator.py` |
## 2. Architectural Invariants and Engineering Ownership
### 2.a Six Non-Negotiable Architectural Invariants (`tests/test_architectural_invariants.py`)
| # | Invariant | Enforcement |
| :--- | :--- | :--- |
| 1 | **In-DB RBAC Pre-Filter** | Every retrieval SQL contains `allowed_roles ?\| $N::text[]` with roles bound as parameters (never inlined); `migration/schema.sql` GIN index uses default `jsonb_ops`. |
| 2 | **Empty-Role Short-Circuit** | `secure_search`, `hybrid_search`, `list_documents`, shared memory recall, and all four cloud adapters return `[]` without touching the DB pool when roles resolve to empty. |
| 3 | **Structural Subtyping** | All retrieval adapters satisfy the `runtime_checkable` `VectorSearchProvider` protocol (`isinstance` + coroutine contract). Protocol defined in `quality_gate.ai_governance.contracts` and shared via `quality-gate`; adapters import it rather than defining locally. |
| 4 | **Event-Loop-Scoped Pools** | `DatabaseManager.get_pool()` caches per running event loop, reuses within a loop, and cleanly closes/recreates across loop changes (preventing `Event loop is closed` across Streamlit reruns). |
| 5 | **Strict Pydantic V2** | `extra="forbid"` on all REST request/response models, JWT `UserClaims`, and all FastMCP tool request models (returning `422` on unknown fields). |
| 6 | **Zero AST Dynamic Execution** | No builtin `eval`, `exec`, `compile`, or `__import__` calls and no `os.system` or `pickle.loads` across `app/`, `agent/`, `libs/`, and `sdlc_harness/`. Scanned via `quality_gate.ai_governance.ast_policy.scan_directory()` with RAG-specific attribute-call extensions (`os.popen`, `pickle.load`, `marshal.loads`). |
### 2.b Engineering Ownership & Verification Note
| Aspect | Scope |
| :--- | :--- |
| **What I Designed & Enforced** | System architecture, fail-closed in-DB RBAC pre-filtering, OAuth 2.0 PKCE / JWT `UserClaims` validation, FastMCP gateway contracts, token circuit breakers, and AST/CI quality gates. |
| **How AI-Assisted Code Is Governed** | Where coding agents accelerated boilerplate, tests, or helper functions, every change is pinned by the full `pytest -W error` suite (390 passed, 1 skipped), `tests/test_architectural_invariants.py`, `tests/test_role_sanitization_contract.py` (24 cross-engine tests), and `quality-gate` secret/AST checks—so an agent cannot silently weaken RBAC or introduce unsafe calls. |
### 2.c Multi-Tenant, Revocation and Adversarial Threat Matrix
| Threat Vector | Enforcement & Design Boundary | Known Limit / Scale-Out Trade-Off | Test Coverage |
| :--- | :--- | :--- | :--- |
| **Cross-Tenant + Role Leakage** | Fail-closed `sanitize_roles_for_query()` + `WHERE d.allowed_roles ?\| $2::text[]` before vector ranking; empty roles short-circuit to `[]` without hitting the DB pool across all 4 engines. | Current schema models tenant/role boundaries inside `allowed_roles` JSONB; at high tenant count, partition `document_chunks` by `tenant_id` for physical isolation. | `tests/test_security_rbac.py`, `tests/test_role_sanitization_contract.py` |
| **Token Expiry & Worker Revocation** | Stateless OAuth 2.0 PKCE + HMAC-SHA256 cookies (5-min PKCE state TTL) + JWKS RS256 verification requiring `exp`, `iat`, `sub`, `iss`, and `aud`. | Stateless JWT validation scales across workers with zero Redis, meaning mid-TTL revocation relies on short token lifetimes (or adding a shared `jti` denylist / `token_managed_limits.is_blocked` check). | `tests/test_auth.py`, `tests/test_mcp_auth.py` |
| **Indirect Prompt Injection** | `app/services/governance_guard.py::sanitize_untrusted_chunk()` (delegates to `quality_gate.ai_governance.prompt_injection.PromptInjectionGuard`) + `quality-gate` `UntrustedContentSanitizer` + `[Doc, Chunk]` citation fencing and `extra="forbid"` MCP tool schemas. | Regex/structural quarantine catches known directive/DOM smuggling; novel semantic jailbreaks are bounded by read-only default tools and groundedness checks. | `tests/test_rag_context_fencing.py`, `tests/test_governance_guard.py` |
## 3. In-Database RBAC and Vector Storage
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 20}}}%%
flowchart LR
    subgraph PostFilter ["Standard Post-Filtering"]
        direction TB
        PF1["Unfiltered Vector Top-K"] --> PF2["Python RAM Filter<br/>(0 Hits and Memory Leak)"]
    end
    subgraph PreFilter ["Shift-Left In-DB RBAC"]
        direction TB
        GIN["1. GIN Role Pre-Filter<br/>(allowed_roles contains roles)"] --> HNSW["2. HNSW Iterative Scan<br/>(halfvec, relaxed_order)"]
    end
    PostFilter -.->|"Replaced By"| PreFilter
    style PostFilter fill:#fee2e2,stroke:#ef4444,stroke-width:1.5px
    style PreFilter fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
```
> **Interview Framing (In-DB RBAC & Iterative HNSW):** Push `allowed_roles ?| $2::text[]` into PostgreSQL with `jsonb_ops` GIN + `hnsw.iterative_scan = 'relaxed_order'` (trade-off: higher `max_scan_tuples=20000` ceiling on narrow roles in exchange for zero recall starvation and zero unauthorized data in RAM).
**Core Retrieval Query (`app/db/manager.py`):**
```sql
SELECT
    d.document_id,
    d.title,
    c.chunk_index,
    c.content,
    d.allowed_roles,
    1 - (c.embedding::halfvec(1536) <=> $1::vector::halfvec(1536)) AS similarity
FROM document_chunks c
JOIN documents d ON c.document_id = d.id
WHERE d.allowed_roles ?| $2::text[]
  AND d.tenant_id = $4
  AND c.embedding_model = 'text-embedding-3-small'
ORDER BY c.embedding::halfvec(1536) <=> $1::vector::halfvec(1536)
LIMIT $3;
```
| Optimization | Details |
| :--- | :--- |
| **Multi-Tenant Isolation (`tenant_id` + RLS)** | `documents.tenant_id` (`idx_documents_tenant_id`) + JWT `tenant_id`/`tid`/`org_id` claim (`UserClaims`, `UserIdentity`) enforce strict tenant boundaries in `secure_search()`, `hybrid_search()`, `list_documents()`, and PostgreSQL RLS (`app.current_tenant_id`). Deploy incrementally via `psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migration/deploy_multi_tenant_rls.sql`. |
| **`halfvec(1536)` Quantization** | Stores IEEE 754 binary16 components (2 bytes/component vs. 4 bytes for `float32`) for ~50% vector RAM/storage savings (~75% cumulative with Matryoshka truncation) and doubles HNSW max dimensions to 4,000. NaN/Inf components are sanitized prior to literal serialization (`DatabaseManager.format_halfvec`, measured p50 `1.833 ms`, p95 `4.278 ms`). |
| **Iterative Index Scans (`pgvector 0.8+`)** | `DatabaseManager.configure_iterative_scan()` configures `hnsw.iterative_scan = 'relaxed_order'` per connection at runtime (never persisted in migration `DO` blocks) and scales `hnsw.max_scan_tuples` by role cardinality (1 role 2x, 2 roles 1x, 3+ roles 0.5x). |
| **Partial HNSW Index (`embedding_model`)** | `idx_chunks_embedding_halfvec_hnsw` indexes `WHERE embedding_model = 'text-embedding-3-small'` (with `NULL`s backfilled in `migration/schema.sql`), eliminating runtime `OR embedding_model IS NULL` checks. Set `maintenance_work_mem = '512MB'` when rebuilding large graphs. |
| **Future: Denormalize `allowed_roles`** | Copy `allowed_roles` onto `document_chunks` with a GIN index so pgvector iterative scans filter directly on chunks and join `documents` only after `LIMIT $3`. |
| **Future: Binary Quantization (`bit`) + Rescore** | Index `binary_quantize(embedding)::bit(1536)` with `bit_hamming_ops` (~32x smaller than `float32`) to fetch top-100 candidates, then rescore with `halfvec(1536)` or `float32`. |
| **Future: Neighboring-Chunk Expansion & Partitioning** | Fetch `chunk_index ± 1` around matched chunks for richer LLM context; partition `document_chunks` by tenant/role and bind `$1::halfvec(1536)` directly as scale grows. |
### 3.a Architecture Trade-Offs and Failure Boundaries
| Design Choice | Benefit | Failure Mode / Cost Trade-Off | Mitigation |
| :--- | :--- | :--- | :--- |
| **`halfvec(1536)` + `hnsw.iterative_scan = 'relaxed_order'`** | 50.0% vector RAM savings vs. `float32` (`3,072 B` vs. `6,144 B`; 75.0% vs. `3072-d` `12,288 B`) and zero post-filter recall starvation on narrow roles (`format_halfvec` p50 `1.833 ms`, p95 `4.278 ms`). | Very selective roles (e.g., 1% of corpus) force deeper HNSW graph traversal, increasing tail query latency. | Dynamic `hnsw.max_scan_tuples` & `ef_search` scaling by role cardinality (1 role `40,000`/`80`, 2 roles `20,000`/`40`, 3+ roles `10,000`/`20`) + partial HNSW index on `embedding_model`. |
| **Single-Pass SQL CTE RRF** | Merges dense `halfvec` and sparse `tsvector` ranks in one DB round-trip without score-scale distortion; `RAGTriadEvaluator.enforce_grounding_gate()` adds p50 `0.239 ms` / p95 `0.449 ms` overhead. | Slightly heavier SQL plan and requires both dense/sparse branches to share `d.allowed_roles ?\|` and `d.tenant_id` pre-filters. | Automatic Python RRF fallback when needed; optional `CrossEncoder` (`ms-marco-MiniLM-L-6-v2`) re-ranking on top candidates. |
| **`thinking_budget` Context Scaling** | Expands `ContextAssembler` budget (`4000 + thinking_budget / 4`, capped at 32K) for multi-hop queries: `0` -> `3,914` tokens (p50 `45.813 ms`, p95 `70.110 ms`); `8000` -> `5,872` tokens (p50 `57.415 ms`, p95 `94.773 ms`); `32000` -> `11,749` tokens (p50 `88.713 ms`, p95 `113.786 ms`). | Higher prompt token spend and assembly latency when `thinking_budget` is elevated unnecessarily. | Opt-in per `RAGQueryRequest` (`DEFAULT_MAX_CONTEXT_TOKENS = 4000` by default) + deterministic SHA-256 `prefix_hash` (100% stable across all tiers) for KV prefix caching; reproduce via `python -m scripts.benchmark_rag`. |
## 4. 5-Minute Quickstart and Runtime Stack
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 20}}}%%
flowchart LR
    subgraph DevBootstrap ["1. Bootstrap and Verify"]
        direction TB
        Venv["Install .venv and Deps"] --> Pytest["Run Pytest Suite<br/>(0 skipped unit tests; Docker-gated IT)"]
    end
    subgraph Containers ["2. Docker Infrastructure"]
        direction TB
        PG18["PG18 + pgvector (:5432)<br/>auto-loads migration/schema.sql"]
    end
    subgraph Services ["3. App Runtime"]
        direction TB
        FastAPI["FastAPI (:8000) and FastMCP"] --> Streamlit["Streamlit UI (:8501)"]
    end
    DevBootstrap --> Containers
    Containers --> Services
    style DevBootstrap fill:#f8fafc,stroke:#94a3b8,stroke-width:1.5px
    style Containers fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style Services fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
```
```bash
git clone https://github.com/Kenono2000/enterprise-rag-pgvector-rbac.git && cd enterprise-rag-pgvector-rbac
python -m venv .venv && .\.venv\Scripts\Activate.ps1 && python -m pip install -r requirements.txt
python -m pytest -W error -v                                # 1. Run full test suite (0 skipped unit tests; Docker-gated IT via skipif)
docker compose up -d                                        # 2. Start PG18 + pgvector (auto-loads migration/schema.sql)
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload        # 3. Launch FastAPI Backend (:8000)
python -m streamlit run streamlit_app.py --server.port 8501               # 4. Launch Streamlit UI (:8501)
python -m app.mcp --transport http                                        # 5. Launch local co-hosted FastMCP Gateway (dev only)
python -m agent status                                                    # 6. Run Hermes + CrewAI + LangGraph SDLC CLI
python -m agent checkpoints "<thread_id>"                                 # 7. Inspect Time-Travel Checkpoint Lineage
```
### 4.a 🚀 Runtime Environment & Key Optimizations
| Area | Details |
| :--- | :--- |
| **Local Endpoints** | Streamlit UI (`http://localhost:8501`) · Swagger Docs (`http://localhost:8000/docs`) · FastMCP Streamable HTTP Gateway (co-hosted at `http://localhost:8000/mcp`; standalone `python -m app.mcp --transport http` defaults to `:8000` with `MCP_PORT` override; deployed as `enterprise-rag-gateway` with `REQUIRE_GOOGLE_AUTH=true`) · SSE Stream (`/api/v1/query/stream`) · Document Catalog (`/api/v1/documents`) · SDLC HITL Approval (`/api/v1/sdlc/approve`) · Health Probes (`/healthz`, `/readyz`) · Token Budget Controls (`/api/v1/tokens/usage`, `/api/v1/tokens/limit`) · Telemetry (`/api/v1/metrics/observability`) · OTLP Trace Collector (`OTEL_EXPORTER_OTLP_ENDPOINT`, default `http://localhost:4317`; point at Jaeger or another OTLP backend). |
| **Loop-Scoped Async Concurrency** | `DatabaseManager` and `get_openai_client()` scope connection pools to `asyncio.get_running_loop()`, preventing `RuntimeError: Event loop is closed` across Streamlit threads. |
| **Centralized Pool Sizing Under Settings** | `DB_POOL_MIN_SIZE` (default 5), `DB_POOL_MAX_SIZE` (default 20), and `DB_POOL_COMMAND_TIMEOUT` (default 60) are governed via `app/config.Settings` (`get_db_pool_config()`), replacing hard-coded literals. |
| **Hermetic Testing & Strict Warning Gate** | `conftest.py` pins deterministic environment variables (`ENVIRONMENT=test`, `REQUIRE_GOOGLE_AUTH=false`, blank `DATABASE_URL`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, `AZURE_OPENAI_API_KEY`, and `GEMINI_API_KEY`, `OTEL_ENABLED=false`, `RETRIEVAL_BACKEND=pgvector`, `SDLC_PUSH=false`, `USE_CREWAI_SDK=false`, and a non-existent `GOOGLE_APPLICATION_CREDENTIALS`) *before* app import; the strict gate is `python -m pytest -W error` (zero warnings tolerated). |
## 5. Identity and OAuth 2.0 PKCE Security
```mermaid
%%{init: {'sequence': {'mirrorActors': false, 'actorMargin': 18, 'boxMargin': 4, 'messageMargin': 22}}}%%
sequenceDiagram
    autonumber
    actor Browser as "Browser / Streamlit"
    participant Google as "Google OAuth 2.0"
    participant App as "App Server (app/auth/)"
    participant JWKS as "Google JWKS"
    Browser->>Google: Redirect /auth (S256 code_challenge + HMAC state)
    Google->>Browser: User consents -> code and state returned
    Browser->>App: Verify HMAC state and exchange code + verifier
    Google-->>App: Returns tokens (id, access, refresh)
    App->>JWKS: Verify RS256 signature (leeway=60s) and map roles
    App->>Browser: Set encrypted cookie (15m idle / 12h max)
```
| Security Control | Implementation |
| :--- | :--- |
| **Stateless HMAC PKCE State** | `encode_pkce_state()` signs `{b64_payload}.{sig}` (300s TTL) with HMAC-SHA256, surviving OAuth redirects and multi-worker restarts without Redis, while `verify_jwt_token()` pins both allowlisted `iss` pre-JWKS and `issuer=iss` inside `jwt.decode()` (`CVE-2026-67532`). |
| **Strict Pydantic v2 `UserClaims`** | `UserClaims` (`app/auth/claims.py`) enforces `extra="forbid"` and `str_strip_whitespace=True` on verified JWT payloads—requiring `sub`, normalizing lowercased `email` and `roles`, and rejecting unknown fields so malformed or over-privileged claims cannot reach RBAC retrieval paths. |
| **Canonical Fail-Closed Role Sanitization** | `sanitize_roles_for_query()` (`app/auth/role_mapper.py`) acts as the single source of truth across pgvector, all three cloud adapters, shared memory, and REST header paths (verified by 24 contract tests in `tests/test_role_sanitization_contract.py`). |
| **Centralized Router & MCP Auth Guards** | `app/auth/dependencies.py` provides `require_auth`, `require_roles()`, and `current_user_ctx` (`ContextVar`) for router-level `APIRouter(dependencies=[...])` enforcement across `app/main.py` and `app/api/rag.py`; `app/mcp/gateway.py` provides `@secured_mcp_tool` and `mcp_roles_ctx` for decorator-level MCP RBAC. |
| **F5 Reload Resilience & SOC-2 Bounds** | Compresses (`zlib`) and HMAC-signs session tokens into the `enterprise_rag_session` cookie, rehydrating `st.session_state` on browser refresh while enforcing a **15-minute idle timeout** and **12-hour hard ceiling** across Google, Azure AD, Okta, Cognito, and Keycloak JWKS. |
## 6. Ingestion Pipeline and Hybrid RAG Quality
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 20}}}%%
flowchart LR
    subgraph Stage1 ["1. SHA-256 Intake"]
        direction TB
        Hash["64KB SHA-256 Hash"] --> Check{"Unchanged?"}
        Check -->|"Yes"| Skip["Skip (O(1) Bypass)"]
    end
    subgraph Stage2 ["2. Contextual Split and Embed"]
        direction TB
        Split["Contextual Header<br/>+ Tiktoken (800)"] --> Embed["Batch Embed (64)<br/>+ halfvec Upsert"]
    end
    subgraph Stage3 ["3. Hybrid RAG and Guard"]
        direction TB
        RRF["Dense + Sparse RRF"] --> Guard["Cross-Encoder and<br/>GroundingGuardrail"]
    end
    Check -->|"Modified"| Split
    Embed --> RRF
    style Stage1 fill:#f8fafc,stroke:#94a3b8,stroke-width:1.5px
    style Stage2 fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style Stage3 fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
    style Skip fill:#fee2e2,stroke:#ef4444,stroke-width:1.5px
    style Guard fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
```
| Pipeline Stage | Details |
| :--- | :--- |
| **Skip Unchanged Files (SHA-256 Hashing)** | Hashes files in 64KB blocks ($O(1)$ lookup) to skip unchanged documents with zero API calls, automatically replacing old chunks when a file changes. |
| **Contextual Chunk Headers & Table-Safe Splitting** | `split_chunks()` (`libs/utilities.py`) extracts parent document summaries (`summarize_document_context`) and prepends `[Document Context: <id> \| Section: <sec> \| Summary: <summary>]` headers to 800-token chunks without breaking Markdown tables—elevating **Context Precision > 0.90** while embedding in 64-chunk batches with exponential backoff (`tenacity`). |
| **Adaptive Hybrid Search (Semantic + Keyword RRF)** | Combines 16-bit `halfvec(1536)` cosine search with full-text search (`plainto_tsquery` + `websearch_to_tsquery` fallback) via parameterized Reciprocal Rank Fusion ($\frac{\text{dense\_weight}}{k + \text{rank}} + \frac{\text{sparse\_weight}}{k + \text{rank}}$, default $k=60$) inside a single-pass SQL CTE (`ROW_NUMBER() OVER (...)` + `FULL OUTER JOIN`), with automatic Python RRF fallback and optional `CrossEncoder` (`ms-marco-MiniLM-L-6-v2`) re-ranking. |
| **Context Engineering & Extended Thinking Budget (`app/rag/context.py`)** | Formats citation tags (`[Doc: <Title>, Chunk <N>]`), stabilizes byte-level SHA-256 `prefix_hash` for OpenAI/Gemini KV prefix caching, places top chunks at prompt extremities (`reorder_chunks_extremities`) to prevent "lost in the middle" decay, and scales context budget linearly (`4000 + thinking_budget / 4`, capped at 32K) when `thinking_budget > 0` in `RAGQueryRequest`. |
| **Offline RAG Triad Evaluator (`app/rag/evaluator.py`)** | Deterministic evaluator scoring **Context Relevance** (70% query-term coverage + 30% vector similarity), **Faithfulness** (1.5× weight; traceable citations), and **Answer Relevance** (`PASS >= 0.70`, `WARNING >= 0.45`, else `FAIL`), emitting `rag_triad_evaluation` spans to `ObservabilityManager`. |
## 7. Gateways, Observability and Autonomous SDLC
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 20}}}%%
flowchart LR
    subgraph Intake ["1. Webhook and Recall"]
        direction TB
        Hook["HMAC Webhook"] --> Init["Init and Recall<br/>Hermes Skills"]
    end
    subgraph Gen ["2. CrewAI Architect"]
        direction TB
        Propose["Propose Patch<br/>(model: inherit)"] --> Apply["Snapshot and Apply<br/>(Path Guard)"]
    end
    subgraph Audit ["3. CrewAI Pro Judge"]
        direction TB
        Inspect["Deep AST + Judge<br/>(model: pro)"] -->|"Secret/Max"| Reject["Atomic Rollback"]
    end
    subgraph Verify ["4. Flash Triage and PostgresSaver"]
        direction TB
        Test{"test-triager<br/>(30s Timeout)"} -->|"Retry < 3"| Repair["Repair (max 3x)"]
        Test -->|"Passed"| Hermes["PostgresSaver Lineage<br/>+ SKILL.md + HITL / PR"]
    end
    Intake --> Gen
    Gen --> Audit
    Audit -->|"Pass"| Verify
    style Intake fill:#f8fafc,stroke:#94a3b8,stroke-width:1.5px
    style Gen fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style Audit fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style Verify fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
    style Reject fill:#fee2e2,stroke:#ef4444,stroke-width:1.5px
    style Hermes fill:#dcfce7,stroke:#22c55e,stroke-width:1.5px
```
### 7.a Core Protections & Subsystems
| Subsystem | Details |
| :--- | :--- |
| **Zero-Trust FastMCP Gateway (`app/mcp/gateway.py`)** | Implements Streamable HTTP transport (MCP 2025-03-26 spec) with `Mcp-Method` / `Mcp-Name` header reflection, RFC 9728 Protected Resource Metadata discovery, RFC 8707 tool-level RBAC (`check_tool_permission`), strict Pydantic `extra="forbid"` schemas, `SlidingWindowRateLimiter` (60 req/min), and `TokenCircuitBreaker` (8,000 tokens/request, 50,000 tokens/issue) backed by `token_consumption_ledger` and the `is_blocked` emergency kill switch. |
| **Full-Stack OpenTelemetry (`app/observability.py`)** | OTLP gRPC exporter (`OTEL_EXPORTER_OTLP_ENDPOINT`, default `http://localhost:4317`; `OTEL_SERVICE_NAME`, `OTEL_EXPORTER_OTLP_HEADERS` parsed explicitly; Jaeger- and Honeycomb-compatible) and Azure Application Insights exporter (when `APPLICATIONINSIGHTS_CONNECTION_STRING` is set), plus a thread-safe 1,000-event in-memory ring buffer fallback. `streamlit_app.py` syncs `st.secrets` into `os.environ` before importing `app.observability`. Uses `start_as_current_span` for parent/child trace nesting, flushes post-yield attributes (`http.status_code`, `http.duration_ms`) onto the active span before ending, sets `rag.question`/`rag.answer` as span attributes alongside `user_question`/`ai_response` events, and keeps static startup scan matches at `INFO` (`[SCAN ERROR]`) so only real runtime errors create `error.log` spans. |
| **Tri-Paradigm SDLC Workflow (`agent/workflow.py`)** | Combines LangGraph (`PostgresCheckpointSaver` on `sdlc_workflow_checkpoints` for time-travel replay), CrewAI tiered roles (`arch-synthesizer` on `inherit`, `cross-model-judge` on `pro`, `test-triager` on `flash`, opting into full SDK via `USE_CREWAI_SDK=true` or defaulting to zero-overhead `native_pydantic`), and Hermes lifelong learning (`.agent/skills/*.md` distillation + Atropos GRPO trajectory export). Operates under `autonomous_pr_review` with hard `asyncio.wait_for` timeouts (`SDLC_WEBHOOK_TIMEOUT_SECONDS`) and opt-in parallel verification (`SDLC_PARALLEL_VERIFY=true`). |
| **Defense-in-Depth Guardrails (`agent/guardrails.py`, `agent/policy_governance.py`, `agent/quality_control.py`, `agent/prompts.json`)** | `PolicyEngine`, `TokenCircuitBreaker`, `GroundingGuardrail`, `ASTPolicyGate`, `SupplyChainAuditGate`, and `PromptInjectionSanitizer` enforce AST/shell/egress/supply-chain/HTML-smuggling/Compose/SQL/delegation/AgBOM controls (see **7.c** for the full 2026 Safeguards Matrix), with `ruff.toml` enforcing `E,W,F,I,B,S` at `line-length = 100`; system and CrewAI role prompts are externalized in `agent/prompts.json`. |
| **Factory.ai Autonomy Maturity Model (AMM)** | `AutonomyMaturityEvaluator` scores this repo across all 8 technical pillars at **106/100 (Level 5 Software Factory)**; see [`quality-gate`](../quality-gate/README.md#1-quick-start) for `--maturity` CLI usage. |
| **Shared Chat + Agent Memory (`app/memory/store.py`)** | Role-tagged (`allowed_roles` JSONB) conversation threads and long-term facts stored in PostgreSQL + `halfvec(1536)`, exposed via FastMCP `memory.*` tools, `/api/v1/memory/*` REST endpoints (`chat`, `recall`, `fact`, `threads`, `cleanup`, `summary`), and an opt-in Streamlit sharing toggle (`tests/test_shared_memory.py`, 27 tests). |
### 7.b Shared Chat and Agent Memory
| Operation | Details (`app/memory/store.py`) |
| :--- | :--- |
| **Store** | `create_thread`, `append_message`, `store_fact`, `store_thread_summary`, and `cleanup_expired_messages()` persist role-tagged (`allowed_roles` JSONB) threads/facts with `SecretScanner`, `PromptInjectionSanitizer`, MINJA, and ASI06 DLP guards. |
| **Recall & Parity** | `recall()` runs fail-closed `sanitize_roles_for_query()`, `_configure_scan()` (RLS + HNSW `ef_search`), GIN `allowed_roles ?\| roles` pre-filtering, and `halfvec(1536)` cosine search; 6-method parity across `/api/v1/memory/*` (`app/main.py`) and FastMCP `memory_*` tools (`app/mcp/gateway.py`). |
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 20}}}%%
flowchart LR
  subgraph S1 ["1. Store Shared Memory"]
    direction TB
    A["Caller: Chat UI /<br/>REST / FastMCP"] --> B{"Memory Type?"}
    B -->|"Chat Message"| C["create_thread /<br/>append_message"]
    B -->|"Agent Fact"| D["store_fact /<br/>store_thread_summary"]
    C --> E["SecretScanner +<br/>InjectionSanitizer"]
    D --> F["RBAC + MINJA +<br/>DLP Guard"]
    E --> G["Embed 1536-dim<br/>Vector"]
    F --> G
    G --> H["PostgreSQL:<br/>shared_chat_threads &amp;<br/>agent_memories"]
  end
  subgraph S2 ["2. Retrieve Shared Memory"]
    direction TB
    I["recall(query,<br/>user_roles, scope)"] --> J["sanitize_roles_for_query<br/>(fail-closed)"]
    J --> K["_embed(query) +<br/>_configure_scan(RLS)"]
    K --> L["GIN Pre-Filter:<br/>allowed_roles ?| roles"]
    L --> M["halfvec(1536) Cosine<br/>Similarity Search"]
    M --> N["reset_rls_context +<br/>Tracer Telemetry"]
    N --> O["Ranked Memories &amp;<br/>Chat Messages"]
  end
  H -.->|"RBAC-Scoped Recall"| L
  style S1 fill:#f0f9ff,stroke:#0284c7,color:#0f172a
  style S2 fill:#ecfdf5,stroke:#059669,color:#0f172a
```
### 7.c Verification and 2026 Safeguards Matrix
> Note: `README.md` was refactored in commit `6cd3c24` from the legacy 6-section layout (`3.1 Threat Model`, `5. Verification and Test Suite`) to this 10-section structure; this matrix tracks the daily 2026 safeguard verification controls.

| # | Safeguard / Standard | Control & Module | Command | Pass Condition |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **2026 Daily Safeguards Regression** | `tests/test_safeguards_2026_daily.py` (`CVE-2026-118667`, `59950/59951`, `52869`, `148943`, `77625`, `95858`, `82400`) | `python -m pytest -q tests/test_safeguards_2026_daily.py` | All daily safeguard tests pass |
| 2 | **Unpatched `orjson` & Compromised MCP (`CVE-2026-120505`/`120506`, `zotero-mcp-server 0.18.1/0.18.2`)** | `ASTPolicyGate` (`DEP001`) + `SupplyChainAuditGate.scan_manifest` (`DEP002`); note `uv.lock` transitively pins `orjson==3.13.0` via `langgraph-sdk`/`langsmith` | `python -m pytest -q tests/test_safeguards_2026_daily.py -k orjson` | Direct `orjson` imports and vulnerable/compromised lockfile pins flagged |
| 3 | **JWKS Issuer & `aud` Binding (`CVE-2026-67532`, `CVE-2026-115413`)** | `app/auth/jwks.py::verify_jwt_token` (`issuer=iss`) + `app/mcp/gateway.py::validate_mcp_token_binding` | `python -m pytest -q tests/test_safeguards_2026_daily.py -k jwks_issuer` | Untrusted `iss` rejected pre-JWKS; mismatched `aud` rejected |
| 4 | **Shell Bypass, Hidden HTML & Relay Egress (`CVE-2026-149833`, GitLab `ai-context`, Zenity)** | `PolicyEngine.validate_shell_command`, `PUBLIC_RELAY_HOSTS`, `PromptInjectionSanitizer` (`hidden_html_injection`) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k dec_11_2026` | `${_@P}`, `display:none`/`ai-context`, and relay hosts blocked |
| 5 | **NIST SI RMF 2.0 & EU AI Act (`SP 2400-101.ipd`, `EN 18286:2026`, `ISO/IEC 27090:2026`)** | `PolicyEngine.build_agbom()` (`human_override_telemetry`, `NIST-SP-2400-101.ipd`) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k agbom` | `agbom_sha256` + all 10 standards and `human_override_telemetry` present |
| 6 | **MCP Stdio/CSRF, OAuth Discovery & LangChain Deser (`CVE-2026-90898`, `105697`, `148796`, `115563`, `34070`, `44843`)** | `validate_mcp_stdio_registration()`, `validate_mcp_origin()` (`Sec-Fetch-Site`/form CSRF), `validate_oauth_server_metadata()`, `ASTPolicyGate` (`AST011`) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k dec_13_2026` | Unauth/shell stdio, cross-site/form CSRF, cross-origin OAuth endpoints, and `load_prompt`/`allowed_objects='all'` blocked |
| 7 | **Compose/SQL RCE, Delegated Identity Escalation, Opaque Handoffs & EU CRA (`CVE-2026-150649`, `150496`, `ASI07`/`ASI10`, `EU-CRA-2026`)** | `docker-compose.yml` (`127.0.0.1:5432:5432`), `validate_sql_safety()`, `validate_compose_security()`, `validate_delegated_agent_spec()`, `validate_inter_agent_message()`, `generate_agbom()` | `python -m pytest -q tests/test_safeguards_2026_daily.py -k dec_14_2026` | `COPY FROM PROGRAM`, wildcard Compose DB/hardcoded pass, non-admin secret/unpinned skill/MCP refs, opaque handoffs, and unallowlisted peers blocked; `EU-CRA-2026` in AgBOM |
| 8 | **MCP Toolbox Auth, Deeplink UI Misrepresentation, LangGraph Webhook/Cache CVEs & CBAC (`CVE-2026-115487`, `149027`, `55235`/`55236`, `14742`)** | `validate_mcp_tool_auth_posture()`, `validate_mcp_install_uri()`, `validate_webhook_target()`, `filter_tools_for_phase()`, `SupplyChainAuditGate` (`DEP003`–`DEP005`) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k dec_15_2026` | Unauth/non-OAuth privileged MCP overrides, tab-padded/double-encoded deeplinks, relative/loopback webhooks, vulnerable `genai-toolbox`/`langgraph-api`/`langgraph` pins, and tainted write tools blocked |
| 9 | **Shell Wrapper/Flag Bypass, Bare-Interpreter Hijack & Sandbox Escape (`CVE-2026-149931`, `152905`, `150232`, `150231`)** | `PolicyEngine.validate_shell_command()` & `validate_mcp_stdio_config()` (`agent/guardrails.py`), `app/mcp/gateway.py` (gap: `shlex`/wrapper check for `env`/`xargs`/`tar` flags, quote/backslash de-obfuscation, absolute pinned interpreter paths) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k dec_17_2026` *(pending: test not yet added)* | Wrapper-evaded commands, omitted dangerous CLI flags, bare relative interpreters (`sh`/`python3`/`node`), and sandbox blocklist escapes blocked |
| 10 | **MCP Argument/Path-ID Injection, Sub-Path/Method Auth Gaps, Empty-Filter Bypass & Log Boundary/Elicitation (`CVE-2026-115499`, `152977`, `152951`, `152948`, `135413`)** | `app/main.py` (`/mcp` middleware), `app/mcp/gateway.py`, `app/auth/role_mapper.py::sanitize_roles_for_query`, `PolicyEngine.validate_safe_identifier()` & `PromptInjectionSanitizer.fence_untrusted_text()` (`agent/guardrails.py`, `agent/quality_control.py`) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k dec_17_2026_mcp` *(pending: test not yet added)* | Disallowed CLI flags, traversal in resource IDs (`../`), non-POST/sub-path `/mcp/*` auth bypasses, empty role/scope filters, and unfenced log fields/missing-elicitation writes blocked |
| 11 | **Regex-Evasion Prompt Injection & Fail-Open Approval/Inbox Endpoints (`CVE-2026-152984`, `150481`, `GHSA-3jf7-33vc-hgf4`, `GHSA-m4jg-6w3q-gm86`)** | `PromptInjectionSanitizer` + `GroundingGuardrail` (`agent/quality_control.py`, `agent/guardrails.py`), `app/main.py` (`/api/v1/sdlc/approve`), `incident_agent/guardrails.py` (gap: fail-open signature/read-endpoint hardening) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k dec_17_2026_hitl` *(pending: test not yet added)* | Fetched-content IPI fenced beyond fixed regexes, fail-open empty/local signature stubs rejected, and approval read/SSE routes auth-gated without wildcard CORS |
| 12 | **MCP Sibling-Prefix Path Bypass, `Host`-Header `baseURL` Poisoning & Body-Size DoS (`CVE-2026-150238`, `155162`, `59493`)** | `PolicyEngine` path-separator jail (`agent/guardrails.py`), `app/main.py` (`/mcp` trusted `Host` allowlist & request body byte cap), `app/mcp/gateway.py` (gap: explicit max JSON-RPC body size & separator-safe prefix checks) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k dec_18_2026` *(pending: test not yet added)* | Sibling-prefix path escapes, spoofed `Host` header `baseURL` poisoning, and oversized `/mcp` JSON-RPC POST bodies rejected |
| 13 | **`langgraph-sdk` Auth Decorator Bypass (`CVE-2026-104873`; exact date/fixed version `[UNVERIFIED]`)** | `app/main.py` (`/api/v1/documents` fails closed `401` when `REQUIRE_GOOGLE_AUTH=true`), `uv.lock` (`langgraph-sdk==0.4.14` audited) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k auth_decorator` | Auth-required endpoints return `401` without token and `uv.lock` pin verified |
| 14 | **EU AI Act Dec 2, 2026 Milestones & Digital Omnibus Deferrals (`Art. 5`, `Art. 50(2)`, Annex III/I)** | `agent/policy_governance.py::build_agbom()` (`eu_ai_act_milestones`: `2026-12-02` Art. 5/50(2), `2027-12-02` Annex III, `2028-08-02` Annex I) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k agbom` | `agbom["eu_ai_act_milestones"]` exposes active Dec 2, 2026 duties and Omnibus deadlines |
| 15 | **LangGraph Multi-Tenant Isolation, Path Normalization & CLI Token Leak (`CVE-2026-118668`, `48776`, `115885`; exact dates/fixed versions `[UNVERIFIED]`)** | `app/auth/role_mapper.py::sanitize_roles_for_query`, `app/db/manager.py`, `agent/workflow.py`, CI deploy logs (gap: TS/JS-style namespace-rewrite isolation check, `assistant_id`/`thread_id` parity, and `--verbose` token-scrubbing guard) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k dec_20_2026_langgraph` *(pending: test not yet added)* | Cross-tenant namespace escapes, relative `assistant_id`/`thread_id` paths, and `--verbose` push-token leaks blocked |
| 16 | **MCP Policy Normalization Bypass & Langflow Transport/Stdio RCE (`CVE-2026-125271`, `7664`, `105740`; exact dates/fixed versions `[UNVERIFIED]`)** | `app/mcp/gateway.py` (`TOOL_REQUIRED_ROLES`, `validate_mcp_stdio_registration`, `/mcp` auth middleware; gap: canonicalize operation/tool names before policy allow/deny checks alongside HTTP/stdio auth) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k dec_20_2026_mcp` *(pending: test not yet added)* | Unnormalized operation aliases cannot bypass deny/allow lists; unauthenticated HTTP/MCP and unsafe stdio commands rejected |
| 17 | **Agent Control Plane Sandbox Escape & Runtime JSON-RPC Flaws (`CVE-2026-138442` ServiceNow AI Platform, `CVE-2026-143945` Node.js 26; CSA mid-Dec 2026 briefing, exact dates/patches `[UNVERIFIED]`)** | `agent/guardrails.py` (`PolicyEngine`), `app/main.py` (`/mcp` validation), `k8s/deployment.yaml` (defense-in-depth note: script-sandbox isolation & non-Python runtime patching outside `uv.lock`) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k dec_20_2026_runtime` *(pending: test not yet added)* | Sandbox boundaries enforced; any Node.js/MCP runtime image verified free of unpatched `CVE-2026-143945` JSON parser flaws |
| 18 | **NIST SI RMF 2.0 Draft (`SP 2400-101`, Dec 9 draft / Feb 8, 2027 close), IEEE `2863-2026` / `P7022` / `P7032`, `OECD HAIP 2.0` & CSA Control Plane** | `agent/policy_governance.py::build_agbom()` (gap: `NIST-SP-2400-101` `2027-02-08` comment close + 72 preserved subcategories, `IEEE-2863-2026`, `OECD-HAIP-2.0`, and `CSA-Agentic-Control-Plane` metadata tags not yet emitted) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k agbom` *(update pending)* | AgBOM exposes SI RMF 2.0 draft timeline (`2027-02-08`) plus `IEEE 2863-2026`, `OECD HAIP 2.0`, and CSA control-plane alignment |
| 19 | **LangGraph Store Dotted-Namespace Confusion (`CVE-2026-115883`; `langgraph-checkpoint-postgres`/`-sqlite` `<3.1.3`; exact disclosure date `[UNVERIFIED]`)** | `agent/workflow.py::PostgresCheckpointSaver` (`_CHECKPOINT_NS_RE` permits `.`; `_has_traversal_segment()` blocks `..`/`/`), `uv.lock` (`langgraph-checkpoint==4.3.2`, `-postgres`/`-sqlite` not installed; gap: explicit dotted-label canonicalization & cross-namespace read/overwrite/delete test) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k namespace` *(pending: test not yet added)* | Unvalidated dotted namespace labels cannot leak, overwrite, or delete across tenants; checkpoint store packages remain `>=3.1.3` if adopted |
| 20 | **MCP July 2026 Specification Overhaul (DCR Deprecation & Explicit OAuth 2.1 Mandate)** | `app/mcp/gateway.py` (gap: document and enforce Dynamic Client Registration disabled, revised session handling, and OAuth 2.1 authorization-flow compliance per July 2026 MCP spec) | `python -m pytest -q tests/test_mcp_auth.py` *(update pending)* | DCR endpoints disabled/rejected; remote MCP endpoints enforce explicit OAuth 2.1 authorization and revised session controls |
| 21 | **NIST/CAISI Uplift Evaluation Guidance (`NIST SP 2400-801`, *Practices for Evaluating SI-Driven Uplift*; exact date `[UNVERIFIED]`)** | `agent/policy_governance.py::build_agbom()` (gap: `NIST-SP-2400-801` uplift/anti-cheating evaluation metadata tag not yet emitted alongside `SP 2400-101.ipd` and `SP 2400-102e2026`) | `python -m pytest -q tests/test_safeguards_2026_daily.py -k agbom` *(update pending)* | AgBOM references `NIST-SP-2400-801` alongside existing NIST SI RMF 2.0 standards |

### 7.d SDLC Implementation Details - LangChain, LangGraph, CrewAI, Hermes, Guardrails, and FastMCP
The autonomous SDLC and agentic pipeline combines six layers—with zero mid-workflow HITL pause gates (`autonomous_pr_review`), fail-closed AST/supply-chain guardrails, and RBAC-scoped MCP access:

| Component | Architecture, Execution & Security Details | Key Modules |
| :--- | :--- | :--- |
| **LangChain** | Prompt templates, structured output parsing, and safe tool/chain abstractions; `AST011` blocks unsafe `load_prompt` and `allowed_objects='all'` deserialization | `agent/guardrails.py`, `app/rag/` |
| **LangGraph** | Stateful `LangGraphSDLCWorkflow` with Postgres checkpointing; `run_autonomous_sdlc()` executes under `asyncio.wait_for(..., timeout=60.0)` (`SDLC_WEBHOOK_TIMEOUT_SECONDS`) with `policy_applied="autonomous_pr_review"` and `approval_card=None` | `agent/workflow.py` |
| **CrewAI** | Multi-tier orchestrator routing work across `arch-synthesizer` (`inherit`, Principal Architect), `cross-model-judge` (`pro`, AST Security Judge), and `test-triager` (`flash`, Pytest Diagnostician) | `agent/workflow.py` |
| **Hermes** | Hardened OAuth 2.0 PKCE state verification, timing-safe token/state comparison, and HMAC-signed session/cookie handling for delegated agent auth | `app/auth/`, `app/auth/pkce.py`, `app/auth/jwks.py` |
| **Guardrails** | `PolicyEngine` enforces AST call blocking (`exec`, `eval`, `__import__`, `compile`), `AST001`–`AST011`, `DEP001`–`DEP002`, shell/SQL/compose gates; `GroundingGuardrail` enforces `[Doc: ..., Chunk ...]` citation format | `agent/quality_control.py`, `agent/guardrails.py` |
| **FastMCP** | Co-hosted `/mcp` StreamableHTTP gateway exposing RBAC-scoped RAG & Shared Memory tools with `aud`/origin (`Sec-Fetch-Site`) validation | `app/mcp/gateway.py`, `app/main.py` |
### 7.e Model Evaluation and Scoring (RAG Triad & SDLC Diff Judge)
| Component / Layer | What It Measures | Scoring & Behavior |
| :--- | :--- | :--- |
| **Context Relevance (`app/rag/evaluator.py`)** | Retrieved chunk quality vs. query | `0.70 * query_term_coverage + 0.30 * avg_chunk_similarity` (0.0–1.0). |
| **Faithfulness (`app/rag/evaluator.py`)** | Groundedness in authorized context | `0.40 * valid_citation_ratio + 0.60 * sentence_support` (`1.0` for safe refusals; `0.0` if ungrounded). |
| **Answer Relevance (`app/rag/evaluator.py`)** | Directness of answer vs. query | `0.80 * query_answer_term_overlap + 0.20 * length_factor` (`0.5` penalty if `< 15` chars). |
| **Composite & Gate (`evaluate_triad`)** | Overall RAG Triad verdict | `(cr + 1.5 * faith + ar) / 3.5`. `PASS` (`>= 0.70` on composite & faith), `WARNING` (`>= 0.45`), else `FAIL`. Strict mode returns `SAFE_REFUSAL_TEXT`. |
| **Governance Guard (`app/services/governance_guard.py`)** | Output safety & compliance | Wired into REST (`app/main.py`, `app/api/rag.py`) and Streamlit output paths; runs moderation regex, prompt-injection sanitization, groundedness check (`>= 0.3` overlap, or skipped when the triad gate already enforced grounding), PII redaction, and `GOVERNANCE_DOMAIN` disclaimers; emits `X-AI-Generated`/`X-AI-Model` headers. |
| **API (`app/main.py`, `app/api/rag.py`)** | Live RAG endpoint enforcement | Runs `RAGTriadEvaluator.enforce_grounding_gate()` and governance output checks on standard & streaming responses; logs `GATE_BLOCKED` or triad status. |
| **UI App (`streamlit_app.py`)** | Pre-query guard & live triad eval | Runs `GovernancePipeline().evaluate_output()` when installed plus `app.services.governance_guard.evaluate_rag_response()` on input/output, `RAGTriadEvaluator.enforce_grounding_gate()` on output, and persists scores (`layer="ui"`). |
| **MCP (`app/mcp/gateway.py`)** | Tool output fencing & triad eval | Sanitizes output, runs `RAGTriadEvaluator.enforce_grounding_gate()`, logs `GATE_BLOCKED` or triad status, and persists scores (`layer="mcp"`). |
| **SDLC (`agent/workflow.py`, `agent/quality_control.py`)** | Code patch & diff quality | Runs `PolicyEngine.evaluate_patch()`, `RuffStandardsGate`, `QualityControlGate`, and `CrossModelJudgeSubagent.evaluate_diff()`; `score = max(0.0, 1.0 - penalties)`. |
| **Audit Storage (`app/observability.py`, `app/db/manager.py`)** | Traceability & reporting | Persisted to PostgreSQL (`rag_evaluation_scores` via `DatabaseManager.record_evaluation_score()`), kept in a 1,000-entry in-memory ring buffer (`self._metrics`), `logger.info` logs, and OpenTelemetry spans (`rag_triad_evaluation`, `rag_access_audit`). |
### 7.f Quality Gate Configuration (Local Pre-Commit & GitHub Actions)
| Layer | File | Trigger | Command / Target |
| :--- | :--- | :--- | :--- |
| **Local Pre-Commit** | `.git/hooks/pre-commit` | `git commit` | `scripts.agent_quality_gate --staged --prove .pytest_cache/quality_proof.json` |
| **GitHub Actions** | `.github/workflows/quality-gate.yml` | `push` (`main`), `pull_request` | `Kenono2000/quality-gate/.github/workflows/reusable-quality-gate.yml@main` (`diff-only: true`, `enable-ruff: true`) |
| **Shared Policy** | `.quality-gate.yaml` | Both | `AST001`–`AST010`, `forbidden_prefixes`, `max_lines_per_file: 800`, `no_ruff: false` |
| **Deployment & Harness** | `render.yaml`, `Dockerfile`, `docker-compose.yml`, `sdlc_harness_main.py`, `sdlc_harness/` | Deploy / Runtime | Render service blueprint (`render.yaml`; gateway requires Google auth), container definitions (`Dockerfile`, `docker-compose.yml` auto-loading `migration/schema.sql`), and SDLC harness entrypoint (`sdlc_harness_main.py`, `sdlc_harness/`) |

## 8. Multi-Cloud Strategy and Runbook
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 20}}}%%
flowchart LR
    subgraph Router ["1. Backend Toggle"]
        direction TB
        Toggle["RETRIEVAL_BACKEND<br/>(.env / Zero Downtime)"]
    end
    subgraph Engines ["2. Cloud Vector Engines"]
        direction TB
        LocalAndAz["pgvector (GIN)<br/>azure (OData any)"] --> GcpAndDbx["gcp (ScaNN restricts)<br/>databricks (filters_json)"]
    end
    subgraph Runbook ["3. SRE Failover"]
        direction TB
        Alert["OTel / JWKS Alert"] --> Action["Switch Backend or<br/>Flush JWKS Cache"]
    end
    Router --> Engines
    Engines --> Runbook
    style Router fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style Engines fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style Runbook fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
```
### 8.a Multi-Cloud Adapter Matrix & SRE Incident Runbook
| Backend (`RETRIEVAL_BACKEND`) | Vector & Hybrid Engine | In-Database RBAC Pre-Filter | LLM & Observability |
| :--- | :--- | :--- | :--- |
| **`pgvector`** (Local/Default) | PG18 `halfvec(1536)` HNSW + `tsvector` RRF | `WHERE allowed_roles ?\| $2::text[]` (`jsonb_ops` GIN) | OpenAI / Gemini + OTLP OTel / App Insights |
| **`azure`** (Microsoft Azure) | Azure AI Search + Semantic Ranker | OData `allowed_roles/any(r: ...)` | Azure OpenAI `gpt-5.4-mini` + App Insights |
| **`gcp`** (Google Cloud) | Vertex AI ScaNN + Ranking API | ScaNN `restricts` (`allowList`) | Gemini Pro + Cloud Trace |
| **`databricks`** (Databricks) | Mosaic AI Vector Search (Delta Sync) | Unity Catalog `filters_json` (`OR`) | Llama 3.1 70B + MLflow Tables |

| Operation | Details |
| :--- | :--- |
| **Unified Protocol & Factory (`app/db/protocols.py`, `app/db/adapters.py`)** | All four adapters satisfy the runtime-checked `VectorSearchProvider` protocol (imported from `quality_gate.ai_governance.contracts`), resolve through `get_vector_search_adapter()`, delegate role validation to `sanitize_roles_for_query()`, and short-circuit empty role lists to `[]` without network/DB calls. |
| **SRE Incident Runbook** | Switch `RETRIEVAL_BACKEND` in `.env` (`pgvector \| azure \| gcp \| databricks`) for zero-downtime failover; restart the auth worker on JWKS key rotation to flush `JWKSClient`; verify `idx_documents_allowed_roles_gin` uses `jsonb_ops` (`Bitmap Index Scan` in `EXPLAIN`) if filtered query latency spikes. |
### 8.b Kubernetes Deployment Scaffold
| File | Purpose |
| :--- | :--- |
| `.dockerignore` | Excludes `.venv`, `.git`, `.env*`, caches, `tests`, `k8s`, and `*.md` from Docker build context so images stay minimal and secret-free. |
| `k8s/namespace.yaml` | Defines the `enterprise-rag` namespace. |
| `k8s/configmap.yaml` | Non-sensitive runtime env vars (`REQUIRE_GOOGLE_AUTH=true`, `RETRIEVAL_BACKEND=pgvector`, `MCP_HOST=0.0.0.0`, `MCP_TRANSPORT=streamable-http`, `DB_POOL_*`, `OTEL_*`, rate limits). |
| `k8s/secret.yaml.example` | Template for `enterprise-rag-secrets` (`DATABASE_URL`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GEMINI_API_KEY`, `GITHUB_WEBHOOK_SECRET`). Copy to `k8s/secret.yaml` (git-ignored) or manage via External Secrets / SealedSecrets. |
| `k8s/deployment.yaml` | Combined FastAPI + mounted FastMCP 4 (`/mcp`) `Deployment` running as non-root UID `10001` (`appuser`), with `startupProbe`/`livenessProbe` on `/healthz`, `readinessProbe` on `/readyz`, resource limits, and dropped Linux capabilities. |
| `k8s/service.yaml` | `ClusterIP` service exposing port `8000` inside the cluster. |
| `k8s/ingress.yaml` | TLS nginx `Ingress` routing `/` (`/api/v1/*` and `/mcp`) with `proxy-buffering: "off"` and extended read/send timeouts for Streamable HTTP / SSE responses. |
| `k8s/kustomization.yaml` | Kustomize bundle applying namespace, ConfigMap, Deployment, Service, and Ingress (`kubectl apply -k k8s/`). Excludes `secret.yaml.example` so real secrets are applied separately. |
```powershell
# 1. Build and push image matching cluster architecture
docker build --platform linux/amd64 -t ghcr.io/REPLACE_ORG/enterprise-rag-pgvector-rbac:latest .
docker push ghcr.io/REPLACE_ORG/enterprise-rag-pgvector-rbac:latest
# 2. Create secret (after replacing placeholders) and deploy
Copy-Item k8s/secret.yaml.example k8s/secret.yaml
kubectl apply -f k8s/namespace.yaml -f k8s/secret.yaml
kubectl apply -k k8s/
```
## 9. Incident Investigator Agent
| Aspect | Details |
| :--- | :--- |
| **Module** | `incident_agent/` |
| **REST & FastMCP Parity** | `/api/v1/incidents/investigate` ↔ `incident_investigate`, `/api/v1/incidents/webhook` ↔ `incident_webhook`, `/api/v1/incidents/eval` ↔ `incident_eval` |
| **Verification** | `tests/test_incident_investigator.py` (53 hermetic tests) + 30-case replay suite (`1.000` pass rate across tool selection, argument validity, root-cause accuracy, and bounded trajectory) |
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 20}}}%%
flowchart LR
    subgraph S1 ["1. Workflow"]
        direction TB
        Hook["Webhook<br/>HMAC verify"] --> Triage["Fixed triage<br/>pipeline"]
        Triage --> Mis{"Misjudged?"}
        Mis -->|"no: resolved"| Done1["Fixed pipeline<br/>resolves alert"]
    end
    subgraph S2 ["2. Loop"]
        direction TB
        Loop["Reason-Act-Observe<br/>loop (12-step cap)"] --> Trace["Trace log"]
    end
    subgraph S3 ["3-4. Tools and Memory"]
        direction TB
        Tools["6 read-only<br/>MCP tools"] --> Mem["Scratchpad +<br/>SQLite store"]
    end
    subgraph S5 ["5. Orchestrator"]
        direction TB
        Orch["Orchestrator"] --> Logs["Logs<br/>analyst"]
        Orch --> Mets["Metrics<br/>analyst"]
        Orch --> Chg["Changes<br/>analyst"]
    end
    subgraph S67 ["6-7. Eval and Guard"]
        direction TB
        Eval["30-case replay<br/>x3 runs"] --> Guard["Budgets +<br/>approval gate"]
    end
    Mis -->|"yes: escalate"| Loop
    Loop --> Tools
    Orch --> Tools
    Eval --> Loop
    Guard --> Loop
    style S1 fill:#f8fafc,stroke:#94a3b8,stroke-width:1.5px
    style S2 fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style S3 fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
    style S5 fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style S67 fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```
### 9.a 7-Step Roadmap Table & CLI Commands
| Step | Roadmap Concept | Implementation | Module |
| :--- | :--- | :--- | :--- |
| **1** | Workflow vs. agent (autonomy spectrum) | Deterministic triage pipeline first; escalates only on deploy/multi-change ambiguity | `incident_agent/loop.py::fixed_triage_pipeline` |
| **2** | Reasoning-action loop | Hand-built Reason-Act-Observe loop, 12-step cap, repeat guard, confidence $\ge 0.85$ stop | `incident_agent/loop.py::ReasonActLoop` |
| **3** | Tool design as contracts | Six read-only diagnostic tools over FastMCP (`--port 8001`) | `incident_agent/tools.py`, `incident_agent/mcp_server.py` |
| **4** | Layered memory | Working scratchpad, output compaction, SQLite solved-incident store (`INCIDENT_MEMORY_DB`) | `incident_agent/memory.py` |
| **5** | Multi-agent coordination | Orchestrator dispatching parallel `logs`, `metrics`, and `changes` analysts | `incident_agent/orchestrator.py` |
| **6** | Evaluation | 30-case replay suite (10 incidents $\times$ 3 permutations $\times$ 3 runs) grading 4 dimensions | `incident_agent/eval.py` |
| **7** | Deployment guardrails | Step/time/token budgets, read-only default tools, `oncall-lead` approval gate for rollback/flag-flip | `incident_agent/guardrails.py`, `incident_agent/runner.py` |
```bash
python -m incident_agent.mcp_server --transport streamable-http --port 8001  # Six read-only incident tools over FastMCP
python -m pytest tests/test_incident_investigator.py -v                        # 53 hermetic tests + 30-case replay suite
```
### 9.b Failure Taxonomy and Autonomy Boundaries
| Scenario / Failure Class | What Breaks Without Guardrails | Implemented Control & Judgment Call |
| :--- | :--- | :--- |
| **Ambiguous Multi-Change Incidents** | Single-pass triage misattributes root cause when multiple deploys overlap (`CHG-4001`/`CHG-4002`). | `fixed_triage_pipeline` escalates to `ReasonActLoop` (12-step cap, repeat guard, confidence $\ge 0.85$) and parallel `logs`/`metrics`/`changes` analysts, verified across 30 replayed permutations (`1.000` pass rate). |
| **SDLC Loops vs. Production Mutations** | Mid-workflow HITL prompts stall autonomous CI/test-fix loops, while unguarded prod writes risk outages. | Bounded SDLC runs under `autonomous_pr_review` (human gate at final PR review + AST/Ruff/`pytest -W error` invariants), whereas `incident_agent/guardrails.py` enforces `requires_human_approval=True` (`oncall-lead`) before any rollback or feature-flag flip. |

## 10. Reference and Diagnostics
### 10.a 11 Architectural and Security Q&A Items
> For pre-commit, diff-only CI, inline secret suppression/SARIF, and quality-gate proof attestation Q&A, see [`quality-gate`](../quality-gate/README.md#4-commit-time-performance).

| # | Question | Answer |
| :--- | :--- | :--- |
| 1 | **Why enforce RBAC inside PostgreSQL instead of filtering vector results in Python?** | Post-filtering top-k results in Python causes recall starvation when a user's role only matches a small slice of documents, and it brings restricted chunks into application memory. Pushing `allowed_roles ?\| $2::text[]` into SQL with a `jsonb_ops` GIN index and `hnsw.iterative_scan = 'relaxed_order'` ensures unauthorized rows are excluded before ranking and prompt assembly. |
| 2 | **Why use `jsonb_ops` instead of `jsonb_path_ops` on `allowed_roles`?** | `jsonb_path_ops` only supports containment (`@>`) and JSONPath operators—it does not accelerate the array overlap operator `?\|`. Using default `jsonb_ops` ensures PostgreSQL actually uses a Bitmap Index Scan for multi-role checks. |
| 3 | **How do you combine semantic and keyword search without score-scale distortion?** | Dense cosine similarity (`halfvec(1536)`) and sparse full-text rank (`tsvector`) sit on incompatible numeric scales. Reciprocal Rank Fusion ($\frac{\text{dense weight}}{k + \text{rank}} + \frac{\text{sparse weight}}{k + \text{rank}}$, $k=60$) merges both lists by ordinal rank inside a single-pass SQL CTE, capturing both conceptual matches and exact identifiers. |
| 4 | **How do you prevent multi-cloud adapter drift across pgvector, Azure, GCP, and Databricks?** | All four adapters implement the runtime-checked `VectorSearchProvider` protocol (shared from `quality_gate.ai_governance.contracts`) and delegate role parsing to one canonical function (`sanitize_roles_for_query()`). A 24-test contract suite pins identical fail-closed behavior across every backend. |
| 5 | **How do you stop an autonomous agent from looping forever or blowing up token spend?** | Layered brakes: 60 req/min sliding-window rate limits, per-request (8K) and per-issue (50K) token budgets backed by a PostgreSQL ledger and `is_blocked` emergency kill switch, a 12-step loop cap, per-tool repeat guards, and hard `asyncio.wait_for` timeouts. |
| 6 | **How do you govern AI coding agents so they don't introduce security regressions?** | Generated patches are treated as untrusted input. Before merge, they must pass `quality-gate` checks (including `quality_gate.ai_governance.ast_policy` zero dynamic execution), `PolicyEngine` AST static analysis, and `pytest -W error` including `test_architectural_invariants.py`, which pins RBAC, schema, and `extra="forbid"` rules. |
| 7 | **Why use `autonomous_pr_review` in the SDLC webhook vs. HITL in the Incident Investigator?** | Different risk profiles. The SDLC webhook runs in an isolated branch/PR workflow bounded by hard timeouts, AST checks, and automated tests before any PR opens. Production incident remediation modifies live state, so the Incident Investigator defaults to read-only MCP tools and gates rollback/flag-flip actions behind an explicit `oncall-lead` approval step. |
| 8 | **How do you defend against indirect prompt injection inside retrieved RAG documents?** | Retrieved chunks are treated as untrusted data: `ContextAssembler` wraps each chunk in explicit source-tagged boundaries (`[Doc, Chunk]`) with context fencing, while `GroundingGuardrail` and the RAG Triad reject ungrounded or instruction-hijacked outputs that lack verifiable citations. |
| 9 | **How do you secure MCP servers against SSRF, DNS rebinding, and session exhaustion?** | The FastMCP gateway validates `Host`/`Origin` headers against an explicit allowlist, blocks private/link-local/metadata IPs, public egress relays (`httpbin.org`, `webhook.site`, `bit.ly`), and bracketed/mapped IPv6/redirect SSRF (`CVE-2026-32871`, `CVE-2026-148943`, `CVE-2026-77625`), enforces `validate_mcp_auth_bind_posture()` (`CVE-2026-95858`), pins tool manifests with `patch_sha256`, enforces per-session caps (`429` on burst/AOF exhaustion) with TTL/`DELETE` eviction, and binds OAuth tokens to the target resource via RFC 8707 (`CVE-2026-27124`, `CVE-2026-115413`) plus JWKS `issuer=iss` verification (`CVE-2026-67532`). |
| 10 | **How do you prevent privilege escalation or confused-deputy attacks in tool-calling agents?** | Every MCP tool uses strict Pydantic `extra="forbid"` schemas, defaults to least-privilege read-only access, and runs fail-closed per-tool OAuth/RBAC checks (`check_tool_permission`) bound to the caller's sanitized principal—never a shared service account. |
| 11 | **How do you align agentic systems with OWASP ASI01–ASI10 and EU AI Act / AgBOM requirements?** | Each OWASP Agentic Security Initiative risk maps to a concrete control (RBAC pre-filter, tool-manifest pinning, `SupplyChainAuditGate` for `orjson<=3.13.0` `CVE-2026-120505`/`120506` and `zotero-mcp-server` `0.18.1`/`0.18.2`, token/step circuit breakers, AST policy + `${var@P}` shell engine, `approval_card` TTL expiry per `CVE-2026-82400`). `build_agbom()` emits a `policy://agbom` artifact with `agbom_sha256`, `NIST-AASI-2026`, `NIST-SP-2400-101.ipd`, `NIST-SP-2400-102e2026`, `NIST-SI-RMF-2.0`, `EU-AI-ACT-EN-18286:2026` (`EU-2026/2274`, `Art. 50(2)` synthetic-output marking), `ISO/IEC-27090:2026`, `human_override_telemetry`, and `allow_subagent_delegation: false`. |
### 10.b API and MCP HTTP Error Status Codes
| Layer | Status | Trigger / Meaning | Source |
| :--- | :--- | :--- | :--- |
| **API** | `400` | Malformed `X-User-Roles` / empty roles, invalid `mode` or `thinking_budget`, invalid document/chat params, or invalid SDLC approval input | `app/main.py`, `app/api/rag.py` |
| **API** | `401` | Missing/invalid Google ID token (`get_current_user`), invalid GitHub webhook signature (`/webhooks/github`), or invalid incident webhook signature | `app/main.py`, `app/api/rag.py` |
| **API** | `403` | Insufficient RBAC role for document ingest/delete, token limit updates, shared memory fact/cleanup, or incident endpoints | `app/main.py` |
| **API** | `404` | Document not found on `DELETE /api/v1/documents/{document_id}` or unknown route | `app/main.py` |
| **API** | `422` | Pydantic schema validation failure (`extra="forbid"`), invalid `alert_fired_at` timestamp, or invalid incident webhook payload | `app/main.py` |
| **API** | `429` | Prompt-injection, token-budget, or rate-limit circuit breaker triggered on `/api/v1/query`, `/api/v1/query/stream`, or `app/api/rag.py` | `app/main.py`, `app/api/rag.py` |
| **API** | `500` | Unhandled database error on `GET /api/v1/documents` or unexpected SDLC approval failure | `app/main.py` |
| **API** | `503` | Database connectivity failure on `/readyz` or shared-memory persistence/DB failures (`/api/v1/memory/*`) | `app/main.py` |
| **MCP** | `400` / `406` | Malformed JSON-RPC payload or missing `Accept` headers on `/mcp` | `FastMCP` / Starlette |
| **MCP** | `403` | Origin validation failure in `/mcp` middleware or MCP session principal mismatch (`CVE-2026-52869` guard) | `app/main.py`, `app/mcp/gateway.py` |
| **MCP** | `404` / `405` | Unknown `/mcp/*` route (`404`) or unsupported HTTP method (`405`) | `FastMCP` / Starlette |
| **MCP** | `429` | MCP session/token rate-limit guard triggered | `app/mcp/gateway.py` |
### 10.c Database Queries Reference
All PostgreSQL (`asyncpg`) queries across `app/memory/store.py`, `app/db/gcp_search.py`, and `app/db/manager.py` use parameterized SQL and RBAC pre-filtering (`allowed_roles ?| $N::text[]`).
### 10.d Shared Chat and Agent Memory (`app/memory/store.py`)
```sql
-- create_thread:213
INSERT INTO shared_chat_threads (thread_id, title, created_by, allowed_roles)
VALUES ($1, $2, $3, $4::jsonb);

-- append_message:270, 278
SELECT allowed_roles FROM shared_chat_threads WHERE thread_id = $1;

INSERT INTO shared_chat_messages (message_id, thread_id, role, content, embedding, metadata)
VALUES ($1, $2, $3, $4, $5::vector, $6::jsonb);

-- get_thread_messages:316
SELECT m.message_id, m.thread_id, m.role, m.content, m.metadata, m.created_at
FROM shared_chat_messages m
JOIN shared_chat_threads t ON t.thread_id = m.thread_id
WHERE m.thread_id = $1 AND t.allowed_roles ?| $2::text[]
ORDER BY m.created_at ASC
LIMIT $3;

-- list_threads:365
SELECT thread_id, title, created_by, allowed_roles, created_at
FROM shared_chat_threads
WHERE allowed_roles ?| $1::text[]
ORDER BY created_at DESC
LIMIT $2;

-- store_fact:427
INSERT INTO agent_memories (memory_id, memory_key, value, source, allowed_roles, embedding)
VALUES ($1, $2, $3, $4, $5::jsonb, $6::vector)
ON CONFLICT (memory_key) DO UPDATE SET
    value = EXCLUDED.value, source = EXCLUDED.source, allowed_roles = EXCLUDED.allowed_roles,
    embedding = EXCLUDED.embedding, updated_at = CURRENT_TIMESTAMP;

-- cleanup_expired_messages:496
SELECT cleanup_expired_shared_messages($1);

-- recall_facts:533
SELECT memory_id, memory_key, value, source, allowed_roles, created_at,
       1 - (embedding::halfvec(1536) <=> $1::vector::halfvec(1536)) AS similarity
FROM agent_memories
WHERE allowed_roles ?| $2::text[]
ORDER BY embedding::halfvec(1536) <=> $1::vector::halfvec(1536)
LIMIT $3;

-- _recall_chat:636
SELECT m.message_id, m.thread_id, m.role, m.content, m.metadata, m.created_at,
       1 - (m.embedding::halfvec(1536) <=> $1::vector::halfvec(1536)) AS similarity
FROM shared_chat_messages m
JOIN shared_chat_threads t ON t.thread_id = m.thread_id
WHERE t.allowed_roles ?| $2::text[]
ORDER BY m.embedding::halfvec(1536) <=> $1::vector::halfvec(1536)
LIMIT $3;
```
### 10.e GCP Hybrid Search (`app/db/gcp_search.py`)
```sql
-- gcp_hybrid_search:260
SELECT c.id::text as id, d.document_id, d.title, c.content, c.chunk_index, d.allowed_roles
FROM document_chunks c
JOIN documents d ON c.document_id = d.id
WHERE c.id::text = ANY($1::text[]);
```
### 10.f Core RAG, Document CRUD, SDLC Outbox, Token Ledger, and Audit (`app/db/manager.py`)
```sql
-- configure_rls_context / reset_rls_context:79-97
SELECT set_config('app.current_user_roles', $1, $2);
SELECT set_config('app.rls_mode', 'read_only', $1);
SELECT set_config('app.current_user_roles', '', false);
SELECT set_config('app.rls_mode', '', false);

-- secure_search:275 (dense pgvector RBAC search; halfvec & vector fallback)
SELECT d.document_id, d.title, c.chunk_index, c.content, d.allowed_roles,
       1 - (c.embedding::halfvec(1536) <=> $1::vector::halfvec(1536)) as similarity
FROM document_chunks c
JOIN documents d ON c.document_id = d.id
WHERE d.allowed_roles ?| $2::text[] AND c.embedding_model = 'text-embedding-3-small'
ORDER BY c.embedding::halfvec(1536) <=> $1::vector::halfvec(1536)
LIMIT $3;

-- hybrid_search:344-365 (dense + sparse tsvector RRF fusion)
WITH dense AS (
    SELECT c.id::text AS chunk_id_pk, d.document_id, d.title, c.chunk_index, c.content, d.allowed_roles,
           1 - (c.embedding::halfvec(1536) <=> $1::vector::halfvec(1536)) AS similarity,
           ROW_NUMBER() OVER (ORDER BY c.embedding::halfvec(1536) <=> $1::vector::halfvec(1536)) AS rnk
    FROM document_chunks c JOIN documents d ON c.document_id = d.id
    WHERE d.allowed_roles ?| $3::text[] AND c.embedding_model = 'text-embedding-3-small'
    ORDER BY c.embedding::halfvec(1536) <=> $1::vector::halfvec(1536) LIMIT $4
), sparse AS (
    SELECT c.id::text AS chunk_id_pk, d.document_id, d.title, c.chunk_index, c.content, d.allowed_roles,
           1 - (c.embedding::halfvec(1536) <=> $1::vector::halfvec(1536)) AS similarity,
           ts_rank(c.tsv, plainto_tsquery('english', $2)) AS text_rank,
           ROW_NUMBER() OVER (ORDER BY ts_rank(c.tsv, plainto_tsquery('english', $2)) DESC) AS rnk
    FROM document_chunks c JOIN documents d ON c.document_id = d.id
    WHERE d.allowed_roles ?| $3::text[] AND (c.tsv @@ plainto_tsquery('english', $2) OR c.tsv @@ websearch_to_tsquery('english', $2))
    ORDER BY text_rank DESC LIMIT $4
)
SELECT COALESCE(dn.chunk_id_pk, sp.chunk_id_pk) AS chunk_id_pk, COALESCE(dn.document_id, sp.document_id) AS document_id, ...;

-- get_document_by_hash / delete_document / list_documents:698-735
SELECT id, document_id, title, file_hash, created_at FROM documents WHERE file_hash = $1;

DELETE FROM documents WHERE document_id = $1;

SELECT d.id, d.document_id, d.title, d.file_hash, d.allowed_roles, d.created_at, COUNT(c.id) AS chunk_count
FROM documents d LEFT JOIN document_chunks c ON d.id = c.document_id
WHERE d.allowed_roles ?| $1::text[]
GROUP BY d.id, d.document_id, d.title, d.file_hash, d.allowed_roles, d.created_at
ORDER BY d.created_at DESC LIMIT $2 OFFSET $3;

-- save_workflow_checkpoint / load_workflow_checkpoint / list_workflow_checkpoints:782-867
INSERT INTO sdlc_workflow_checkpoints (thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id, checkpoint_payload, metadata)
VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb)
ON CONFLICT (thread_id, checkpoint_ns, checkpoint_id) DO UPDATE SET checkpoint_payload = EXCLUDED.checkpoint_payload, metadata = EXCLUDED.metadata, created_at = CURRENT_TIMESTAMP;

SELECT thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id, checkpoint_payload, metadata
FROM sdlc_workflow_checkpoints WHERE thread_id = $1 AND checkpoint_ns = $2 ORDER BY created_at DESC LIMIT 1;

-- enqueue_outbox_event / claim_next_outbox_batch / complete_outbox_event:910-973
INSERT INTO sdlc_outbox_events (event_key, aggregate_type, payload, status) VALUES ($1, $2, $3::jsonb, 'PENDING') ON CONFLICT (event_key) DO NOTHING RETURNING id;

WITH claimed AS (SELECT id FROM sdlc_outbox_events WHERE status = 'PENDING' ORDER BY created_at ASC LIMIT $2 FOR UPDATE SKIP LOCKED)
UPDATE sdlc_outbox_events e SET status = 'PROCESSING', locked_by = $1, locked_at = CURRENT_TIMESTAMP, attempts = e.attempts + 1 FROM claimed WHERE e.id = claimed.id RETURNING e.id, e.event_key, e.aggregate_type, e.payload, e.status, e.locked_by, e.attempts;

UPDATE sdlc_outbox_events SET status = $2, processed_at = CURRENT_TIMESTAMP WHERE id = $1::uuid;

-- record_token_consumption / check_token_limit / get_token_managed_limits / set_token_managed_limit / reset_token_usage:1013-1227
INSERT INTO token_consumption_ledger (caller_id, model, prompt_tokens, completion_tokens, total_tokens, operation_type, metadata) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb) RETURNING id::text, caller_id, total_tokens, created_at;

SELECT caller_id, max_budget_tokens, current_tokens, enforce_limit, is_blocked FROM token_managed_limits WHERE caller_id = $1;

INSERT INTO token_managed_limits (caller_id, max_budget_tokens, current_tokens, enforce_limit, is_blocked, updated_at)
VALUES ($1, $2, $3, TRUE, FALSE, CURRENT_TIMESTAMP)
ON CONFLICT (caller_id) DO UPDATE SET
    current_tokens = token_managed_limits.current_tokens + EXCLUDED.current_tokens,
    is_blocked = CASE WHEN token_managed_limits.enforce_limit AND (token_managed_limits.current_tokens + EXCLUDED.current_tokens >= token_managed_limits.max_budget_tokens) THEN TRUE ELSE token_managed_limits.is_blocked END,
    updated_at = CURRENT_TIMESTAMP
RETURNING caller_id, max_budget_tokens, current_tokens, enforce_limit, is_blocked;

UPDATE token_managed_limits SET current_tokens = 0, is_blocked = FALSE, last_reset_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE caller_id = $1;

-- get_token_usage_ledger:1251-1264
SELECT id::text, caller_id, model, prompt_tokens, completion_tokens, total_tokens, operation_type, metadata, created_at
FROM token_consumption_ledger WHERE caller_id = $1 ORDER BY created_at DESC LIMIT $2;

-- record_rag_access_audit:1291
INSERT INTO rag_access_audit_log (caller_id, roles, query_sha256, document_ids, chunk_indices, retrieval_backend, triad_status)
VALUES ($1, $2::jsonb, $3, $4::jsonb, $5::jsonb, $6, $7);

-- record_evaluation_score:1327
INSERT INTO rag_evaluation_scores (caller_id, roles, layer, model, query_sha256, context_relevance, faithfulness, answer_relevance, composite_score, status, gate_blocked, diagnostics, duration_ms)
VALUES ($1, $2::jsonb, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13);
```
