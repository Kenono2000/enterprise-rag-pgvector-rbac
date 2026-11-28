# 🛡️ Enterprise Zero-Trust RAG & Autonomous SDLC — Interview Cheatsheet
**TOC**: [1. Pitch](#1-30-second-elevator-pitch) | [2. Key Numbers](#2-key-numbers--performance-benchmarks) | [3. Trade-Offs](#3-component-selection--trade-offs-when--why) | [4.a In-DB RBAC](#4a-in-db-rbac--vector-storage-schemasql-appdb) | [4.b Auth & PKCE](#4b-stateless-identity--oauth-20-pkce-appauth) | [4.c Hybrid RAG](#4c-ingestion--hybrid-rag-scriptsingestpy-libs) | [4.d FastMCP & SDLC](#4d-gateways-observability--autonomous-sdlc-appmcpgatewaypy-agent) | [4.e Multi-Cloud](#4e-multi-cloud-vector-switching) | [5. Safeguards](#5-safeguarding-rag--sdlc--quick-drill-checklist)
## 1. 30-Second Elevator Pitch
Production-grade **Zero-Trust Enterprise RAG & Autonomous SDLC** platform. Enforces **shift-left in-database RBAC** (`pgvector` + PostgreSQL 16 `FORCE RLS` + GIN pre-filtering), **stateless OAuth 2.0 PKCE**, **Hybrid RRF + RAG Triad** evaluation, and a **Fail-Closed FastMCP Gateway** with SHA-256 manifest pinning and LangGraph self-healing SDLC workflows.
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    subgraph Auth ["1. Identity"]
        direction TB
        UI["Streamlit / API"] --> PKCE["OAuth 2.0 PKCE<br/>+ HMAC Cookie"]
    end
    subgraph GW ["2. FastMCP Gateway"]
        direction TB
        MCP["RFC 9728/8707<br/>+ Fail-Closed RBAC"] --> Guard["Rate Limit +<br/>Manifest Pinning"]
    end
    subgraph RAG ["3. In-DB RAG"]
        direction TB
        DB["PG16 FORCE RLS<br/>+ GIN + halfvec"] --> RRF["Hybrid RRF +<br/>RAG Triad"]
    end
    subgraph SDLC ["4. Autonomous SDLC"]
        direction TB
        LG["LangGraph + CrewAI<br/>+ Hermes"] --> OTel["OTel Jaeger +<br/>App Insights"]
    end
    Auth --> GW --> RAG --> SDLC
    style Auth fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style GW fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
    style RAG fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style SDLC fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```
## 2. Key Numbers & Performance Benchmarks
| Metric / Bound | Value | Why It Matters |
| :--- | :--- | :--- |
| **Vector RAM Savings** | **75%** (`3.08 KB` vs `12.28 KB`) | Matryoshka 3072-d → 1536-d (50%) + `halfvec(1536)` binary16 (50%) with **>98% recall** |
| **RAG Quality** | **>0.90 Context Precision** | Contextual headers + Adaptive Hybrid RRF + RAG Triad grounding guard |
| **Test Suite** | **343 tests passed** (0 failures) | Includes 24 cross-engine `sanitize_roles_for_query()` contract tests |
| **Session Bounds** | **15m idle / 12h max** | SOC-2 compliant stateless `zlib` + HMAC-SHA256 cookie (300s PKCE state TTL) |
| **Gateway Limits** | **60 req/min**, **8k/req**, **50k/issue** | `SlidingWindowRateLimiter` + `TokenCircuitBreaker` + `is_blocked` kill-switch |
| **SDLC Cost Cut** | **~65% lower inference cost** | CrewAI tiered routing (`inherit` architect, `pro` auditor, `flash` triager) |
## 3. Component Selection & Trade-Offs ("When & Why")
| Component | Why We Picked It | Trade-Off / Failure Mode Mitigated |
| :--- | :--- | :--- |
| **PG16 `FORCE RLS` + GIN `jsonb_ops`** | Shift-left in-DB RBAC; `?|` operator uses GIN bitmap | `hnsw.iterative_scan = 'relaxed_order'` prevents ANN recall starvation on selective roles |
| **MRL 1536-d + `halfvec(1536)`** | 75% RAM reduction; doubles HNSW max dims to 4,000 | `format_halfvec()` scrubs `NaN`/`±Inf` to `0.0` before SQL write |
| **Stateless HMAC PKCE + Cookie** | Zero Redis dependency; survives F5 & multi-worker scale | 300s state TTL + 15m idle / 12h max bounds limit replay window |
| **Adaptive Hybrid RRF + Triad** | Combines dense (`pgvector`) + sparse (BM25/FTS) + rerank | `PromptInjectionSanitizer` (NFKC/zero-width) + `SecretScanner.redact_secrets()` |
| **FastMCP + Manifest Pinning** | Standardized tool gateway (`/mcp` mounted *last* in FastAPI) | `check_tool_permission()` fails closed on `[]`; SHA-256 pinning blocks ASI04 rug pulls |
| **LangGraph + CrewAI + Hermes** | Autonomous `never_ask_approval` SDLC loop | `PostgresSaver` crash-resume + `PolicyEngine.verify_ast()` blocks `eval`/`exec`/`shell=True` |
## 4. Architecture & Topic-by-Topic Deep Dive
### 4.a In-DB RBAC & Vector Storage (`schema.sql`, `app/db/`)
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    San["sanitize_roles_for_query()"] --> GIN["GIN jsonb_ops<br/>(allowed_roles ?| roles)"] --> HNSW["HNSW iterative_scan<br/>(halfvec 1536-d)"] --> RLS["PG16 FORCE RLS<br/>+ Audit Log"]
    style San fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style GIN fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style HNSW fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style RLS fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```
- **Zero Recall Starvation**: `GIN (jsonb_ops)` pre-filters `d.allowed_roles ?| $2::text[]` *before* HNSW traversal. `hnsw.iterative_scan = 'relaxed_order'` resumes discarded candidates in `ef_search` batches (**80** single role, **40** dual, **20** broad).
- **Unified Role Sanitization**: `sanitize_roles_for_query()` (`app/auth/role_mapper.py`) is the single source of truth across pgvector, Azure, GCP, Databricks, and REST headers—fails closed to `[]`.
- **Kernel RLS & Audit**: PG16 `FORCE ROW LEVEL SECURITY` (`app.current_user_roles`) + `rag_access_audit_log` (caller, roles, SHA-256 query hash, doc IDs, Triad verdict).
### 4.b Stateless Identity & OAuth 2.0 PKCE (`app/auth/`)
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    Req["Login + S256<br/>+ HMAC State"] --> IdP["IdP Consent<br/>(300s TTL)"] --> JWKS["RS256 JWKS<br/>+ UserClaims"] --> Cookie["zlib + HMAC Cookie<br/>(15m idle / 12h max)"]
    style Req fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style IdP fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style JWKS fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style Cookie fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```
- **PKCE & JWKS**: `encode_pkce_state()` signs `{b64_payload}.{sig}` (300s TTL, HMAC-SHA256). Verifies RS256 JWKS (`leeway=60s`) across Google, Azure AD, Okta, Cognito, and Keycloak.
- **Strict Claims & Reloads**: `UserClaims` (Pydantic v2 `extra="forbid"`) rejects unknown fields; `enterprise_rag_session` cookie (`zlib` + HMAC) rehydrates `st.session_state` on F5.
### 4.c Ingestion & Hybrid RAG (`scripts/ingest.py`, `libs/`)
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    Ing["64KB SHA-256<br/>De-dup + Headers"] --> Ret["Dense + BM25<br/>Adaptive RRF"] --> Fence["PromptInjectionSanitizer<br/>+ SecretScanner"] --> Triad["RAG Triad<br/>Grounding Guard"]
    style Ing fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style Ret fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style Fence fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style Triad fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```
- **Ingest De-dup**: 64KB SHA-256 content hashing gives O(1) skip for unchanged files; contextual headers preserve document/section lineage.
- **Defense-in-Depth**: `PromptInjectionSanitizer` (NFKC normalization + zero-width strip) + `SecretScanner.redact_secrets()` + RAG Triad (Context Relevance, Faithfulness, Answer Relevance).
### 4.d Gateways, Observability & Autonomous SDLC (`app/mcp/gateway.py`, `agent/`)
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    MCP["check_tool_permission<br/>+ Manifest Pinning"] --> Gate["Rate/Token Breaker<br/>+ AST/Secret Gate"] --> SDLC["LangGraph + CrewAI<br/>+ Hermes"] --> OTel["OTel Jaeger LSM<br/>+ App Insights"]
    style MCP fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style Gate fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
    style SDLC fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style OTel fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
```
1. **Gateway & Auth**: RFC 9728/8707 discovery (`get_gateway_metadata`) → Fail-closed `check_tool_permission()` (zero claims = denied) → `extra="forbid"` schemas → `verify_tool_manifest_integrity()` (SHA-256 pinning against ASI04 tool poisoning) → Co-hosted `/mcp` mount (registered *last* in FastAPI).
2. **Blast Radius & Code Gates**: `SlidingWindowRateLimiter` (60/min) + `TokenCircuitBreaker` (8k/req, 50k/issue, `is_blocked` kill-switch) + `PolicyEngine.verify_ast()` (blocks `eval`/`exec`/`compile`/`__import__`/`shell=True`) + `SecretScanner` + protected-path checks in `propose_patch`.
3. **Tri-Paradigm SDLC**: **LangGraph** (`initialize` → `synthesize` → `audit` → `test` → `repair` with `PostgresSaver` crash-resume) + **CrewAI** (tiered `inherit`/`pro`/`flash`) + **Hermes** (distills `.agent/skills/` + ShareGPT RL trajectories); `never_ask_approval` + `SDLC_PARALLEL_VERIFY=true`.
4. **Observability & Invariants**: OTel → Jaeger Badger LSM (7-day, 1K ring buffer) + Azure App Insights; `tests/test_architectural_invariants.py` pins all rules.
### 4.e Multi-Cloud Vector Switching
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    Env[".env RETRIEVAL_BACKEND"] --> Adapter["get_vector_search_adapter()"] --> Eng["pgvector / Azure AI Search /<br/>GCP Vertex AI / Databricks"]
    style Env fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style Adapter fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style Eng fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
```
- **Quad-Mode Adapter**: `get_vector_search_adapter()` switches between `pgvector`, Azure AI Search, GCP Vertex AI, and Databricks Vector Search via `.env` with native RBAC pre-filtering.
## 5. Safeguarding RAG & SDLC — Quick-Drill Checklist
- **RAG Threats**: Unauthorized access → `FORCE RLS` + GIN `?|`; Recall starvation → `hnsw.iterative_scan`; Prompt/memory injection → `PromptInjectionSanitizer`; Secret leakage / hallucination → `SecretScanner` + RAG Triad + `rag_access_audit_log`.
- **SDLC Threats**: Confused deputy → `check_tool_permission()` (fail-closed on `[]`); Tool poisoning (ASI04) → `verify_tool_manifest_integrity()` (SHA-256); Unsafe patches → `PolicyEngine.verify_ast()` + protected-path checks; Runaway loops/cost → `SlidingWindowRateLimiter` (60/m) + `TokenCircuitBreaker` (8k/50k) + `is_blocked`.
### 5.a UI App Safeguards (`Streamlit`)
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    U1["Login / F5"] --> U2["PKCE + HMAC Cookie<br/>(15m idle / 12h max)"] --> U3["UserClaims<br/>(extra=forbid)"] --> U4["PromptInjectionSanitizer<br/>+ SecretScanner"]
    style U1 fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style U2 fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style U3 fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style U4 fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
```
### 5.b REST API Safeguards (`FastAPI`)
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    A1["API Request"] --> A2["sanitize_roles_for_query()<br/>+ Rate Limit (60/m)"] --> A3["PG16 FORCE RLS<br/>+ GIN (?|)"] --> A4["RAG Triad +<br/>rag_access_audit_log"]
    style A1 fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style A2 fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
    style A3 fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style A4 fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
```
### 5.c MCP Gateway Safeguards (`FastMCP`)
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    M1["/mcp Call"] --> M2["check_tool_permission()<br/>(Fail-Closed [])"] --> M3["extra=forbid +<br/>Manifest SHA-256 Pin"] --> M4["propose_patch:<br/>verify_ast + SecretScanner"]
    style M1 fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style M2 fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
    style M3 fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style M4 fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```
### 5.d Autonomous SDLC Safeguards (`agent/`)
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    S1["Webhook<br/>(never_ask_approval)"] --> S2["TokenCircuitBreaker<br/>(8k/req, 50k/issue)"] --> S3["LangGraph PostgresSaver<br/>+ CrewAI Judge"] --> S4["PolicyEngine.verify_ast()<br/>+ Hermes Skill"]
    style S1 fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style S2 fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
    style S3 fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style S4 fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
```
