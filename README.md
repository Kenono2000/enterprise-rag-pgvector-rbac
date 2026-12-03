# 🛡️ Enterprise Zero-Trust RAG & Autonomous SDLC
**TOC**: [1. 30-Second Elevator Pitch](#1-30-second-elevator-pitch) | [2. Key Numbers and Performance Benchmarks](#2-key-numbers-and-performance-benchmarks) | [3. Component Selection and Trade-Offs](#3-component-selection-and-trade-offs) | [4. Architecture & Topic-by-Topic Deep Dive](#4-architecture--topic-by-topic-deep-dive) ([4.a](#4a-in-db-rbac-and-vector-storage), [4.b](#4b-stateless-identity-and-oauth-20-pkce), [4.c](#4c-ingestion-and-hybrid-rag), [4.d](#4d-gateways-observability-and-autonomous-sdlc), [4.e](#4e-multi-cloud-vector-switching)) | [5. Safeguarding RAG and SDLC Quick-Drill Checklist](#5-safeguarding-rag-and-sdlc-quick-drill-checklist) ([5.a](#5a-rag-threats-data-and-retrieval-layer), [5.b](#5b-sdlc-threats-mcp-gateway-api-and-runtime-layer), [5.c](#5c-pre-commit-and-ci-quality-gate), [5.d](#5d-governance-runtime-isolation-and-regulatory-alignment), [5.e](#5e-ui-app-safeguards-streamlit), [5.f](#5f-rest-api-safeguards-fastapi), [5.g](#5g-mcp-gateway-safeguards-fastmcp), [5.h](#5h-autonomous-sdlc-safeguards-agent), [5.i](#5i-safeguard-and-ci-gate-reference)) | [6. MCP Access, Integration and Automated Google Auth](#6-mcp-access-integration-and-automated-google-auth) | [7. Technical Terms and Abbreviations Glossary](#7-technical-terms-and-abbreviations-glossary)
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
## 2. Key Numbers and Performance Benchmarks
| Metric / Bound | Value | Why It Matters |
| :--- | :--- | :--- |
| **Vector RAM Savings** | **75%** (`3.08 KB` vs `12.28 KB`) | Matryoshka 3072-d → 1536-d (50%) + `halfvec(1536)` binary16 (50%) with **>98% recall** |
| **RAG Quality** | **>0.90 Context Precision** | Contextual headers + Adaptive Hybrid RRF + RAG Triad grounding guard |
| **Test Suite** | **351 tests passed** (2 skipped, 0 failures) | Includes 24 cross-engine `sanitize_roles_for_query()` contract tests &amp; 2026 ASI/CVE security suite |
| **Session Bounds** | **15m idle / 12h max** | SOC-2 compliant stateless `zlib` + HMAC-SHA256 cookie (300s PKCE state TTL) |
| **Gateway Limits** | **60 req/min**, **8k/req**, **50k/issue** | `SlidingWindowRateLimiter` + `TokenCircuitBreaker` + `is_blocked` kill-switch |
| **SDLC Cost Cut** | **~65% lower inference cost** | CrewAI tiered routing (`inherit` architect, `pro` auditor, `flash` triager) |
## 3. Component Selection and Trade-Offs
| Component | Why We Picked It | Trade-Off / Failure Mode Mitigated |
| :--- | :--- | :--- |
| **PG16 `FORCE RLS` + GIN `jsonb_ops`** | Shift-left in-DB RBAC; `?|` operator uses GIN bitmap | `hnsw.iterative_scan` + `scan_mem_multiplier` prevent recall starvation; `app.rls_mode='read_only'` locks read paths |
| **MRL 1536-d + `halfvec(1536)`** | 75% RAM reduction; doubles HNSW max dims to 4,000 | `format_halfvec()` scrubs `NaN`/`±Inf` to `0.0` before SQL write |
| **Stateless HMAC PKCE + Cookie** | Zero Redis dependency; survives F5 & multi-worker scale | 300s state TTL + 15m idle / 12h max bounds limit replay window |
| **Adaptive Hybrid RRF + Triad** | Combines dense (`pgvector`) + sparse (BM25/FTS) + rerank | `IngestionSecurityScanner` (ingest DLP/poisoning + provenance), `PromptInjectionSanitizer`, `neutralize_exfiltration_markdown()`, `SecretScanner`, `enforce_grounding_gate()` + SSE `guardrail` event |
| **FastMCP + Manifest Pinning** | Standardized tool gateway (`/mcp` mounted *last* in FastAPI) | `validate_mcp_origin()` (DNS rebinding), `TOOL_ANNOTATIONS` (`readOnlyHint`/`destructiveHint`), `guard_mcp_sampling_request()`, `pre_mcp_call_guard()` / `post_mcp_call_guard()`, RFC 8707 `validate_mcp_token_binding()` (`CVE-2026-27124`), SSRF guard (`CVE-2026-32871`), SHA-256 pinning (ASI04) |
| **LangGraph + CrewAI + Hermes** | Autonomous `never_ask_approval` SDLC loop | `PostgresSaver` strict `JsonPlusSerializer` (`CVE-2026-28277`), gadget/ID validation (`CVE-2025-67644`/`68664`/`2026-27794`), `verify_node_tool_privilege()` (ASI03), `recursion_limit` + stagnation breaker (ASI08/10), `patch_sha256` HITL pinning (ASI09), `PolicyEngine.verify_ast()` + `AST010` |
### 3.a LLM, Embedding and Reranker Models
| Category | Model / Provider | Role & Primary Locations |
| :--- | :--- | :--- |
| **Chat / Generation** | `gpt-4o-mini` | Primary RAG generation, observability, token accounting, and UI (`app/api/rag.py`, `app/main.py`, `app/db/manager.py`, `app/observability.py`, `libs/utilities.py`, `streamlit_app.py`) |
| **Chat / Generation** | `gpt-4o` | SDLC coding agent (`SDLC_CODING_MODEL` in `agent/workflow.py`) and Azure OpenAI chat default (`AZURE_OPENAI_CHAT_DEPLOYMENT` in `app/config.py`) |
| **Embeddings** | `text-embedding-3-small` | Primary 1536-dim `halfvec(1536)` pgvector embeddings (`libs/utilities.py`, `scripts/ingest.py`, `app/main.py`, `app/memory/store.py`) |
| **Embeddings** | `text-embedding-3-large` | Azure OpenAI embedding default (`AZURE_OPENAI_EMBEDDING_DEPLOYMENT` in `app/config.py`) |
| **Reranking** | Cross-Encoder (optional) | `rerank_candidates()` in `libs/utilities.py` with deterministic similarity + term-overlap + RRF fallback |
| **Reranking** | Azure AI Search Semantic Reranker | `@search.reranker_score` in `app/db/azure_search.py` |
| **Local / Verifier** | Ollama | Local model execution via `OLLAMA_HOST` (`libs/utilities.py`) |
| **Local / Verifier** | Gemini Pro | Independent LLM-as-a-judge verifier (`model: pro` in `agent/workflow.py`) |
## 4. Architecture & Topic-by-Topic Deep Dive
### 4.a In-DB RBAC and Vector Storage
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    San["sanitize_roles_for_query()"] --> GIN["GIN jsonb_ops<br/>(allowed_roles ?| roles)"] --> HNSW["HNSW iterative_scan<br/>(halfvec 1536-d)"] --> RLS["PG16 FORCE RLS<br/>+ Audit Log"]
    style San fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style GIN fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style HNSW fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style RLS fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```
- **Zero Recall Starvation**: `GIN (jsonb_ops)` pre-filters `d.allowed_roles ?| $2::text[]` *before* HNSW traversal. `recommended_iterative_scan_mode()` selects `strict_order` for `compliance_auditor` / `PGVECTOR_STRICT_ORDER=true` and `relaxed_order` by default, clamping `max_scan_tuples` (`100..100000`), `ef_search` (`10..1000`, `80` single role, `40` dual, `20` broad), and `hnsw.scan_mem_multiplier` (`1..16`, `PGVECTOR_SCAN_MEM_MULTIPLIER`).
- **Unified Role Sanitization**: `sanitize_roles_for_query()` (`app/auth/role_mapper.py`) is the single source of truth across pgvector, Azure, GCP, Databricks, and REST headers—fails closed to `[]`.
- **Kernel RLS & Pool Hygiene**: PG16 `FORCE ROW LEVEL SECURITY` (`app.current_user_roles`) with `app.rls_mode='read_only'` write locks during retrieval, `INSERT`/`UPDATE`/`DELETE`-scoped write policies (no `FOR ALL` SELECT OR-bypass), `DatabaseManager.reset_rls_context()` pool cleanup on release, + `rag_access_audit_log` (caller, roles, SHA-256 query hash, doc IDs, Triad verdict).
### 4.b Stateless Identity and OAuth 2.0 PKCE
> `code_verifier` = your secret; `code_challenge` = a hash of that secret sent to the IdP up front; `code` = the IdP's one-time receipt you trade in (along with the verifier) for tokens.
## The three terms
| Term | What it is | Who sees it | When |
|------|-----------|-------------|------|
| **`code`** (Authorization Code) | A short-lived, one-time token issued by the **IdP** after the user authenticates | Travels through the browser (redirect URL) | Comes *back* from the IdP in the callback |
| **`code_verifier`** | A long, random **secret** generated by the **App** | **Never leaves the app/backend** (except directly to IdP in the token exchange) | Generated at login start, used at token exchange |
| **`code_challenge`** | A **hash** of the `code_verifier` (e.g. SHA-256, base64url-encoded) | Travels through the browser in the redirect to the IdP | Sent at login start |
## The key relationships
```text
code_verifier  ──(SHA-256 + base64url)──►  code_challenge
```
- The **`code_challenge`** is a *fingerprint* of the `code_verifier`. It's safe to send through the browser because you can't reverse a hash.
- The **`code_verifier`** is the *original secret*. It stays hidden in your app until the token exchange.
## The flow, mapped to your steps
**Step 1–3 (Initiation):** Your app generates the `code_verifier` (random secret) and computes the `code_challenge = hash(code_verifier)`.
**Step 4 (Redirect):** The browser is sent to the IdP with:
- `code_challenge` ← safe, public
- `state` ← your signed HMAC state (CSRF/replay protection)
*(Note: your write-up says the `code_challenge` is "a cryptographic hash of a secret verifier generated in Step 2" — the verifier is actually generated alongside the challenge, but the idea is right.)*
**Step 5–6 (Login + Callback):** The IdP authenticates the user and redirects back with:
- `code` ← the authorization code, public (goes through the browser)
- `state` ← returned unchanged for validation
**Step 7–8 (Token Exchange):** Your app sends **both** `code` **and** `code_verifier` to the IdP's token endpoint **over a direct backend channel** (not the browser).
**Step 9 (IdP validation):** The IdP:
1. Looks up the `code` it issued
2. Hashes the `code_verifier` you sent → computes a challenge
3. Compares it to the `code_challenge` it stored when the code was issued
4. If they match → the same app that started the flow is completing it → issue tokens
## Why this prevents attacks
If an attacker intercepts the **`code`** (it travels through the browser, so it's exposed), they **still can't redeem it**, because they don't have the **`code_verifier`**. The IdP will reject the exchange — the attacker can't produce a verifier that hashes to the stored `code_challenge`.
That's the whole point of PKCE: **the `code` is public, the `code_verifier` is private, and the `code_challenge` is the public proof that links them without revealing the secret.**
```mermaid
%%{init: {'sequence': {'messageMargin': 22, 'actorMargin': 30, 'boxMargin': 6}}}%%
sequenceDiagram
    autonumber
    actor Browser as "Browser / Streamlit"
    participant App as "App / PKCE Handler"
    participant IdP as "IdP (Google / Azure / Okta)"
    participant JWKS as "RS256 JWKS + UserClaims"
    Browser->>App: Click Login
    App->>App: encode_pkce_state() S256 + HMAC (300s TTL)
    App-->>Browser: 302 Redirect + code_challenge + state
    Browser->>IdP: Authenticate + Consent
    IdP-->>Browser: Callback with auth code + state
    Browser->>App: Submit code + state
    App->>IdP: Exchange code + code_verifier
    IdP-->>App: ID Token (RS256 JWT)
    App->>JWKS: Verify RS256 JWKS (leeway=60s) + UserClaims
    JWKS-->>Browser: Set enterprise_rag_session (zlib + HMAC, 15m/12h)
```
#### The Components
- **Browser / Streamlit**: The frontend client where the user interacts.
- **App / PKCE Handler**: The backend application logic that manages the OAuth flow and cryptographic state.
- **IdP (Identity Provider)**: The external service (e.g., Google, Azure AD, Okta) that authenticates the user.
- **RS256 JWKS + UserClaims**: The endpoint used to verify the cryptographic signature of the tokens returned by the IdP.
#### Step-by-Step Workflow
1. **Initiation**: The user clicks the "Login" button in the Browser/Streamlit app, sending a request to the App / PKCE Handler.
2. **State Generation & Signing (`encode_pkce_state`)**: The App generates a secure, stateless state object.
   - **Cryptography**: It uses `encode_pkce_state()` which signs a payload (`{b64_payload}.{sig}`) using HMAC-SHA256.
   - **TTL**: This signed state has a Time-To-Live (TTL) of 300 seconds (5 minutes). This means the user has 5 minutes to complete the login process before the state expires.
3. **Redirection**: The App sends a 302 Redirect back to the Browser. This redirect includes the `code_challenge` (a cryptographic hash of a secret verifier) and the signed `state` parameter, directing the browser to the Identity Provider (IdP).
4. **User Authentication**: The Browser is redirected to the IdP where the user logs in and grants consent for the application to access their profile.
5. **Callback**: After successful authentication, the IdP redirects the Browser back to the application with an Authorization `code` and the original `state` parameter.
6. **Submission to Backend**: The Browser forwards the `code` and `state` to the App / PKCE Handler.
7. **Token Exchange**: The App sends the Authorization `code` along with the `code_verifier` (the original secret generated in Step 2) directly to the IdP. This proves to the IdP that the application requesting the token is the same one that initiated the login, preventing authorization code interception attacks.
8. **Token Issuance**: The IdP validates the `code_verifier` and returns an ID Token formatted as a RS256 JWT (JSON Web Token).
9. **Verification**: Before trusting the token, the App verifies the JWT signature against the RS256 JWKS (JSON Web Key Set) endpoint.
   - **Leeway**: The system allows a `leeway=60s` (60-second buffer) to account for minor clock skew between servers. It also extracts the `UserClaims` (user data) from the token.
10. **Session Creation (Stateless)**: Once verified, the App creates an `enterprise_rag_session` cookie.
    - **Security**: This cookie is `zlib` compressed and signed with an HMAC to prevent tampering.
    - **Lifespan**: It is valid for 15 minutes, with a maximum of 12 hours.
    - **Statelessness**: This cookie is sent back to the Browser. The backend does not store this session in a database; instead, it relies on the signed cookie to rehydrate the `st.session_state` (Streamlit session state) on subsequent requests.
#### Key Security Features Highlighted in the Diagram
- **Statelessness**: By using HMAC-signed cookies (`enterprise_rag_session`) and HMAC-signed state parameters, the server does not need to store login states in a database or Redis cache. This makes the app easier to scale.
- **PKCE (Proof Key for Code Exchange)**: Even though this is a server-side app, PKCE is used to prevent authorization code interception.
- **Strict Claims (`extra="forbid"`)**: The system uses Pydantic v2 to strictly validate the `UserClaims`. If the IdP returns any unexpected or unknown fields, the validation fails. This prevents injection attacks or unexpected data manipulation.
- **Short-Lived State**: The 300-second TTL on the login state prevents replay attacks if a login URL is somehow leaked.
#### Example JWT Token (Claims Breakdown)
```json
{
  "iss": "https://accounts.google.com",
  "azp": "226714713434-e86jhmuqtg4pnq5skbpp01ggh4324cfr.apps.googleusercontent.com",
  "aud": "226714713434-e86jhmuqtg4pnq5skbpp01ggh4324cfr.apps.googleusercontent.com",
  "sub": "108309672597610043783",
  "email": "kenono2000@gmail.com",
  "email_verified": true,
  "at_hash": "4YWSdq7hNNf0tlJurOTyyA",
  "name": "Ken Wong",
  "picture": "https://lh3.googleusercontent.com/a/ACg8ocLAm5RE1mtnWj0CSq915goycbM3-sf_q0nFZLSpOmsvXEkGKK-hoA=s96-c",
  "given_name": "Ken",
  "family_name": "Wong",
  "iat": 1796269787,
  "exp": 1796273387
}
```
### 4.c Ingestion and Hybrid RAG
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    Ing["64KB SHA-256<br/>De-dup + Headers"] --> Ret["Dense + BM25<br/>Adaptive RRF"] --> Fence["PromptInjectionSanitizer<br/>+ SecretScanner"] --> Triad["RAG Triad<br/>Grounding Guard"]
    style Ing fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style Ret fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style Fence fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style Triad fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```
- **Ingest De-dup & Corpus Guard**: `IngestionSecurityScanner.scan_and_sanitize()` enforces ingestion-time corpus poisoning & secret DLP checks (`RAG_STRICT_INGEST_GUARD=true` blocks; otherwise redacts secrets pre-embedding to stop embedding inversion and fences poisoned chunks with `provenance` metadata), paired with 64KB SHA-256 de-duplication and contextual headers.
- **Defense-in-Depth**: `PromptInjectionSanitizer` (Unicode Tags `U+E0000..U+E007F`, Base64, HTML comments, NFKC, zero-width strip, delimiter breakout escaping in `fence_untrusted_text()`, + `neutralize_exfiltration_markdown()` for Markdown/`<img>` links), explicit `<<<UNTRUSTED_DATA>>>` system-prompt boundary, `SecretScanner.redact_secrets()` across chunks/REST/MCP/SSE/shared-chat + `store_fact()` DLP blocking, and `RAGTriadEvaluator.enforce_grounding_gate()` (`RAG_STRICT_GROUNDING_GATE=true` + `RAG_MIN_CONTEXT_SIMILARITY` + SSE `guardrail` event).
### 4.d Gateways, Observability and Autonomous SDLC
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    MCP["check_tool_permission<br/>+ Manifest Pinning"] --> Gate["Rate/Token Breaker<br/>+ AST/Secret Gate"] --> SDLC["LangGraph + CrewAI<br/>+ Hermes"] --> OTel["OTel Jaeger LSM<br/>+ App Insights"]
    style MCP fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style Gate fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
    style SDLC fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style OTel fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
```
1. **Gateway & Auth**: RFC 9728/8707 discovery (`get_gateway_metadata`) → `validate_mcp_origin()` (DNS rebinding `Origin` guard on `/mcp`) → `validate_mcp_token_binding()` (`CVE-2026-27124` confused deputy guard) → Fail-closed `check_tool_permission()` (zero claims = denied) → `extra="forbid"` schemas + `TOOL_ANNOTATIONS` (`readOnlyHint`/`destructiveHint`/`idempotentHint`/`openWorldHint`) → `pre_mcp_call_guard()` / `post_mcp_call_guard()` + `guard_mcp_sampling_request()` (ASI01/02/05/06 + `CVE-2026-32871` SSRF/traversal) → `verify_tool_manifest_integrity()` (SHA-256 pinning against ASI04 tool poisoning) → Co-hosted `/mcp` mount (registered *last* in FastAPI).
2. **Blast Radius & Code Gates**: `SlidingWindowRateLimiter` (60/min) + `TokenCircuitBreaker` (8k/req, 50k/issue, `is_blocked` kill-switch) + `PolicyEngine.verify_ast()` + `AST009` obfuscated SSRF check (`169.254.169.254`, `169.254.170.2`, `2130706433`, `0x7f...`, `[::ffff:127.0.0.1]`, `file://`, `%2e%2e`) + `AST010` deserialization guard (`dill`/`shelve`/`jsonpickle`/`torch.load` without `weights_only=True`) + `SecretScanner` + `_extract_diff_target_paths()` unified-diff protected-path checks in `propose_patch`.
3. **Tri-Paradigm SDLC**: **LangGraph** (`initialize` ASI01 input guardrail → `synthesize` → `audit` → `test` → `repair` with `compact_agent_context()` ASI07 trace scrubbing, `verify_node_tool_privilege()` ASI03 node isolation, `SDLC_RECURSION_LIMIT=25` + ASI08/10 identical-patch stagnation breaker, and `patch_sha256` ASI09 HITL digest pinning; `PostgresSaver` strict `JsonPlusSerializer` allowlist [`CVE-2026-28277`], identifier validation [`CVE-2025-67644`], `"lc"` secret/dunder gadget rejection [`CVE-2025-68664` / `CVE-2026-27794`], HMAC-SHA256 verification, and resume re-audit) + **CrewAI** (tiered `inherit`/`pro`/`flash`) + **Hermes** (distills `.agent/skills/` + ShareGPT RL trajectories); `never_ask_approval` + `SDLC_PARALLEL_VERIFY=true`.
4. **Observability & Invariants**: OTel → Jaeger Badger LSM (7-day, 1K ring buffer) + Azure App Insights; `tests/test_architectural_invariants.py` pins all rules.
### 4.e Multi-Cloud Vector Switching
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    Env[".env RETRIEVAL_BACKEND"] --> Adapter["get_vector_search_adapter()"] --> Eng["pgvector / Azure AI Search /<br/>GCP Vertex AI / Databricks / Microsoft Foundry"]
    style Env fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style Adapter fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style Eng fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
```
- **Quad-Mode Adapter**: `get_vector_search_adapter()` switches between `pgvector`, Azure AI Search, GCP Vertex AI, Databricks Mosaic AI, and Microsoft Foundry (via OneLake connector) with native RBAC pre-filtering.
- **Foundry Vector Search**: When `RETRIEVAL_BACKEND="foundry"`, queries are routed through the Foundry OneLake connector using KQL vector similarity or Fabric endpoint, enabling unified vector search across multi-cloud estates.

## 4.f Microsoft Foundry Integration
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    Foundry["Microsoft Foundry<br/>(now Microsoft Fabric)"] --> OneLake["OneLake Unified Lake"] --> Adapter["get_vector_search_adapter()"] --> Eng["pgvector / Azure AI Search /<br/>GCP Vertex AI / Databricks / Foundry"]
    style Foundry fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style OneLake fill:#e0e7ff,stroke:#4f46e5,stroke-width:1.5px
    style Adapter fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style Eng fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
```
- **Foundry OneLake Connector**: When `RETRIEVAL_BACKEND="foundry"`, the adapter routes vector search through Microsoft Foundry's OneLake platform, which provides a unified, multi-cloud lake format as the default storage layer.
- **Foundry AI Services**: LLM inference can be routed through Foundry's AI service endpoints instead of Azure OpenAI, supporting the same `get_azure_llm()`/`get_azure_embedding()` interface with different endpoint configuration.
- **Foundry Real-Time Analytics**: Query results from RAG can be piped into Foundry's real-time analytics pipelines for dashboards, alerting, and operational monitoring via SSE events.
- **Cross-Platform AgBOM**: Agent Bill of Materials (`policy://agbom`) can be synchronized with Foundry's governance catalog, enabling machine-readable policy receipts (`NODE_ALLOWED_TOOLS`, `allow_subagent_delegation=False`, model tier boundaries) within the Foundry ecosystem.
- **Hybrid Retrieval**: Supports hybrid `RRF + RAG Triad` evaluation when source vectors originate from Foundry OneLake, with provenance tiering (`verified`/`quarantined`) preserved across the cloud boundary.

## 5. Safeguarding RAG and SDLC Quick-Drill Checklist
This checklist documents **14 safeguard restrictions** organized across **RAG Threats**, **SDLC Threats**, **Pre-Commit / CI Quality Gates**, and **Governance & Regulatory Alignment**:
### 5.a RAG Threats: Data and Retrieval Layer
* **1.a `FORCE RLS` + `GIN ?|` ([app/db/manager.py](app/db/manager.py)):** Enforces fail-closed row-level security and role-array filtering. Missing/invalid Bearer tokens (when `REQUIRE_GOOGLE_AUTH=true`) return `401 Unauthorized`; mismatched roles return `0` restricted rows.
* **1.b `hnsw.iterative_scan` ([app/db/manager.py](app/db/manager.py)):** Uses `relaxed_order` iterative HNSW scanning with safe fallback handling for sparse datasets or invalid/unsupported query parameters, ensuring queries do not crash while still returning only authorized rows.
* **1.c `PromptInjectionSanitizer` + Provenance Tiering ([app/rag/context.py](app/rag/context.py), [app/memory/store.py](app/memory/store.py)):** `detect()` flags injection payloads (e.g., `<|im_start|>system`, `[INST]...[/INST]`). `ContextAssembler` always wraps `quarantined` provenance chunks (`trust_tier="quarantined"`) in `<<<UNTRUSTED_DATA>>>` tags and prioritizes `verified` chunks ahead of `quarantined` chunks during token-bounded compaction (OWASP LLM08 / ASI06); `propose_patch` rejects injection payloads outright.
* **1.d `SecretScanner` + RAG Triad + `rag_access_audit_log` ([app/main.py](app/main.py), [app/db/manager.py](app/db/manager.py)):** Scans payloads for synthetic/real tokens (e.g., `sk-proj-...`, `ghp_...`), replaces them with `[REDACTED]` in responses and logs, and records the retrieval event in `rag_access_audit_log`.
### 5.b SDLC Threats: MCP Gateway, API and Runtime Layer
* **2.a `check_tool_permission()` ([app/mcp/gateway.py](app/mcp/gateway.py)):** MCP-only RBAC guard. Blocks privileged tool calls (e.g., `propose_patch`) unless the caller holds `admin` or `engineer` roles, returning a `Tool authorization error`.
* **2.b `verify_tool_manifest_integrity()` + `generate_agbom()` — ASI04 ([app/mcp/gateway.py](app/mcp/gateway.py), [agent/guardrails.py](agent/guardrails.py)):** Checks `MCP_PINNED_MANIFEST_SHA256`, scans tool descriptions for poisoned metadata, and exposes a SHA-256-pinned Agent Bill of Materials (`policy://agbom` & `get_gateway_metadata`) cataloging delegation policy, `NODE_ALLOWED_TOOLS`, model tiers, and RLS boundaries.
* **2.c `PolicyEngine.verify_ast()` + Protected Paths ([app/main.py](app/main.py), [app/mcp/gateway.py](app/mcp/gateway.py)):** Blocks unsafe AST calls (`eval`, `os.system`, `subprocess.run(..., shell=True)`, `pickle.loads`) and writes to protected paths (`.env`, `sql/schema.sql`). Returns `400 Bad Request` on `POST /api/v1/query` and blocks `propose_patch` on MCP.
* **2.d `SlidingWindowRateLimiter` + `TokenCircuitBreaker` + `is_blocked`:** Enforces a `> 60` requests/minute rate limit and an `8k` tokens/request budget. Exceeding either returns `429 Too Many Requests` (or sets `is_blocked = True` to halt agent loops).
* **2.e Host/Origin, Session Cap & Identifier Traversal Guards (`CVE-2026-59950`, `CVE-2026-59951`, `CVE-2026-118667`):** `validate_mcp_origin()` validates `MCP_ALLOWED_HOSTS` and `Origin` on `/mcp`, `MCPSessionGuard` enforces `Mcp-Session-Id` format and bounded session TTL/capacity (`400`/`429`), and `PolicyEngine.validate_safe_identifier()` + `PostgresCheckpointSaver._has_traversal_segment()` reject `../` and `%2e%2e` segments in `thread_id`/`Mcp-Session-Id`.
* **2.f MCP Client Auth Pinning, LangGraph API Tenant Isolation & ReDoS/Arg-Injection Guards (`CVE-2026-115563`, `CVE-2026-55235`, `CVE-2026-55236`, `CVE-2026-34070`, `CVE-2026-44843`, `CVE-2026-142216`, `CVE-2026-143823`):** Allowlist outbound `mcp.client.auth` authorization-server discovery (`mcp>=1.30.0` / `2.2.0`) to prevent credential/PKCE leaks to untrusted IdPs; enforce `langgraph-api>=0.10.0` and `langchain-core>=1.3.3` (per-assistant ownership on run creation, reject relative/loopback webhooks, disallow `load(..., allowed_objects="all")`, block `load_prompt_from_config` traversal); validate CLI-wrapping MCP tool parameters against flag/argument injection; and bound `SecretScanner` / `PolicyEngine` regexes against ReDoS.
### 5.c Pre-Commit and CI Quality Gate
* **3.a `ScopeGuard`:** Exits `1` (`blocking_count > 0`) if a commit/PR modifies protected paths (`.env`, `sql/schema.sql`) or files outside allowed prefixes.
* **3.b `SecretScanner`:** Exits `1` and escalates `risk_tier` to `CRITICAL` if hardcoded credentials are detected in `.py` files.
* **3.c `ASTPolicyGate`:** Exits `1` with a `BLOCKING` finding (`risk_tier: HIGH`) on unsafe AST calls (`eval`, `exec`, `compile`, `__import__`, `subprocess.run(..., shell=True)`).
* **3.d `RuffStandardsGate`:** Exits `1` on `BLOCKING` Ruff findings (`F401` unused imports, `E9` syntax errors, `S101` `assert` in non-test code).
### 5.d Governance, Runtime Isolation and Regulatory Alignment
* **4.a Human-in-the-Loop (HITL) Approval Gates (ASI08 / ASI09):** Require explicit human confirmation before irreversible or high-impact actions (e.g., merging PRs, altering production schemas, or dispatching external webhooks) to prevent cascading failures and satisfy EU AI Act human-oversight mandates.
* **4.b Immutable Agent Action Audit Trail (EU AI Act / NIST Evidentiary):** Extend `rag_access_audit_log` with append-only logging of every tool invocation, input/output hash, caller role context, and approval status.
* **4.c Ephemeral Sandboxing & Least-Privilege Egress (ASI02 / ASI05):** Execute generated code, patch verification, and tests inside isolated non-root containers with read-only root filesystems, no host-network access, and strict egress allowlists.
* **4.d Inter-Agent Authentication & Message Integrity (ASI07):** Enforce mutual authentication (signed JWTs or HMAC payloads) and strict schema validation across orchestrator, worker, and MCP subagent boundaries.
* **4.e Rogue Agent Kill-Switch & Anomaly Alerts (ASI10):** Pair `TokenCircuitBreaker` and `SlidingWindowRateLimiter` with a global/per-session kill switch (`is_blocked` revocation) triggered on repeated failed tool calls or scope-violation attempts.
* **4.f Compliance Crosswalk (NIST AI RMF / NIST AASI / EU AI Act EN 18286:2026 / ISO/IEC 42001):**
  | Safeguard | OWASP Agentic Risk | NIST AI RMF / AASI | Control Type |
  | :--- | :--- | :--- | :--- |
  | `FORCE RLS` + `GIN ?\|` | ASI03 (Privilege Abuse) | Manage | Preventive |
  | `PromptInjectionSanitizer` + Provenance Tiering | ASI01 / ASI06 / LLM08 | Measure / Manage | Preventive |
  | `verify_tool_manifest_integrity()` + `generate_agbom()` | ASI04 (Supply Chain / AgBOM) | Map / Govern (NIST AASI) | Preventive / Evidentiary |
  | `PolicyEngine.verify_ast()` + Sandbox | ASI02 / ASI05 (Tool Misuse / RCE) | Manage | Preventive |
  | `TokenCircuitBreaker` + `MCPSessionGuard` + Kill Switch | ASI08 / ASI10 (Cascading / Rogue / DoS) | Measure / Manage | Detective / Preventive |
  | `rag_access_audit_log` + HITL (`EN 18286` QMS / Art. 50) | ASI09 (Trust Exploitation) | Govern / Measure | Evidentiary |
* **4.g 2026 Regulatory Cadence (NIST AASI & EU AI Act EN 18286:2026):** Aligns non-human delegation tracking (`allow_subagent_delegation=False`, `NODE_ALLOWED_TOOLS`) and machine-readable `AgBOM` receipts (`policy://agbom`) with the **NIST AI Agent Standards Initiative (AASI)** and EU AI Act harmonized QMS standard **EN 18286:2026** (Implementing Decision (EU) 2026/2274, Art. 17 presumption of conformity; active Art. 50 AI transparency & AI literacy obligations ahead of Dec 2027 Annex III enforcement).
* **4.h EU AI Act Art. 50 / Art. 12–14 Pipeline Duties, ISO/IEC 42006:2025 & Least Agency (`CVE-2026-136998`):** Enforce Art. 50 AI-interaction disclosure effective **August 2, 2026**, assess multi-step tool pipelines holistically for Art. 12 automatic logging and Art. 14 human oversight, maintain runtime-truth agent/tool inventories (`policy://agbom` + `rag_access_audit_log`) for two-layer **ISO/IEC 42001 / 42006:2025** audits, enforce **Least Agency** (bounded autonomous step sequences + pre-execution policy verdicts), and pin sandbox proxy credential destinations (`Docker Sandboxes >=0.55.0`) so updated agent kits cannot redirect developer API keys.
### 5.e UI App Safeguards: Streamlit
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    U1["Login / F5"] --> U2["PKCE + HMAC State (300s)<br/>+ zlib HMAC Cookie (15m/12h)"] --> U3["RS256 JWKS (leeway=60s)<br/>+ UserClaims (extra=forbid)"] --> U4["sanitize_roles_for_query()<br/>+ PG16 FORCE RLS &amp; GIN (?|)"] --> U5["PromptInjectionSanitizer<br/>+ SecretScanner + Audit Log"]
    style U1 fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style U2 fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style U3 fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style U4 fill:#e0e7ff,stroke:#4f46e5,stroke-width:1.5px
    style U5 fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
```
### 5.f REST API Safeguards: FastAPI
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    A1["API Request<br/>(Bearer JWT)"] --> A2["RS256 JWKS + UserClaims<br/>(extra=forbid)"] --> A3["SlidingWindowRateLimiter (60/m)<br/>+ TokenCircuitBreaker (8k/50k)"] --> A4["sanitize_roles_for_query()<br/>+ PG16 FORCE RLS &amp; GIN (?|)"] --> A5["PromptInjectionSanitizer<br/>+ SecretScanner + RAG Triad + Audit Log"]
    style A1 fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style A2 fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style A3 fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
    style A4 fill:#e0e7ff,stroke:#4f46e5,stroke-width:1.5px
    style A5 fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
```
### 5.g MCP Gateway Safeguards: FastMCP
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    M1["/mcp Call<br/>(Bearer JWT + Origin)"] --> M2["validate_mcp_origin()<br/>+ RS256 JWKS + extra=forbid"] --> M3["check_tool_permission() (Fail-Closed [])<br/>+ verify_tool_manifest_integrity() (SHA-256)"] --> M4["pre_mcp_call_guard() + sampling_guard<br/>+ Rate Limit (60/m) + TokenBreaker + FORCE RLS"] --> M5["post_mcp_call_guard() (SecretScanner + Exfil)<br/>+ TOOL_ANNOTATIONS + propose_patch"]
    style M1 fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style M2 fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style M3 fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
    style M4 fill:#e0e7ff,stroke:#4f46e5,stroke-width:1.5px
    style M5 fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```
### 5.h Autonomous SDLC Safeguards: agent
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    S0["Git Commit Trigger<br/>(pre-commit: agent_quality_gate<br/>--staged + quality_proof.json)"] --> S4
    S1["GitHub Webhook<br/>(never_ask_approval, 60s Timeout)"] --> S2["TokenCircuitBreaker<br/>(8k/req, 50k/issue, is_blocked)"] --> S3["LangGraph Cyclic Loop<br/>(init, synth, audit, test, repair)<br/>+ PostgresSaver Checkpoints"] --> S4["CrewAI Tiered Verify<br/>(pro Judge &gt;= 0.70 + flash Triager)<br/>+ SDLC_PARALLEL_VERIFY=true"] --> S5["PolicyEngine.verify_ast()<br/>(blocks eval/exec/shell=True)<br/>+ SecretScanner + Protected Paths"] --> S6["Hermes Skill Distill<br/>(.agent/skills/ + ShareGPT RL)<br/>+ OTel Jaeger LSM &amp; App Insights"]
    style S0 fill:#f1f5f9,stroke:#475569,stroke-width:1.5px
    style S1 fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style S2 fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
    style S3 fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style S4 fill:#e0e7ff,stroke:#4f46e5,stroke-width:1.5px
    style S5 fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style S6 fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```
### 5.i Safeguard and CI Gate Reference
**Local Pre-Commit & CI Gate (`scripts/agent_quality_gate.py`):** `python -m scripts.agent_quality_gate --staged --prove .pytest_cache/quality_proof.json` (exits `0` only when `blocking_count == 0`). Consumes `Kenono2000/quality-gate` (`reusable-quality-gate.yml@main`, `diff-only: true`).
| Aspect | Specification |
| :--- | :--- |
| **Command** | `python -m scripts.agent_quality_gate --staged --prove .pytest_cache/quality_proof.json` |
| **Pass/Fail** | Exits `0` (`passed: true`) only when `blocking_count == 0`; any `BLOCKING` finding exits `1`. |
| **Checks (`agent/quality_control.py`)** | `ScopeGuard` (allowed prefixes & protected paths), `SecretScanner` (hardcoded secrets → `CRITICAL`), `ASTPolicyGate` (blocks `eval()`, `exec()`, `compile()`, `__import__()`, `subprocess(..., shell=True)`), `RuffStandardsGate` (`E,W,F,I,B,S` + `ruff format --check`; `F`/`S`/`E9` blocking, `S101` exempted in `tests/`/`test_*.py`). |
| **Risk Tiers & Proof** | `CRITICAL` (secret), `HIGH` (non-secret blocking), `MEDIUM` (warnings), `LOW` (clean); `--prove` writes `.pytest_cache/quality_proof.json` (`audit_id`, `passed`, `risk_tier`, `target_ref`, `diff_sha256`, `checked_files`, `blocking_count`, `warning_count`, `timestamp_utc`). |

**Centralized Multi-Repo CI Gate:** Consumes `Kenono2000/quality-gate` (`.pre-commit-hooks.yaml` and `reusable-quality-gate.yml@main` with `diff-only: true`); see `Kenono2000/quality-gate` `README.md` for full multi-repo architecture and rules.
**RAG & SDLC Threat-to-Safeguard Matrix:**
| Domain | Threat | Safeguard / Check | Mechanism |
| :--- | :--- | :--- | :--- |
| **RAG** | Unauthorized Access / Pool Leak | `FORCE RLS` + `app.rls_mode='read_only'` + `GIN ?\|` | Kernel RLS (`INSERT`/`UPDATE`/`DELETE`-scoped policies), read-only retrieval lock, pool GUC reset (`reset_rls_context()`), + `jsonb_ops` GIN pre-filter. |
| **RAG** | Recall Starvation | `hnsw.iterative_scan` + `scan_mem_multiplier` | `relaxed_order`/`strict_order` iterative HNSW scanning + bounded `scan_mem_multiplier` (`1..16`) prevents empty results under strict RBAC. |
| **RAG** | Corpus Poisoning, Provenance &amp; Inversion (ASI01/06/LLM08) | `IngestionSecurityScanner` + `ContextAssembler._chunk_trust_tier()` | Strips invisible chars, blocks/quarantines poisoned docs &amp; redacts secrets pre-embedding (`RAG_STRICT_INGEST_GUARD`), fences `quarantined` chunks, and prioritizes `verified` chunks during compaction. |
| **RAG** | Secret Leakage / Exfiltration | `SecretScanner` + `neutralize_exfiltration_markdown()` + Triad | Redacts credentials in REST/SSE/MCP/shared-chat (`append_message`), blocks secrets in `store_fact()`, neutralizes `![img](...?secret=)`, and logs to `rag_access_audit_log`. |
| **RAG** | Hallucination / Trust Exploitation (ASI09) | `RAGTriadEvaluator.enforce_grounding_gate()` + SSE `guardrail` | Application-layer Triad + `RAG_MIN_CONTEXT_SIMILARITY` gate (`RAG_STRICT_GROUNDING_GATE=true`) refuses ungrounded output and emits SSE `guardrail` event. |
| **SDLC** | Confused Deputy (`CVE-2026-27124`) | `check_tool_permission()` + `validate_mcp_token_binding()` | Enforces least-privilege ACL (fails closed on `[]`) and RFC 8707 `resource`/`aud` binding on MCP tokens. |
| **SDLC** | DNS Rebinding, Host Spoof &amp; Session DoS (`CVE-2026-59950` / `59951` / `116684`) | `validate_mcp_origin()` + `MCPSessionGuard` + `guard_mcp_sampling_request()` | Validates `MCP_ALLOWED_HOSTS` + `Origin` on `/mcp`, bounds active `Mcp-Session-Id` TTL/slots (`400`/`429`), and screens server-initiated sampling for ASI01/SSRF/secrets. |
| **SDLC** | SSRF &amp; Path Traversal (`CVE-2026-32871` / `118667`) | `verify_safe_url_and_traversal()` + `validate_safe_identifier()` + `AST009` | Blocks cloud IMDS (`169.254.169.254`/`170.2`), decimal/hex/IPv6 loopback, `file://`, `%2e%2e` traversal, and unquoted `thread_id`/`Mcp-Session-Id` traversal segments. |
| **SDLC** | Checkpoint SQLi / RCE (`CVE-2025-67644`, `CVE-2025-68664`, `CVE-2026-27794`, `CVE-2026-28277`) | `PostgresSaver` strict serde + gadget &amp; ID guard + HMAC-SHA256 | Disables pickle, validates `thread_id`/`checkpoint_ns` regex, rejects `"lc"` secret/dunder gadgets, signs HMAC-SHA256, and re-audits on resume. |
| **SDLC** | Webhook &amp; Inter-Agent Hijack (`ASI01` / `ASI07`) | `initialize()` input guard + `compact_agent_context()` | Strips invisible chars, fences untrusted issue bodies (`SDLC_STRICT_INPUT_GUARDRAIL`), and scrubs test traces before repair loops. |
| **SDLC** | Tool Poisoning, Rug Pulls &amp; AgBOM Drift (ASI04 / NIST AASI) | `verify_tool_manifest_integrity()` + `generate_agbom()` + `TOOL_ANNOTATIONS` | Pins SHA-256 digests of tool schemas, descriptions, MCP `ToolAnnotations`, delegation policy (`allow_subagent_delegation=False`), and `policy://agbom` inventory. |
| **SDLC** | Privilege Abuse &amp; HITL Bait-and-Switch (`ASI03` / `ASI09`) | `verify_node_tool_privilege()` + `patch_sha256` HITL pinning | Enforces per-node least-privilege tool allowlists (`NODE_ALLOWED_TOOLS`) and pins `patch_sha256` across `ApprovalCard` interrupt/resume. |
| **SDLC** | Unsafe Patches &amp; Deserialization RCE (`ASI05`) | `PolicyEngine.verify_ast()` + `AST010` + `_extract_diff_target_paths()` | Blocks `eval`/`exec`/`shell=True`, `dill`/`shelve`/`jsonpickle`/`torch.load` (without `weights_only=True`), and protected-path unified diffs. |
| **SDLC** | Cascading Loops &amp; Rogue Agents (`ASI08` / `ASI10`) | `SlidingWindowRateLimiter` + `TokenCircuitBreaker` + Stagnation Breaker | Caps `60/min`, `8k/req`, `50k/issue`, `SDLC_RECURSION_LIMIT=25`, and trips rollback immediately on repeated identical failing patch hashes. |
| **SDLC** | MCP Client Auth Leak, Arg Injection &amp; ReDoS (`CVE-2026-115563` / `142216` / `143823`) | Trusted IdP Allowlist + Arg Enum Check + Bounded Regex | Pins `mcp.client.auth` issuer discovery (`mcp&gt;=1.30.0`/`2.2.0`), rejects CLI flag injection in MCP args, and avoids unbounded backtracking in `SecretScanner`. |
| **SDLC** | Multi-Tenant Run/Webhook Bypass &amp; Prompt Traversal (`CVE-2026-55235` / `55236` / `34070` / `44843`) | Ownership Check + Webhook Auth + Strict Load Allowlist | Enforces `langgraph-api&gt;=0.10.0` / `langchain-core&gt;=1.3.3`, blocks relative/loopback webhooks, rejects `allowed_objects="all"`, and validates prompt paths. |
| **SDLC** | Sandbox Proxy Key Redirect (`CVE-2026-136998`) | Egress Credential-Destination Pinning | Pins API-key proxy substitution to allowlisted provider endpoints (`Docker Sandboxes&gt;=0.55.0`). |
| **CI / Pre-Commit** | Out-of-Scope / Protected Edits | `ScopeGuard` (`agent_quality_gate.py`) | Enforces allowed path prefixes and blocks writes to protected paths before commit. |
| **CI / Pre-Commit** | Unsafe Code / Style / Secrets | `ASTPolicyGate` + `RuffStandardsGate` + `SecretScanner` | Blocks `eval()`/`exec()`/`shell=True`, `F`/`S`/`E9` lints, and hardcoded secrets (`CRITICAL` tier, exits `1`). |

**Manual &amp; CI Safeguard Verification Drills ([tests/test_safeguards_2026_daily.py](tests/test_safeguards_2026_daily.py)):**
| Drill | Verification Command / Probe | Expected Pass Condition |
| :--- | :--- | :--- |
| **Pre-Commit / CI Gate** | `python -m scripts.agent_quality_gate --staged --prove .pytest_cache/quality_proof.json` | Exits `0` (`QUALITY_GATE_PASSED`, `blocking_count == 0`). |
| **2026 Daily Safeguards** | `pytest -q tests/test_safeguards_2026_daily.py tests/test_enterprise_rag_guardrails_2026_v2.py tests/test_rag_context_fencing.py tests/test_context_assembly.py` | Rejects `../` `thread_id` (`ValidationError`/`ValueError`), enforces `MCP_ALLOWED_HOSTS` + `MCPSessionGuard` (`400`/`429`), verifies `agbom_sha256`, and down-ranks `quarantined` chunks. |
| **AgBOM &amp; Metadata Check** | `get_gateway_metadata()` / MCP resource `policy://agbom` | Returns `manifest_integrity.verified == true`, `agbom_sha256` (64 hex chars), and `allow_subagent_delegation: false`. |
| **Dependency &amp; CVE Floor Audit** | `pip list \| Select-String "mcp\|langgraph\|langchain"` &amp; `pytest -q tests/test_security_guardrails_2026.py tests/test_safeguards_2026_daily.py` | Verifies patched floors (`mcp&gt;=1.30.0`/`2.2.0`, `langgraph-api&gt;=0.10.0`, `langchain-core&gt;=1.3.3`), ReDoS-safe `SecretScanner`, and egress/webhook allowlists. |

**API &amp; MCP Authentication Breakdown (`app/main.py` &amp; `app/mcp/gateway.py`):**
| Surface | Auth Requirement | Endpoints / Tools |
| :--- | :--- | :--- |
| **REST (Authenticated)** | `Depends(get_current_user)` | `POST /api/v1/query`, `POST /api/v1/query/stream`, `GET/POST /api/v1/documents`, `DELETE /api/v1/documents/{document_id}`, `GET /api/v1/tokens/usage`, `POST /api/v1/tokens/limit`, `POST /api/v1/tokens/reset`, `GET /api/v1/tokens/ledger`, `POST /api/v1/memory/chat`, `POST /api/v1/memory/recall`, `POST /api/v1/memory/fact`, `GET /api/v1/memory/threads` |
| **REST (Public / Webhook)** | Unauthenticated or `X-Hub-Signature-256` | `GET /health`, `GET /healthz`, `GET /readyz`, `GET /api/v1/metrics/observability`, `POST /webhooks/github` (`GITHUB_WEBHOOK_SECRET` for remote; bypassed for `localhost`/`testclient`) |
| **FastMCP Gateway (`/mcp`)** | Tool-level `auth_token` or HTTP `Authorization: Bearer <token>` header (Google OAuth ID token) | Required by all role-scoped tools via `_resolve_tool_roles()` (falls back to `_extract_bearer_token_from_headers()` when `auth_token` is omitted); attribution-only helpers (`_resolve_caller_attribution()`) fall back to anonymous attribution |
## 6. MCP Access, Integration and Automated Google Auth
### 6.a Server Overview
- **Server:** `SDLC-Harness-Gateway` ([app/mcp/gateway.py](app/mcp/gateway.py)), co-hosted at `/mcp` (`streamable-http`, `http`, `stdio`, `sse`).
- **MCP Inspector Note:** `http://127.0.0.1:6274/?MCP_INSPECTOR_API_TOKEN=...` is the human debugging UI, not the MCP endpoint itself; point agent clients to `/mcp` or `stdio`.
- **Security Controls:** `get_gateway_metadata` (RFC 9728/8707), `validate_mcp_origin()` (`Origin` check), `validate_mcp_token_binding()` (audience/resource binding), fail-closed `check_tool_permission()` (RBAC), and `extra="forbid"` schemas.
### 6.b Agent Prompt: MCP Discovery and Tool Usage
```text
You have access to the "SDLC-Harness-Gateway" MCP server.
1. Discover available tools & policies first:
   - Use standard MCP tool discovery (`tools/list`) to inspect all 12 tools and their input schemas.
   - Call `get_gateway_metadata` first (no required arguments) to retrieve the RFC 9728 / RFC 8707 gateway metadata, `tool_catalog` (`risk_tier`, `required_roles`, `rate_limit`), and `policy://agbom` integrity details.
2. Respect RBAC & Auth:
   - All tools enforce fail-closed RBAC (`check_tool_permission()`). Include a valid bearer token/JWT with the required role(s) (`engineer`, `compliance_auditor`, `finance_executive`, `admin`, or `executive`).
3. Invoke tools safely:
   - Tool schemas use `extra="forbid"` — pass only documented parameters.
   - Prefer read-only tools (`search_sdlc_context`, `list_documents`, `memory_recall`, `memory_list_threads`, `recall_hermes_skills`) before mutation/orchestration tools (`propose_patch`, `run_sdlc_crew`, `memory_chat`, `memory_store_fact`, `memory_store_summary`, `memory_cleanup`).
```
### 6.c Private Agent Prompt: Automated Google Auth
```text
PRIVATE AUTOMATED AUTHENTICATION INSTRUCTIONS:
1. Use Non-Interactive Google Credentials (No Human Sign-In):
   - Obtain credentials from `GOOGLE_APPLICATION_CREDENTIALS` (Service Account JSON key) or Workload Identity / ADC. Do NOT attempt interactive browser OAuth flows.
2. Mint a Resource-Bound Token:
   - Call `get_gateway_metadata` on `SDLC-Harness-Gateway` to read `resource` (e.g., `https://enterprise-rag.internal/mcp`).
   - Use `google-auth` (`google.oauth2.id_token.fetch_id_token(Request(), audience=<resource>)`) to mint a short-lived Google OIDC ID token bound to that `resource` audience, and cache it only in memory.
3. Authenticate Every `/mcp` Request:
   - Attach `Authorization: Bearer <TOKEN>` (and a valid `Origin` header for HTTP/streamable-http) on all `/mcp` calls, ensuring the identity has the required RBAC role(s).
4. Credential Hygiene:
   - Never print, log, or store private keys, raw JWTs, or bearer tokens in chat output, tool arguments, or shared memory (`memory_chat`, `memory_store_fact`, `memory_store_summary`).
```
### 6.d Automated Token Minting and Secure Storage
```python
from google.auth.transport.requests import Request
from google.oauth2 import id_token

audience = "https://enterprise-rag.internal/mcp"  # from get_gateway_metadata
token = id_token.fetch_id_token(Request(), audience)
headers = {"Authorization": f"Bearer {token}", "Origin": "https://enterprise-rag.internal"}
```
- **Under the Hood:** `google-auth` loads `GOOGLE_APPLICATION_CREDENTIALS` (or ADC), signs a JWT assertion with the Service Account private key, and exchanges it at `https://oauth2.googleapis.com/token` for a Google-signed OIDC ID token (~1 hr) with `aud = <resource>`.
- **Secure Storage:** Prefer keyless **Workload Identity / ADC** on GCP; otherwise mount the Service Account JSON key via a secret manager (Docker/K8s/Cloud Secrets or gitignored `.env`), keep minted tokens only in memory, and redact `Authorization` headers from logs.
### 6.e Local Launch and Client Config
- **Background Launch (`run.ps1`):** Option `7` (`mcp`) launches `python -m app.mcp` via `Start-Process powershell` in the background without holding the console (with `watchfiles` target quoted as `'$PythonCmd -m app.mcp $extra'`).
- **Transports & URLs:** Default `python -m app.mcp` uses `stdio` (no HTTP URL). For HTTP, pass `--transport` and `--port` (avoiding `:8000` if FastAPI is running):
  - Streamable HTTP (`.\run.ps1 mcp --transport http --port 8001`): `http://127.0.0.1:8001/mcp`
  - SSE (`.\run.ps1 mcp --transport sse --port 8001`): `http://127.0.0.1:8001/sse`
- **Agent Client Config (`mcp_config.json` / `claude_desktop_config.json` / `.cursor/mcp.json`):**
```json
{
  "mcpServers": {
    "enterprise-rag-stdio": {
      "command": "d:\\src\\.venv\\Scripts\\python.exe",
      "args": ["-m", "app.mcp"],
      "cwd": "d:\\src\\enterprise-rag-pgvector-rbac"
    },
    "enterprise-rag-http": {
      "url": "http://127.0.0.1:8001/mcp"
    },
    "enterprise-rag-remote": {
      "serverUrl": "https://your-mcp-host.example.com/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_TOKEN"
      }
    }
  }
}
```
- **Verify Running MCP Service (PowerShell):**
  - `stdio` processes: `Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match "app\.mcp" } | Select-Object ProcessId, Name, CommandLine`
  - HTTP/SSE listening ports: `Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess`
  - After editing `mcp_config.json`, click **Refresh** in **Manage MCP Servers** (Antigravity spawns its own `stdio` instance).
## 7. Technical Terms and Abbreviations Glossary
### Auth & Identity
| Term | Meaning |
| :--- | :--- |
| **OAuth 2.0** | Open Authorization 2.0: industry-standard delegated authorization framework allowing users to grant scoped access without sharing passwords. |
| **PKCE** | Proof Key for Code Exchange: OAuth 2.0 extension binding the authorization request to the token exchange via a cryptographic `code_verifier`/`code_challenge` to prevent code interception. |
| **S256** | SHA-256 PKCE code challenge method: hashes the random `code_verifier` with SHA-256 before sending it to the IdP, ensuring only the original client can exchange the code. |
| **HMAC / HMAC-SHA256** | Hash-based Message Authentication Code: symmetric keyed hash used here to sign stateless PKCE `state` payloads and `zlib`-compressed session cookies against tampering. |
| **JWKS** | JSON Web Key Set: public cryptographic keys published by an IdP (`/.well-known/jwks.json`) used to verify incoming JWT signatures without shared secrets. |
| **JWT** | JSON Web Token: compact, URL-safe, signed token carrying user identity claims (`sub`, `email`, `roles`) between the IdP, UI, API, and MCP gateway. |
| **RS256** | RSA Signature with SHA-256: asymmetric JWT signing algorithm verified against the IdP's public JWKS (configured with `leeway=60s` for clock skew). |
| **TTL** | Time To Live: strict expiration window limiting token/state validity (e.g., `300s` for PKCE `state`, `15m` idle / `12h` max for session cookies). |
| **IdP** | Identity Provider: external authentication authority (Google, Azure AD, Okta, AWS Cognito, Keycloak) that issues and signs identity tokens. |
| **RBAC** | Role-Based Access Control: restricts data and tool access based on verified user roles (`engineer`, `admin`, `compliance_auditor`, etc.) rather than individual user IDs. |
| **SOC-2** | System and Organization Controls 2: enterprise security/compliance standard requiring strict session bounds, least-privilege access, and immutable audit trails. |
### Database & Vector Search
| Term | Meaning |
| :--- | :--- |
| **PG16** | PostgreSQL 16: relational database engine hosting both transactional metadata, `pgvector` embeddings, and kernel-level Row-Level Security. |
| **RLS / FORCE RLS** | Row-Level Security: PostgreSQL kernel policy filtering rows per session (`app.current_user_roles`); `FORCE RLS` ensures even table owners cannot bypass it. |
| **GIN** | Generalized Inverted Index: index type for composite/array/JSONB values; `jsonb_ops` accelerates the `?|` key-existence operator for fast RBAC role pre-filtering. |
| **HNSW** | Hierarchical Navigable Small World: multi-layer graph index for fast approximate nearest-neighbor vector search; paired with `hnsw.iterative_scan = 'relaxed_order'` to prevent recall starvation. |
| **ANN** | Approximate Nearest Neighbor: high-speed similarity search trading exactness for sub-linear latency on high-dimensional vector embeddings. |
| **MRL** | Matryoshka Representation Learning: embedding training technique allowing 3072-d vectors to be truncated to 1536-d (50% RAM savings) with L2 re-normalization and minimal recall loss. |
| **`halfvec(1536)`** | pgvector IEEE 754 16-bit floating-point (`binary16`) vector type: cuts storage/RAM another 50% (75% total) and doubles max HNSW dimensions to 4,000. |
| **`NaN` / `±Inf`** | Not a Number / Positive or Negative Infinity: invalid float values scrubbed to `0.0` by `format_halfvec()` before SQL writes to prevent distance corruption. |
### RAG & Security
| Term | Meaning |
| :--- | :--- |
| **RAG** | Retrieval-Augmented Generation: grounds LLM responses in retrieved enterprise documents rather than relying solely on parametric model memory. |
| **RRF** | Reciprocal Rank Fusion: rank-aggregation algorithm merging dense vector similarity (`pgvector`) and sparse keyword rankings (`BM25`) into a unified relevance score. |
| **BM25** | Best Matching 25: classic probabilistic sparse/lexical ranking algorithm that complements dense semantic search for exact identifiers, error codes, and symbols. |
| **NFKC** | Normalization Form Compatibility Composition: Unicode normalization applied by `PromptInjectionSanitizer` to collapse homoglyphs and strip zero-width characters before LLM context assembly. |
| **O(1)** | Constant-time lookup: achieved during document ingestion by hashing 64KB chunks with SHA-256 to skip unchanged files without re-embedding. |
### Gateways, SDLC & Observability
| Term | Meaning |
| :--- | :--- |
| **MCP / FastMCP** | Model Context Protocol: standardized protocol exposing tools, resources, and prompts to AI agents over `streamable-http` or `stdio`. |
| **RFC 9728 / RFC 8707** | OAuth 2.0 Protected Resource Metadata / Resource Indicators: standards for machine-readable gateway discovery (`get_gateway_metadata`) and audience/scope-bound tokens. |
| **ASI04** | OWASP Agentic Security Initiative #04: threat category covering Tool Poisoning, Rug-Pull metadata injection, and supply-chain gaps, mitigated by SHA-256 manifest pinning (`verify_tool_manifest_integrity()`) and `AgBOM` (`generate_agbom()`). |
| **AgBOM** | Agent Bill of Materials: machine-readable, SHA-256-pinned inventory (`policy://agbom`) cataloging agent nodes, `NODE_ALLOWED_TOOLS`, delegation policy, model tiers, RLS boundaries, HITL gates, and MCP tool manifests. |
| **NIST AASI / EN 18286:2026** | NIST AI Agent Standards Initiative (Feb 2026, non-human identity &amp; delegation-chain governance) and EU AI Act harmonized QMS standard EN 18286:2026 (Implementing Decision (EU) 2026/2274, Art. 17 conformity). |
| **CVE-2026-59950 / 59951 / 116684** | MCP Python SDK Host/Origin bypass and Streamable HTTP session exhaustion DoS mitigated via `MCP_ALLOWED_HOSTS` in `validate_mcp_origin()` and `MCPSessionGuard` (`Mcp-Session-Id` TTL/cap). |
| **CVE-2026-118667** | LangGraph unquoted `thread_id`/`assistant_id` stream path traversal mitigated via `PolicyEngine.validate_safe_identifier()` and `PostgresCheckpointSaver._has_traversal_segment()`. |
| **CVE-2026-27124** | FastMCP OAuth proxy Confused Deputy (CWE-441) flaw mitigated via `validate_mcp_token_binding()` (RFC 8707 `resource`/`aud` binding) and fail-closed `check_tool_permission()`. |
| **CVE-2026-32871** | FastMCP OpenAPI path-traversal &amp; SSRF vulnerability mitigated via `PolicyEngine.verify_safe_url_and_traversal()`, `AST009`, and `pre_mcp_call_guard()`. |
| **CVE-2025-67644 / 68664 / 2026-27794** | LangChain/LangGraph checkpointer SQLi &amp; serialized secret/RCE chain ("LangDrained"/"LangGrinch") mitigated via regex ID validation and `"lc"`/dunder gadget rejection in `PostgresCheckpointSaver`. |
| **CVE-2026-28277** | LangGraph `JsonPlusSerializer` unsafe checkpoint deserialization flaw mitigated via `pickle_fallback=False`, `allowed_msgpack_modules` allowlist, HMAC-SHA256 signing, and resume re-audits. |
| **AST** | Abstract Syntax Tree: structural code representation inspected by `PolicyEngine.verify_ast()` to deterministically block `eval()`, `exec()`, `compile()`, `__import__()`, and `subprocess(shell=True)`. |
| **SDLC** | Software Development Life Cycle: automated end-to-end engineering loop (triage → synthesize → audit → test → repair) orchestrated by LangGraph, CrewAI, and Hermes. |
| **RL / GRPO** | Reinforcement Learning / Group Relative Policy Optimization: exports ShareGPT trajectories with Atropos step rewards so Hermes can distill verified patches into reusable skills. |
| **OTel** | OpenTelemetry: vendor-neutral observability SDK capturing distributed traces and spans across FastAPI, FastMCP, and SDLC agents. |
| **LSM** | Log-Structured Merge-tree: high-throughput append-only storage engine used by Jaeger Badger for 7-day local trace persistence. |
| **SLA** | Service Level Agreement: measurable reliability, latency, and security bounds (e.g., 60 req/min rate limit, 60s webhook timeout, >0.90 Context Precision). |
## LLM Model Evaluation and A/B Comparison
### Model Configuration
Both RAG and SDLC models are configurable via environment variables without code changes:
| Component | Env Var | Default | Source |
| :--- | :--- | :--- | :--- |
| **Azure OpenAI Chat / Embedding** | `AZURE_OPENAI_CHAT_DEPLOYMENT`, `AZURE_OPENAI_EMBEDDING_DEPLOYMENT` | `gpt-4o-mini`, `text-embedding-3-small` | `app/db/llm.py` |
| **Databricks Chat / Embedding** | `DATABRICKS_CHAT_ENDPOINT`, `DATABRICKS_EMBEDDING_ENDPOINT` | `databricks-meta-llama-3-1-8b-instruct`, `databricks-bge-large-en` | `app/db/llm.py` |
| **GCP Chat / Embedding** | `GCP_CHAT_MODEL`, `GCP_EMBEDDING_MODEL` | `gemini-3.8-flash`, `text-embedding-3-small` | `app/db/llm.py` |
| **OpenAI (Default)** | `model` arg | `gpt-4o-mini`, `text-embedding-3-small` | `app/db/llm.py` |
| **SDLC Coding Agent** | `SDLC_CODING_MODEL` | `gpt-4o` | `agent/workflow.py` |
### Live Telemetry and Score Storage
- **Per-Model & Variant Tracking**: `app/db/llm.py` exposes `get_active_chat_model()` and `chat_completion_with_usage()`, wired into `app/api/rag.py` so `ObservabilityTracer.record_rag_triad()` and `DatabaseManager.record_token_consumption()` log the resolved `model` and `variant`.
- **In-Memory Ring Buffer**: `ObservabilityTracer._metrics` in `app/observability.py` stores `rag_triad_evaluation` events; `tracer.get_summary()["rag_triad_by_model"]` aggregates `count`, `pass_rate`, `avg_composite`, `avg_faithfulness`, and `avg_duration_ms` per model.
- **OpenTelemetry Spans**: When OTel is active, `rag_triad_evaluation` spans are exported to Jaeger / Azure Monitor with `rag.model`, `rag.variant`, `rag.triad.status`, `rag.triad.composite`, `rag.triad.faithfulness`, `rag.triad.context_relevance`, and `rag.triad.answer_relevance`.
### Offline A/B Comparison CLI
Run `scripts/compare_models.py` to evaluate two candidate models on identical RBAC-filtered context chunks (`RAGTriadEvaluator.enforce_grounding_gate()`, latency, and token usage), print a Markdown table, and save per-case scores to JSON:
```powershell
uv run python -m scripts.compare_models --model-a gpt-4o-mini --model-b gpt-4o --output-json report.json
```
Note: `--model-a` and `--model-b` must be available on your active backend (e.g., `gpt-4o-mini` vs `gpt-4o` for `OPENAI_API_KEY`; use `RETRIEVAL_BACKEND=gcp` for `gemini-3.8-flash`).
