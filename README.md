# Enterprise Zero-Trust RAG & Autonomous SDLC: Interview Study Guide

**Contents:** [1. Pitch](#1-pitch) · [2. Key Numbers](#2-key-numbers) · [3. Design Decisions](#3-design-decisions) · [4. Architecture](#4-architecture) · [5. Security Controls](#5-security-controls) · [6. MCP & Auth](#6-mcp--auth) · [7. Interview Q&A](#7-interview-qa) · [8. Glossary](#8-glossary)

## 1. Pitch

A production-style RAG and autonomous SDLC platform with **security enforced in the database**, not just in the app.

- **Data layer:** PostgreSQL 16 + pgvector with `FORCE ROW LEVEL SECURITY` and GIN pre-filtering on roles.
- **Identity:** Stateless OAuth 2.0 PKCE with HMAC-signed state and cookies.
- **Retrieval:** Hybrid dense + keyword search (RRF) with grounding checks (RAG Triad).
- **Tool gateway:** FastMCP server that fails closed on permissions and pins tool manifests.
- **Agents:** LangGraph + CrewAI workflow that can self-heal code, with guardrails on every step.

```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    Auth["Identity<br/>OAuth PKCE + HMAC"] --> GW["MCP Gateway<br/>Fail-Closed RBAC"]
    GW --> RAG["In-DB RAG<br/>RLS + GIN + RRF"]
    RAG --> SDLC["Autonomous SDLC<br/>LangGraph + CrewAI"]
    style Auth fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style GW fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
    style RAG fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style SDLC fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```

## 2. Key Numbers

| Metric | Value | What it shows |
|---|---|---|
| Vector RAM savings | 75% | Matryoshka 3072→1536 dims (50%) plus `halfvec` 16-bit storage (50%), with >98% recall |
| Context precision | >0.90 | Contextual headers + hybrid RRF + grounding guard |
| Test suite | 351 passed, 2 skipped, 0 failed | Includes 24 cross-engine RBAC contract tests |
| Session lifetime | 15 min idle / 12 h max | Stateless signed cookie |
| PKCE state TTL | 300 s | Limits replay window for login links |
| Gateway rate limit | 60 req/min | Sliding window limiter |
| Token budget | 8k per request, 50k per issue | Circuit breaker with kill switch |
| SDLC inference cost | ~65% lower | Tiered models: strong architect, mid auditor, cheap triager |

## 3. Design Decisions

| Component | Why we chose it | Trade-off handled |
|---|---|---|
| PG16 `FORCE RLS` + GIN `jsonb_ops` | Access control lives in the database, so no app bug can bypass it | Pre-filter on roles before vector search avoids leaking data and wasted scans |
| `halfvec(1536)` + Matryoshka dims | 75% RAM reduction, and HNSW supports up to 4,000 dims | NaN/Inf values are scrubbed to 0.0 before write |
| Stateless HMAC PKCE + cookie | No Redis needed; works across multiple workers and load balancers | Short TTLs bound the attack window |
| Hybrid RRF + RAG Triad | Dense (semantic) + sparse (keyword) search, then a grounding check | Ungrounded answers are refused, not guessed |
| FastMCP gateway | Standard tool interface for AI clients | Origin checks, manifest hashing, and per-tool permission checks |
| LangGraph + CrewAI | Repeatable, checkpointed agent loops | Recursion limit and stagnation breaker stop runaway agents |

### 3.1 Model Roles

| Role | Model | Used for |
|---|---|---|
| RAG generation | `gpt-4o-mini` | Answers, UI, token accounting |
| SDLC coding | `gpt-4o` | Patch generation |
| Embeddings | `text-embedding-3-small` | 1536-dim vectors |
| Reranking | Cross-encoder (optional) | Reorders retrieved chunks; falls back to RRF |
| Independent judge | Gemini Pro | Verifies agent diffs (LLM-as-a-judge) |
| Local | Ollama | Local model execution |

## 4. Architecture

### 4.1 Retrieval Path (In-Database RBAC)

```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    San["Sanitize roles"] --> GIN["GIN pre-filter<br/>(allowed_roles ?| roles)"] --> HNSW["HNSW search<br/>(iterative scan)"] --> RLS["FORCE RLS<br/>+ audit log"]
    style San fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style GIN fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style HNSW fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style RLS fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```

- **Role sanitization:** one function (`sanitize_roles_for_query()`) is the single source of truth for all backends; it fails closed to an empty role list.
- **Why GIN before HNSW:** filtering roles first avoids *recall starvation*, where a vector search returns zero results because most candidates are filtered out afterward.
- **Write locks:** retrieval runs in `read_only` mode; the connection pool resets RLS context on release.

### 4.2 Login Flow (OAuth 2.0 PKCE)

```mermaid
%%{init: {'sequence': {'messageMargin': 22, 'actorMargin': 30, 'boxMargin': 6}}}%%
sequenceDiagram
    autonumber
    actor Browser as "Browser"
    participant App as "App"
    participant IdP as "Identity Provider"
    Browser->>App: Click login
    App-->>Browser: Redirect with code_challenge + signed state
    Browser->>IdP: Authenticate
    IdP-->>Browser: Redirect with code + state
    Browser->>App: Send code + state
    App->>IdP: Exchange code + code_verifier
    IdP-->>App: Signed ID token (RS256)
    App-->>Browser: Set session cookie
```

**The three PKCE terms:**

| Term | What it is | Stays private? |
|---|---|---|
| `code_verifier` | Random secret the app generates | **Yes**, only sent in the back-channel token exchange |
| `code_challenge` | SHA-256 hash of the verifier | No, sent in the browser redirect |
| `code` | One-time code from the IdP | No, comes back through the browser |

**Why it's secure:** an attacker who intercepts the `code` can't redeem it without the verifier, and they can't derive the verifier from the challenge because hashes are one-way.

**Other safeguards:** `state` is HMAC-signed (300 s TTL); the ID token is verified with leeway of 60 s for clock skew; user claims are validated with strict schemas that reject unknown fields.

### 4.3 Ingestion and Hybrid RAG

```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    Ing["Ingest<br/>dedupe + headers"] --> Ret["Dense + BM25<br/>RRF"] --> Fence["Sanitize<br/>+ secret scan"] --> Triad["Grounding<br/>check"]
    style Ing fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style Ret fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style Fence fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style Triad fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```

- **Ingestion:** de-duplicate with SHA-256, scan for poisoned content and secrets before embedding, and tag each chunk with provenance (`verified` or `quarantined`).
- **Prompt injection defense:** detects hidden Unicode, encoded payloads, and delimiter escapes; untrusted text is wrapped in explicit `<<<UNTRUSTED_DATA>>>` markers.
- **Grounding gate:** answers below a context-similarity threshold are refused and a `guardrail` event is sent to the client.

### 4.4 Agent Gateway and SDLC Loop

```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    MCP["Permission check<br/>+ manifest hash"] --> Gate["Rate + token limits<br/>+ code policy gate"] --> SDLC["LangGraph + CrewAI"] --> OTel["Tracing<br/>(OpenTelemetry)"]
    style MCP fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style Gate fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
    style SDLC fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style OTel fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
```

- **Gateway checks (in order):** origin validation → token binding → fail-closed permission check → strict input schemas → tool manifest hash → rate and token limits.
- **Agent loop:** initialize (input guard) → synthesize → audit → test → repair, with checkpoints in PostgreSQL.
- **Human approval:** irreversible actions (merges, schema changes) require explicit confirmation; the patch hash is pinned so approval can't be swapped.

### 4.5 Multi-Cloud Switching

`RETRIEVAL_BACKEND` selects the adapter: pgvector, Azure AI Search, GCP Vertex AI, Databricks, or Microsoft Foundry (OneLake). Each backend keeps its native RBAC pre-filtering.

## 5. Security Controls

| Threat | Control | Where it lives |
|---|---|---|
| Unauthorized data access | `FORCE RLS` + role GIN filter | Database |
| Recall starvation | Iterative HNSW scan with bounded memory | Database |
| Corpus poisoning | Ingestion scanner + provenance tiers | Ingestion |
| Prompt injection | Sanitizer + untrusted-data fencing | RAG context |
| Secret leakage | Secret redaction on all outputs + audit log | API, MCP, streaming |
| Hallucination | Grounding gate (RAG Triad) | Response |
| Confused deputy | Token audience binding (RFC 8707) | MCP gateway |
| DNS rebinding / session abuse | Host and origin allowlist, bounded sessions | MCP gateway |
| Tool poisoning | SHA-256 manifest pinning, AgBOM inventory | MCP gateway |
| Unsafe generated code | AST policy (blocks `eval`, `exec`, `shell=True`, unsafe deserialization) | Agent + CI |
| Checkpoint injection | Strict serializer allowlist + HMAC | Agent state |
| Runaway agents | Rate limit, token breaker, recursion limit, stagnation breaker | Agent loop |

### 5.1 Pre-Commit and CI Gate

Run locally before committing:

```bash
python -m scripts.agent_quality_gate --staged --prove .pytest_cache/quality_proof.json
```

Exits `0` only when there are zero blocking findings. Checks: scope (protected paths), secrets, unsafe AST calls, and Ruff (`E,W,F,I,B,S`).

### 5.2 Per-Surface Auth

| Surface | Requirement |
|---|---|
| REST API (queries, documents, memory, tokens) | Bearer token (`get_current_user`) |
| Health checks, metrics, GitHub webhook | Public, but webhook requires HMAC signature |
| MCP gateway (`/mcp`) | Bearer token in header or `auth_token` argument |

## 6. MCP & Auth

- **Gateway server:** `SDLC-Harness-Gateway` exposes 12 tools, including `search_sdlc_context`, `propose_patch`, `run_sdlc_crew`, and memory tools.
- **Transports:** `stdio` (default) or HTTP at `http://127.0.0.1:8000/mcp`.
- **Token audience:** tokens must be minted for *your* app's OAuth client ID. Tokens from `gcloud` have a different audience and fail verification.
- **Discovery:** `/.well-known/oauth-protected-resource` (RFC 9728) tells clients where to log in. Static bearer tokens expire after 1 hour; clients refresh via OAuth or service accounts.

## 7. Interview Q&A

**Q: Why enforce RBAC in the database instead of the app?**
A: Application checks can be bypassed by a bug or a new endpoint. `FORCE RLS` applies even to the table owner, so every query path is covered by one rule.

**Q: Why filter by role before the vector search?**
A: If you search first and filter later, a restricted user may get zero results because the top-K candidates are all unauthorized. Pre-filtering with GIN keeps recall high for authorized users.

**Q: How does PKCE stop code interception?**
A: The `code` travels through the browser and can be stolen. The `code_verifier` never leaves the backend, so a stolen code can't be exchanged. The IdP checks that the verifier matches the challenge sent at login.

**Q: Why HMAC cookies instead of server-side sessions?**
A: Stateless signed cookies need no shared store, so they scale across workers with no Redis. The trade-off is that revocation is harder; short lifetimes (15 min idle, 12 h max) limit the risk.

**Q: How do you cut RAM by 75%?**
A: Two steps multiply: reducing embedding dimensions from 3072 to 1536 (Matryoshka), then storing vectors as 16-bit `halfvec` instead of 32-bit. Both steps together give 50% × 50% savings, with recall kept above 98%.

**Q: How do you handle hallucinations?**
A: A grounding gate (RAG Triad) checks that answers are supported by retrieved context. Below a similarity threshold, the system refuses instead of guessing.

**Q: How do you prevent a runaway autonomous agent?**
A: Layered limits: per-minute rate limit, per-request and per-issue token budgets, a kill switch, a recursion limit, and a stagnation breaker that stops if the same patch fails repeatedly.

**Q: What's the risk of prompt injection in RAG?**
A: Retrieved documents can carry instructions. Mitigations: provenance tiers (quarantined chunks are fenced and ranked lower), injection pattern detection, and explicit data boundaries in the system prompt.

## 8. Glossary

| Term | Meaning |
|---|---|
| **RLS** | Row-Level Security: database rules that filter rows per user |
| **pgvector** | PostgreSQL extension for vector similarity search |
| **HNSW** | Approximate nearest-neighbor index for fast vector search |
| **RRF** | Reciprocal Rank Fusion: merges ranked lists from different searches |
| **RAG Triad** | Context relevance, faithfulness, and answer relevance checks |
| **PKCE** | Proof Key for Code Exchange: binds login start to token exchange |
| **HMAC** | Keyed hash used to detect tampering with state and cookies |
| **JWKS** | Public keys published by an identity provider for verifying tokens |
| **MCP** | Model Context Protocol: standard for connecting AI clients to tools |
| **AgBOM** | Agent Bill of Materials: inventory of agent tools, policies, and models |
| **OWASP ASI** | OWASP risk categories for agentic AI systems (ASI01–ASI10) |
