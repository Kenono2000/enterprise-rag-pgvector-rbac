# Enterprise Zero-Trust RAG and Autonomous SDLC
- **Purpose:** Reference architecture & interview study guide for an enterprise **Zero-Trust RAG + Autonomous SDLC** platform (access-control enforcement, auditability, and agentic guardrails). Verify live test counts with `pytest`.
- **Contents:** [1. Overview and Design Decisions](#1-overview-and-design-decisions) · [2. Architecture](#2-architecture) · [3. Security Controls and Evaluation](#3-security-controls-and-evaluation) · [4. Pre-Commit and CI Quality Gate](#4-pre-commit-and-ci-quality-gate) · [5. Verification and Test Suite](#5-verification-and-test-suite) · [6. Interview Q and A](#6-interview-q-and-a)
## 1. Overview and Design Decisions
### 1.1 Key Numbers
| Metric | Value | What it shows |
|---|---|---|
| Vector RAM savings | 75% | Matryoshka 3072→1536 dims (50%) plus `halfvec` 16-bit storage (50%), with >98% recall |
| Context precision | >0.90 | Contextual headers + hybrid RRF + grounding guard |
| Test suite | 348 passed, 1 skipped, 23 failed | Includes 24 cross-engine RBAC contract tests |
| Session lifetime | 15 min idle / 12 h max | Stateless signed cookie |
| PKCE state TTL | 300 s | Limits replay window for login links |
| Gateway rate limit | 60 req/min | Sliding window limiter |
| Token budget | 8k per request, 50k per issue | Circuit breaker with kill switch |
| SDLC inference cost | ~65% lower | Tiered models: strong architect, mid auditor, cheap triager |

### 1.2 Design Decisions
| Decision | Why we chose it | Trade-off handled |
|---|---|---|
| **PG16 `FORCE RLS` + GIN `jsonb_ops`** | Access control lives in the database, so no app bug can bypass it | Pre-filter on roles before vector search avoids leaking data and wasted scans |
| **`halfvec(1536)` + Matryoshka dims** | 75% RAM reduction, and HNSW supports up to 4,000 dims | NaN/Inf values are scrubbed to 0.0 before write |
| **Stateless HMAC PKCE + cookie** | No Redis needed; works across multiple workers and load balancers | Short TTLs bound the attack window |
| **Hybrid RRF + RAG Triad** | Dense (semantic) + sparse (keyword) search, then a grounding check | Ungrounded answers are refused, not guessed |
| **FastMCP gateway** | Standard tool interface for AI clients | Origin checks, manifest hashing, and per-tool permission checks |
| **LangGraph + CrewAI** | Repeatable, checkpointed agent loops | Recursion limit and stagnation breaker stop runaway agents |

### 1.3 Model Roles
| Role | Model | Used for |
|---|---|---|
| **RAG generation** | `gpt-4o-mini` | Answers, UI, token accounting |
| **SDLC coding** | `gpt-4o` | Patch generation |
| **Embeddings** | `text-embedding-3-small` | 1536-dim vectors |
| **Reranking** | Cross-encoder (optional) | Reorders retrieved chunks; falls back to RRF |
| **Independent judge** | Gemini Pro | Verifies agent diffs (LLM-as-a-judge) |
| **Local** | Ollama | Local model execution |
### 1.4 AI Governance and Control Matrix
| Governance Risk | Enforcement Mechanism in Code | Exact File / Symbol | Interview Soundbite |
|---|---|---|---|
| **Unauthorized Data Exposure** | Fail-closed role sanitization + SQL `allowed_roles ?\| $2::text[]` pre-filter before retrieval | `app/auth/role_mapper.py::sanitize_roles_for_query`, `app/db/manager.py` | "RBAC is enforced in PostgreSQL before vector search, never as an app-layer post-filter." |
| **Hallucination / Ungrounded Claims** | Citation-tagged context assembly + regex grounding check + RAG Triad eval | `app/rag/context.py::ContextAssembler`, `agent/guardrails.py::GroundingGuardrail` | "Every chunk carries a source tag, and answers without verifiable `[Doc, Chunk]` citations are rejected." |
| **Runaway Agent Loops / Spend** | Sliding-window rate limit (60/min), token circuit breakers (8K/50K), 12-step cap, DB kill switch | `app/mcp/gateway.py`, `token_managed_limits.is_blocked`, `incident_agent/loop.py` | "Agents hit hard token, step, and rate ceilings plus a DB kill switch before cost or loops can spiral." |
| **Unsafe Tool Calls / Prompt Drift** | Strict Pydantic `extra="forbid"`, tool-level OAuth/RBAC mapping, read-only default tools | `app/mcp/gateway.py::check_tool_permission`, `incident_agent/tools.py` | "Every tool contract rejects unknown fields and defaults to least-privilege read-only access." |
| **Unverified AI-Generated Code** | AST static analysis (`exec`/`eval`), secret/quality gate, hermetic `pytest -W error`, HITL approval | `agent/guardrails.py::PolicyEngine`, `quality-gate`, `agent/workflow.py` | "Generated patches are treated as untrusted until they pass AST checks, tests, and human approval." |
### 1.5 Architectural Invariants and Engineering Ownership
| Area | Details |
|---|---|
| **6 Non-Negotiable Invariants (`tests/test_architectural_invariants.py`)** | (1) Fail-closed SQL `FORCE RLS` + `allowed_roles ?\|` pre-filtering; (2) Cross-adapter role sanitization (`tests/test_role_sanitization_contract.py`); (3) Grounding-enforced citations; (4) Strict `extra="forbid"` MCP tool schemas; (5) Token/step circuit breakers + DB kill switch; (6) AST `exec`/`eval` bans + hermetic `pytest -W error` gates. |
| **Engineering Ownership & Verification** | I designed the core security boundaries, fail-closed auth/RBAC contracts, FastMCP gateway, token circuit breakers, and AST/pytest gates. Where coding agents drafted deeper retrieval or context-assembly helpers, those invariants are pinned in CI (`tests/test_architectural_invariants.py` and `tests/test_role_sanitization_contract.py`) so no generated diff can silently weaken RBAC, introduce `eval`/`exec`, or break cross-adapter role sanitization. |
## 2. Architecture
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TB
    QG["quality-gate Toolkit<br/>RBAC + Audit + Guardrails"] -->|"Enforces"| Auth["Identity<br/>OAuth PKCE + HMAC"]
    QG -->|"Guards"| SDLC["Autonomous SDLC<br/>LangGraph + CrewAI"]
    Auth --> GW["MCP Gateway<br/>Fail-Closed RBAC"]
    GW --> RAG["In-DB RAG<br/>RLS + GIN + RRF"]
    RAG --> SDLC
    style QG fill:#eff6ff,stroke:#2563eb,stroke-width:1.5px
    style Auth fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style GW fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
    style RAG fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style SDLC fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```
A production-style RAG and autonomous SDLC platform with **security enforced in the database**, not just in the app.
| Layer | Implementation |
|---|---|
| **Data layer** | PostgreSQL 16 + pgvector with `FORCE ROW LEVEL SECURITY` and GIN pre-filtering on roles |
| **Identity** | Stateless OAuth 2.0 PKCE with HMAC-signed state and cookies |
| **Retrieval** | Hybrid dense + keyword search (RRF) with grounding checks (RAG Triad) |
| **Tool gateway** | FastMCP server that fails closed on permissions and pins tool manifests |
| **Agents** | LangGraph + CrewAI workflow that can self-heal code, with guardrails on every step |
- **Interview Talking Points (Problem -> Choice -> Trade-off):**
  - **In-DB RBAC & Iterative HNSW:** *Problem:* Post-filtering top-k results starves narrow roles of recall. *Choice:* Push `allowed_roles ?|` into SQL with `jsonb_ops` GIN + `hnsw.iterative_scan='relaxed_order'`. *Trade-off:* Higher scan budget (`max_scan_tuples=20000`) on narrow roles in exchange for zero recall starvation and no post-filter leakage.
  - **Context Assembly & Prefix Caching:** *Problem:* Dynamic chunk ordering breaks provider KV prompt caches and buries key facts mid-context. *Choice:* Canonical header normalization + extremity reordering (`[rank_1, rank_3, ..., rank_4, rank_2]`). *Trade-off:* Slightly stricter formatting rules in exchange for higher cache hit rates and better multi-hop recall.
  - **Multi-Agent SDLC & Incident Triage:** *Problem:* Full multi-agent loops are slow and expensive for simple issues. *Choice:* Run a deterministic triage pipeline first and escalate to a 12-step bounded loop + parallel analysts only when confidence is low. *Trade-off:* Two execution paths to maintain, but far lower latency and token spend on routine cases.
### 2.1 Identity, OAuth 2.0 PKCE & MCP Auth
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
| PKCE Term | What it is | Stays private? |
|---|---|---|
| **`code_verifier`** | Random secret the app generates | **Yes**, only sent in the back-channel token exchange |
| **`code_challenge`** | SHA-256 hash of the verifier | No, sent in the browser redirect |
| **`code`** | One-time code from the IdP | No, comes back through the browser |

- **Why it's secure:** an attacker who intercepts the `code` can't redeem it without the verifier, and they can't derive the verifier from the challenge because hashes are one-way.
- **Other safeguards:** `state` is HMAC-signed (300 s TTL); the ID token is verified with leeway of 60 s for clock skew; user claims are validated with strict schemas that reject unknown fields.
### 2.2 RAG Pipeline (In-DB RBAC & Hybrid Search)
**Retrieval Path (In-Database RBAC)**
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TB
    San["Sanitize roles"] --> GIN["GIN pre-filter<br/>(allowed_roles ?| roles)"] --> HNSW["HNSW search<br/>(iterative scan)"] --> RLS["FORCE RLS<br/>+ audit log"]
    style San fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style GIN fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style HNSW fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style RLS fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```
| Aspect | Details |
|---|---|
| **Role sanitization** | `sanitize_roles_for_query()` is the single source of truth for all backends; fails closed to an empty role list |
| **Write locks** | Retrieval runs in `read_only` mode; the connection pool resets RLS context on release |

**Ingestion and Hybrid RAG**
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TB
    Ing["Ingest<br/>dedupe + headers"] --> Ret["Dense + BM25<br/>RRF"] --> Fence["Sanitize<br/>+ secret scan"] --> Triad["Grounding<br/>check"]
    style Ing fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style Ret fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style Fence fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style Triad fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```
| Stage | Details |
|---|---|
| **Ingestion** | SHA-256 dedupe, poison & secret scan before embedding, provenance tag (`verified` or `quarantined`) |
| **Prompt injection defense** | Detects hidden Unicode, encoded payloads, and delimiter escapes; wraps untrusted chunks and query text in `<<<UNTRUSTED_DATA>>>` markers |
| **Grounding gate** | Refuses answers below the context-similarity threshold and emits a `guardrail` SSE event |
### 2.3 Autonomous SDLC & Agent Gateway
**Agent Gateway and SDLC Loop**
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TB
    MCP["Permission check<br/>+ manifest hash"] --> Gate["Rate + token limits<br/>+ code policy gate"] --> SDLC["LangGraph + CrewAI"] --> OTel["Tracing<br/>(OpenTelemetry)"]
    style MCP fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style Gate fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
    style SDLC fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
    style OTel fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
```
- **Gateway checks (in order):** origin validation → token binding → fail-closed permission check → strict input schemas → tool manifest hash → rate and token limits.
- **Agent loop:** initialize (input guard) → synthesize → audit → test → [repair / rollback], with checkpoints in PostgreSQL.
- **Human approval:** none mid-workflow (`autonomous_pr_review`); human oversight occurs only at final Pull Request review. The patch hash (`patch_sha256`) is pinned so approval can't be swapped.

**Multi-Cloud Switching:**
`RETRIEVAL_BACKEND` selects the adapter: pgvector, Azure AI Search, GCP Vertex AI, Databricks, or Microsoft Foundry (OneLake). Each backend keeps its native RBAC pre-filtering.

**Autonomous SDLC Architecture — LangGraph + CrewAI + Hermes**
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TB
    GH["GitHub<br/>webhook issue"] --> Init["initialize<br/>sanitize + recall skills"] --> Propose["propose_patches<br/>architect (inherit)"] --> Apply["apply_patches<br/>sandbox write"]
    Apply --> Audit["audit_patches<br/>auditor (pro) + AST gate"] --> Test["run_tests<br/>triager (flash) + pytest"]
    Test -->|"passed"| Hermes["synthesize_hermes_skill<br/>SKILL.md + RL trajectory"]
    Test -->|"failed"| Repair["repair_patches<br/>architect (inherit)"] --> Apply
    Audit -->|"fail"| Repair
    Audit -->|"rollback"| Rollback["rollback_patches<br/>restore snapshots"] --> END
    Hermes --> Final["finalize<br/>ApprovalCard + commit + PR"] --> END
    style GH fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style Init fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style Propose fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
    style Audit fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
    style Test fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
    style Hermes fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
    style Repair fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
    style Rollback fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
    style Final fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
```
A **stateful LangGraph state machine** orchestrates three CrewAI role agents, with Hermes skill memory for self-improvement. Each task runs on the cheapest model that can do it well.
#### Model Tier Routing
Bound in `SDLCCrewOrchestrator` (`agent/workflow.py`); tiers are published in the AgBOM (`build_agbom()`: `"model_tiers": {"architect": "inherit", "auditor": "pro", "triager": "flash"}`).
| Role | Spec | Tier | Backing Subagent | Nodes |
|---|---|---|---|---|
| **Principal SDLC Architect** | `arch-synthesizer` | `inherit` | `PayloadPatchAgent` → `gpt-4o` (`SDLC_CODING_MODEL`) | `propose_patches`, `repair_patches` |
| **Lead Security & AST Auditor** | `cross-model-judge` | `pro` | `CrossModelJudgeSubagent` → Gemini Pro | `audit_patches` |
| **Site Reliability & Pytest Triager** | `test-triager` | `flash` | `TestTriagerSubagent` → Gemini Flash | `run_tests` |

- `inherit` = primary/frontier model; `pro` = independent LLM-as-a-judge (PASS/FAIL, score 0.0–1.0, line references); `flash` = fast mechanical failure classification (`compilation_error` / `assertion_failure` / `timeout` + failing targets).
- Every task records `model_tier` in `CrewTaskOutput` → `state["crew_trace"]` (auditable per-tier routing; order `arch-synthesizer → cross-model-judge → test-triager`). Tests assert the routing.
#### LangGraph — Workflow Engine and State
- **Graph:** `LangGraphSDLCWorkflow` compiles `StateGraph(AgentState)`: `initialize → propose_patches → apply_patches → audit_patches → run_tests → [repair_patches / rollback_patches] → synthesize_hermes_skill → finalize → END`.
- **State:** event, branch, patches, violations, judge verdict, triage summary, crew trace, Hermes artifacts, approval card, token breaker.
- **Tool privilege gates:** each node calls `PolicyEngine.verify_node_tool_privilege(node, tool)` (e.g. `propose_patches` needs `llm_propose`, `apply_patches` needs `workspace_write`, `finalize` needs `git_commit`).
- **Token budget:** `TokenCircuitBreaker`, 8k per request / 50k per issue.
- **Static policy gate:** `PolicyEngine.evaluate_patch()` runs AST safety and secret scanning before tests; unsafe code is never run by pytest.
- **Checkpointing:** `PostgresSaver` checkpoints every step, enabling resume and native `interrupt()` for human-in-the-loop.
- **Parallel verify** (`SDLC_PARALLEL_VERIFY=true`): auditor and triager run concurrently, gated by a clean static analysis.
- **Control flow:** audit pass → `run_tests`; audit fail or test fail → `repair_patches` → back to `apply_patches` (max `max_attempts`, default 3); rollback → restore pre-patch snapshots → END; tests passed or attempts exhausted → `synthesize_hermes_skill`.
#### CrewAI — Role Personas
- **Roles:** `SDLCCrewOrchestrator` defines `CrewAgentSpec` objects (`name`, `role`, `goal`, `backstory`, `model_tier`) for the three roles above.
- **Task trace:** Each node calls `self.crew.record_task(spec, task_name, summary)` to emit a `CrewTaskOutput` (`agent_name`, `role`, `model_tier`, `status`, `summary`).
- **CLI status:** `hermes status` in the CLI reports each agent's tier.
#### Hermes — Self-Improvement and Memory
`HermesSkillSynthesizer` distills each resolved issue into two artifacts:
1. **SKILL.md** playbook at `.agent/skills/hermes-<issue-id>-<slug>/SKILL.md` (only if `SDLC_PERSIST_HERMES_SKILL=true`): YAML frontmatter per `agentskills.io`, includes judge score and triage summary so consumers know it was a *verified* fix.
2. **ShareGPT RL trajectory** for Atropos GRPO / vLLM: `reward = max(0.0, judge_score − repairs_used × 0.25)`, `token_efficiency_score = max(0.2, 1.0 − repairs_used × 0.2)`.
- **`initialize`:** `recall_relevant_skills()` matches issue tokens against `.agent/skills/hermes-*/SKILL.md` and primes the architect with up to 2 skills (`RECALLED HERMES SKILLS`).
- **`synthesize_hermes_skill`:** after tests pass, writes the skill (if enabled) and exports the trajectory.
- **Closed loop:** prior skills → faster correct patches → fewer repairs → higher reward → lower cost.
#### Approval and Human-in-the-Loop
- **Approval card:** `finalize` builds an `ApprovalCard` (`risk_tier`, `patch_sha256`).
- **Autonomous PR review:** The active SDLC GitHub webhook endpoint (`app/main.py`) enforces the `autonomous_pr_review` policy and never pauses for HITL approval; human oversight occurs only at final Pull Request review.

**MCP and Auth**
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TB
    Client["AI Client"] -->|"1. Discover"| Meta["/.well-known/oauth-protected-resource<br/>(RFC 9728)"]
    Meta -->|"2. Mint token"| IdP["OAuth IdP<br/>(app client ID audience)"]
    IdP -->|"3. Bearer (1 h TTL)"| GW["SDLC-Harness-Gateway<br/>(stdio or /mcp, 12 tools)"]
    style Client fill:#f1f5f9,stroke:#475569,stroke-width:1.5px
    style Meta fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style IdP fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style GW fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
```
| Component | Details |
|---|---|
| **Gateway** | `SDLC-Harness-Gateway` exposes 12 tools (`search_sdlc_context`, `propose_patch`, `run_sdlc_crew`, memory) over `stdio` (default) or HTTP (`http://127.0.0.1:8000/mcp`) |
| **Auth** | Tokens must match the app's OAuth client ID audience (`gcloud` tokens are rejected); static bearer tokens expire in 1 hour |
## 3. Security Controls and Evaluation
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TB
    subgraph S1 ["1. API &amp; Auth"]
        direction TB
        A1["OAuth 2.0 PKCE + HMAC Cookies"]
        A2["Bearer Auth + Webhook HMAC"]
        A3["Rate Limit + Secret Redaction"]
    end
    subgraph S2 ["2. MCP Gateway"]
        direction TB
        G1["Host &amp; Origin Allowlist"]
        G2["RFC 8707 Token Audience"]
        G3["SHA-256 Manifest Pin + AgBOM"]
        G4["Sampling Guard + 60 req/min"]
    end
    subgraph S3 ["3. Ingestion &amp; RAG"]
        direction TB
        R1["Poison Scan + Quarantine"]
        R2["Sanitizer + UNTRUSTED_DATA"]
        R3["RAG Triad Grounding Gate"]
    end
    subgraph S4 ["4. PostgreSQL 16"]
        direction TB
        D1["sanitize_roles_for_query()"]
        D2["GIN Role Pre-Filter + HNSW"]
        D3["FORCE RLS + Audit Log"]
    end
    subgraph S5 ["5. SDLC Agent"]
        direction TB
        L1["Identifier &amp; SSRF / AST009"]
        L2["NODE_ALLOWED_TOOLS + AST Gate"]
        L3["Token Breaker + Kill Switch"]
        L4["HMAC Checkpointer + patch_sha256"]
    end
    subgraph S6 ["6. Pre-Commit &amp; CI"]
        direction TB
        C1["agent_quality_gate"]
        C2["SHA-256 Proof Attestation"]
    end
    S1 --> S2 --> S5 --> S6
    S1 --> S3 --> S4
    style S1 fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style S2 fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
    style S3 fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style S4 fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
    style S5 fill:#fee2e2,stroke:#dc26d3,stroke-width:1.5px
    style S6 fill:#f1f5f9,stroke:#475569,stroke-width:1.5px
```
### 3.1 Threat Model and Controls
| Threat | Description | Control | Where it lives |
|---|---|---|---|
| 1. Unauthorized data access | Cross-tenant or unprivileged role reads | `FORCE RLS` + role GIN filter | Database |
| 2. *Recall starvation | Vector search returning zero authorized hits | Iterative HNSW scan with bounded memory | Database |
| 3. *Corpus poisoning | Malicious or secret-bearing documents ingested | Ingestion scanner + provenance tiers | Ingestion |
| 4. *Prompt injection | Embedded instructions hijacking the LLM | Sanitizer + untrusted-data fencing | RAG context |
| 5. *Secret leakage | API keys or credentials exposed in responses/logs | Secret redaction on all outputs + audit log | API, MCP, streaming |
| 6. *Hallucination | Unsupported claims not grounded in retrieved context | Grounding gate (RAG Triad) | Response |
| 7. *Confused deputy | Replaying a token meant for another service | Token audience binding (RFC 8707) | MCP gateway |
| 8. *DNS rebinding / session abuse | Forged origins or hijacked sessions | Host and origin allowlist, bounded sessions | MCP gateway |
| 9. *Tool poisoning | Tampered or swapped MCP tool schemas | SHA-256 manifest pinning, AgBOM inventory | MCP gateway |
| 10. *Unsafe generated code | Agent-written code executing arbitrary commands | AST policy (blocks `eval`, `exec`, `shell=True`, unsafe deserialization) | Agent + CI |
| 11. *Checkpoint injection | Forged or tampered LangGraph state checkpoints | Strict serializer allowlist + HMAC | Agent state |
| 12. *Runaway agents | Infinite loops or unbounded token/API spend | Rate limit, token breaker, recursion limit, stagnation breaker | Agent loop |
| 13. *Identifier traversal & namespace bypass (`CVE-2026-118667`, `CVE-2026-48776`, `CVE-2026-118668`) | Path traversal or cross-tenant store namespace access | `PolicyEngine.validate_safe_identifier()`, server-derived store namespaces, `langgraph-sdk>=0.3.15` | API, MCP, LangGraph |
| 14. Loopback webhook & unauthenticated runtime bypass (`CVE-2026-55235`, `CVE-2026-143808`) | Unauthenticated access to internal webhook/MCP routes | Auth enforcement on internal webhook routes (`langgraph-api>=0.10.0`), zero unauthenticated MCP exposure | API, MCP, Agent runtime |
| 15. *Task cache & object-revival flaws (`CVE-2026-14742`, `CVE-2026-44843`) | Cache collisions or unsafe object deserialization | Strong task-cache hashing (`langgraph>=1.2.24`) + constructor-kwarg allowlists (`langchain-core`) | Agent state |
| 16. *SSRF & MCP sampling injection (`CVE-2026-88713`, `ASI01`, `ASI02`) | Internal network probing or injected sampling prompts | `verify_safe_url_and_traversal()`, `AST009`, `guard_mcp_sampling_request()` | Agent + MCP gateway |
| 17. *Node privilege & inter-agent drift (`ASI03`, `ASI07`, `NIST CAISI AASI`) | Graph nodes calling unauthorized tools or delegating | `verify_node_tool_privilege()` (`NODE_ALLOWED_TOOLS`), `allow_subagent_delegation: false` (`policy://agbom`) | Agent loop |
| 18. *HITL TOCTOU & trust exploitation (`ASI09`, `EU AI Act Art. 14`) | Swapping a patch after human approval | `ApprovalCard.patch_sha256` pinning + post-resume re-audit on high-risk targets | Agent loop |
| 19. *EU AI Act & ISO 42001 / EN 18286 (`Art. 50`, `Art. 12`, `EN 18286:2026`) | Missing AI disclosure, audit trail, or QMS compliance | Art. 50 AI-interaction disclosure + synthetic output marking, >=6 mo tamper-evident `rag_access_audit_log`, ISO/IEC 42001 + `EN 18286:2026` QMS artifacts | UI, API, Database |

### 3.2 Authentication by Entry Point (UI, API, MCP, Webhooks)
Each entry point enforces its own tailored authentication rather than relying on a single perimeter check:

| Entry Point | Auth Mechanism | Key Safeguards |
|---|---|---|
| **UI (`streamlit_app.py`)** | OAuth 2.0 PKCE + HMAC-signed session cookies | `300 s` state TTL, `15 min` idle / `12 h` max session |
| **REST API (`app/main.py`)** | Bearer ID token (`get_current_user`) | JWKS RS256 signature + `aud` matching `GOOGLE_CLIENT_ID` |
| **MCP Gateway (`/mcp`)** | Bearer token in header or `auth_token` argument | RFC 8707 `aud`/`resource` binding, Host/Origin allowlist, `TOOL_ACL` |
| **Webhooks & Health** | Public health/metrics; HMAC-SHA256 on webhooks | Rejects unsigned or tampered GitHub/incident webhook payloads |
### 3.3 Model Evaluation, Scoring & Reporting
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TB
    subgraph RAG ["RAG Workflow (3.4)"]
        direction TB
        R1["Retrieve + RRF &amp; Rerank (3.8)"] --> R2["Generate Answer"]
        R2 --> R3["RAGTriadEvaluator (3.4)"]
        R3 --> R4["enforce_grounding_gate (3.4)"]
        R4 --> R5["OTel + rag_access_audit (3.4)"]
    end
    subgraph SDLC ["SDLC Workflow (3.9-3.10)"]
        direction TB
        S1["propose_patches"] --> S2["audit_patches: JudgeVerdict (3.9)"]
        S2 --> S3["run_tests: TriageSummary (3.9)"]
        S3 --> S4["synthesize_hermes: RL Reward (3.9)"]
        S4 --> S5["QualityControlPipeline (3.10)"]
        S2 -->|"fail"| S6["repair_patches / rollback_patches"]
        S6 --> S1
    end
    subgraph INC ["Incident Agent (3.8)"]
        direction TB
        I1["On-Demand: ReplayEvaluator (30 cases)"]
    end
    style RAG fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style SDLC fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
    style INC fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
```
> Embedded across all three workflows: **RAG** (`3.4`), **SDLC** (`3.9–3.10`), and **Incident Agent** (`3.8`).

| Evaluator | Section | Sample Output / Result | Where Stored | Source / Test |
|---|---|---|---|---|
| **RAG Triad** | 3.4 | `RAGTriadScore(status='PASS', composite_score=0.88, context_relevance=0.92, faithfulness=0.90, answer_relevance=0.82)` | Ring buffer (cap `1000`), OTel spans (`rag.triad.*`), `rag_access_audit` | `app/rag/evaluator.py`; `tests/test_deep_eval.py` |
| **Repo Maturity** | 3.7 | `0–100` score, level `L1–L5` (`L3` = production-grade floor), 8-pillar breakdown | In-memory only (on-demand) | `agent/workflow.py` (`AutonomyMaturityEvaluator`); `tests/test_agent.py -k autonomy_maturity` |
| **QC Reporting** | 3.7 | `QUALITY_GATE_PASSED (audit_id=qc-..., files=..., warnings=0)` + `.pytest_cache/quality_proof.json` | Stdout by default; JSON at `--prove <PATH>` | `agent/quality_control.py` (`QualityControlPipeline`); `scripts/agent_quality_gate --prove` |
| **Incident Replay** | 3.8 | `Scoreboard` across `30` cases (`10 × 3 × 3`): tool, args, root cause, trajectory pass rates + failure taxonomy | In-memory `Scoreboard` (on-demand) | `incident_agent/eval.py` (`ReplayEvaluator`); `tests/test_incident_investigator.py -k replay` |
| **JudgeVerdict (LLM-as-judge)** | 3.6 | `JudgeVerdict(verdict, passed, score 0.0–1.0, line_references, findings)` | `state["crew_trace"]` per `CrewTaskOutput` | `agent/workflow.py` (`CrossModelJudgeSubagent` → Gemini Pro) |
| **TriageSummary** | 3.6 | `TriageSummary(failure_category, failing_targets, concise_summary)` | `state["crew_trace"]` per `CrewTaskOutput` | `agent/workflow.py` (`TestTriagerSubagent` → Gemini Flash) |

| Value | How Evaluation Results Are Used |
|---|---|
| **Stop hallucinations (RAG)** | `RAGTriadEvaluator` + `enforce_grounding_gate()` block ungrounded answers (`SAFE_REFUSAL_TEXT`) before delivery |
| **Self-healing code (SDLC)** | `JudgeVerdict` + `TriageSummary` feed line-level errors back into `repair_patches`; `QualityControlPipeline` blocks unsafe commits |
| **Lower cost (Hermes RL)** | `judge_score` and `repairs_used` compute RL reward and distill verified fixes into `SKILL.md` playbooks, cutting future repair loops |
| **Audit & regression safety** | `rag_access_audit` + OTel spans provide traceability; `--prove` emits SHA-256 CI receipts; `ReplayEvaluator` catches regressions |
### 3.4 RAG Triad, Grounding Gate & Reporting — `app/rag/evaluator.py`, `app/main.py`, `app/observability.py`
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TB
    In["Query + Chunks + Answer"] --> Triad["RAGTriadEvaluator<br/>CR (1.0x) + Faith (1.5x) + AR (1.0x)"]
    Triad --> Gate{"enforce_grounding_gate()<br/>comp &gt;= 0.70 &amp; faith &gt;= 0.70?"}
    Gate -->|"PASS"| Out["Deliver Answer"]
    Gate -->|"FAIL + strict"| Ref["SAFE_REFUSAL_TEXT<br/>+ guardrail SSE"]
    Out --> Log["Ring Buffer (1000)<br/>OTel + rag_access_audit"]
    Ref --> Log
    style In fill:#f1f5f9,stroke:#475569,stroke-width:1.5px
    style Triad fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style Gate fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style Out fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
    style Ref fill:#fee2e2,stroke:#dc26d3,stroke-width:1.5px
    style Log fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
```
- **Metrics:** `Context Relevance` (`0.70 × term_coverage + 0.30 × avg_sim`), `Faithfulness` (`0.40 × citation_validity + 0.60 × sentence_support`), `Answer Relevance` (`0.80 × term_overlap + 0.20 × length_penalty`).
- **Thresholds:** PASS ≥ 0.70 (composite and faithfulness); WARNING ≥ 0.45; else FAIL. `RAG_STRICT_GROUNDING_GATE=true` refuses FAILs or sub-floor similarity (`RAG_MIN_CONTEXT_SIMILARITY`).
- **Reporting:** `get_metrics_summary()` aggregates pass rates; `rag_access_audit` logs caller, roles, query hash, doc IDs, chunk indices, and `triad_status`.
### 3.5 Retrieval and Rerank Scoring
RRF in `app/db/manager.py` fuses dense and sparse ranks into `rrf_score`. `rerank_candidates` (`libs/utilities.py`) uses a cross-encoder `rerank_score`, or the deterministic fallback `base_sim × 0.5 + term_overlap × 0.35 + rrf × 0.15`; this feeds citation `similarity_score`.
### 3.6 Agent Diff Evaluation and RL Reward — `agent/workflow.py`
- **Judge** (Gemini Pro, `JudgeVerdict`): `verdict`, `passed`, `score`, `line_references`, `findings`. Runs `PolicyEngine.evaluate_patch` (AST, secrets, scope) and forbidden-token scans (`eval(`, `exec(`, `__import__(`, secret patterns). `score = round(max(0.0, 1.0 − penalty), 2)`, 0.5 per violation. Runs in `audit_patches`, gating pass / repair / rollback.
- **Triage** (Gemini Flash, `TriageSummary`): `failure_category` (none / compilation_error / assertion_failure / timeout), `failing_targets`, `concise_summary`; runs in `run_tests`.
- **Trajectory** (`HermesTrajectoryRecord`, ShareGPT): `judge_score`, `repairs_used`, `reward = round(max(0.0, judge_score − repairs_used × 0.25), 3)`, `token_efficiency_score = round(max(0.2, 1.0 − repairs_used × 0.2), 2)`.
### 3.7 Repo Maturity and QC Reporting — `agent/workflow.py`, `agent/quality_control.py`
| Component | Plain-English Purpose | Details |
|---|---|---|
| **Repo Maturity** (`AutonomyMaturityEvaluator.evaluate_repository()`) | *"Is this repo ready for an AI agent to work on?"* (on-demand home-inspection checklist) | Grades 8 pillars (style, build, testing, docs, dev env, code quality, observability, security) → `0–100` → levels `L1–L5` (`L3` = production-grade floor) |
| **QC Reporting** (`QualityControlPipeline.evaluate_files()` + `--prove`) | *"Did this specific code change pass all safety checks?"* (pass/fail receipt per commit/CI run) | Emits `QualityControlReport` (`passed`, `risk_tier`, `audit_id`, `findings`, `blocking_count`, `warning_count`, `checked_files`); `--prove` writes `QualityProofAttestation` (`diff_sha256`, `timestamp_utc`) |
### 3.8 Incident Agent Replay Evaluation — `incident_agent/eval.py`
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TB
    Seed["10 Seeded Incidents<br/>x 3 permutations x 3 runs"] --> Eval["ReplayEvaluator.run_suite()<br/>Tools + Args + Root Cause + Steps"] --> Board["Scoreboard<br/>Pass rates + failure taxonomy"]
    style Seed fill:#f1f5f9,stroke:#475569,stroke-width:1.5px
    style Eval fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style Board fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
```
- **SQLite `solved_incidents` store (`incident_agent/memory.py`):** Uses SQLite (`data/incident_memory.db` or `INCIDENT_MEMORY_DB`) instead of PostgreSQL for two reasons:
  - **Offline, zero-dependency operation:** `IncidentMemory` implements deterministic retrieval (service match + token overlap) so the incident investigator agent works offline without requiring a running PostgreSQL server or embedding model.
  - **Hermetic testing:** Keeps `incident_agent` unit and replay tests fast and self-contained.

| Aspect | Details |
|---|---|
| **Purpose** | Benchmarks and regression-tests the incident investigation agent across 10 seeded incidents × 3 permutations × 3 runs (30 cases) on tool selection, argument validity, root-cause accuracy, and trajectory step cap, outputting a `Scoreboard` with pass rates and failure taxonomy |
| **Test coverage** (`tests/test_incident_investigator.py`) | Fixed triage/routing, reason-act loop (step cap, error handling, truncation), 6 read-only MCP tools + RBAC/rate-limit dispatch, SQLite similarity memory, 3-analyst orchestrator synthesis, 30-case replay suite (`-k replay`), guardrails (token/time budgets, `tool_output` fencing), and webhook HMAC verification |
| **Run on demand** | Not part of the pre-commit/CI quality gate; see [Section 5](#5-verification-and-test-suite) |
## 4. Pre-Commit and CI Quality Gate
- **Reusable Governance Toolkit (`quality-gate`):** Core **access-control enforcement** (`RolePolicy`, `AccessDecision`), **auditability** (`AuditLogger`, `AuditEvent`), and **agentic guardrails** (`SlidingWindowRateLimiter`, `TokenCircuitBreaker`, `StaticPolicyScanner`) are extracted into the standalone [`quality-gate`](https://github.com/Kenono2000/quality-gate) repository for multi-repo reuse. This repo consumes `SlidingWindowRateLimiter` from `quality_gate` in [`agent/guardrails.py`](agent/guardrails.py).
- **Setup in a new repo:** See [`quality-gate`](https://github.com/Kenono2000/quality-gate) to install, then import `from quality_gate import RolePolicy, AuditLogger, SlidingWindowRateLimiter, TokenCircuitBreaker, StaticPolicyScanner`.
### 4.1 Overview
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TB
    P["Load .quality-gate.yaml<br/>(--policy)"] --> A["Collect files / git diff<br/>(--staged / --commit)"]
    A --> B["ScopeGuard<br/>(SCP001-SCP004)"] --> C["AST &amp; Secret Gates<br/>(AST001-AST010)"]
    C --> D["RuffStandardsGate<br/>(RUFF-* + Markdown/Mermaid)"] --> E["Report"]
    E --> F["Text / JSON"]
    E --> G["Proof file (--prove)"]
    style P fill:#f1f5f9,stroke:#475569,stroke-width:1.5px
    style A fill:#f1f5f9,stroke:#475569,stroke-width:1.5px
    style B fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style C fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
    style D fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style E fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
```
A pip-installable, multi-language **pre-commit and CI quality gate** that blocks risky code (secrets, unsafe calls, lint errors) and produces a verifiable proof the check passed.
- **Languages:** Python, JS/TS, Dart, plus language-agnostic secret checks
- **Integration:** pre-commit hook, reusable GitHub Actions workflow, or CLI
- **Output:** text, JSON, SARIF 2.1.0 (GitHub Code Scanning), attestation file
- **Consumers:** `enterprise-rag-pgvector-rbac`, `poc`, `abyssium-studio`
- **Diff-only mode (CI):** only changed lines are checked, so legacy debt doesn't block new work.
### 4.2 Rules
All rules are **Blocking**:
| Rule | What it blocks |
|---|---|
| `GIT-001` | Merge-conflict markers |
| `SEC-001` – `SEC-006` | AWS access/secret keys, GitHub tokens, PEM private keys, hardcoded API keys, DB URLs with credentials |
| `SCOPE-001` | File outside allowed prefixes |
| `PY-SYNTAX` | Python syntax errors |
| `AST001` – `AST010` | Custom rules (`agent/quality_control.py`, modeled after Bandit / Ruff `S`) mapped to **CWE** (CWE-78 `shell=True`, CWE-94/95 `eval`/`exec`, CWE-502 `pickle`, CWE-918 SSRF), **OWASP Top 10 & Agentic AI (`ASI01`–`ASI10`)**, and **SARIF 2.1.0** |
| `RUFF-*` | Fast Python linter/formatter (Rust) enforcing style (`E`/`W`), bugs (`F`/`B`), imports (`I`), and Bandit security (`S`) |
| `JS-001` | Unsafe `eval()` in JS/TS |
| `DART-ANALYZE` | `dart analyze` errors |
| **Suppression** | `# quality-gate:allow` (or `# gitleaks:allow`) on the same line for false positives |

- **Rule implementation:** `AST001`–`AST010` and `SCP001`–`SCP004` are pure-Python rules in `agent/quality_control.py` (toggled via `.quality-gate.yaml`) so the SDLC agent can block unsafe patches in-memory with zero external binary dependencies; `RUFF-*` delegates to `ruff`. Open-source alternatives (Ruff `S`/Bandit, Gitleaks, Semgrep) can replace or complement these if external binaries are available.
- **Ruff usage:** Invoked as a subprocess (`python -m ruff check --select E,W,F,I,B,S` and `ruff format --check`) by `RuffStandardsGate` (`agent/quality_control.py`), configured via `pyproject.toml`/`ruff.toml`, and run in pre-commit/CI.
- **ScopeGuard (`SCP001`–`SCP004`):** `SCP001` blocks `..` path traversal; `SCP002` blocks `forbidden_prefixes` (`.git/`, `.env`, `secrets/`, `.github/workflows/`); `SCP003` enforces `allowed_prefixes` when non-empty; `SCP004` flags files exceeding `max_lines_per_file` (default `800`).
## 5. Verification and Test Suite
Run these commands to verify controls live using `uv run` (Windows PowerShell users: use `uv run` instead of trying to activate `.venv\Scripts\Activate.ps1`):

| # | Topic / Sub-topic | Category | Description | Command | Pass Condition |
|---|---|---|---|---|---|
| 1 | **3. Security Controls → 3.3 Model Evaluation** | **Safeguard Tests** | 2026 AI agent security guardrails: CVE-2026-32871 SSRF, CVE-2026-59950/59951 session/host guards, CVE-2026-118667 identifier traversal, RFC 8707 token binding, ASI01–ASI10 agentic AI threats | `uv run python -m pytest -v --tb=long --durations=10 tests/test_agent.py` | All pass; traversal rejected, hosts/sessions enforced, `patch_sha256` pinned, tamper detected |
| 2 | **4. Pre-Commit & CI → 4.2 Rules** | **Quality Gate CLI** | Pre-commit/CI quality control: Ruff `E,W,F,I,B,S`, AST policy (AST001–AST010), scope guard (SCP001–SCP004), secret scanning, Markdown/Mermaid fence validation | `uv run python -m scripts.agent_quality_gate --staged --prove .pytest_cache/quality_proof.json --json` | Exit `0`, `blocking_count == 0`, attestation JSON written |
| 3 | **3. Security Controls → 3.6 Agent Diff Evaluation** | **Dependency Floors** | Verify pinned dependency versions for langgraph, langchain, mcp, fastmcp meet minimum required versions | `uv pip list \| Select-String "langgraph\|langchain\|mcp\|fastmcp"` | `langgraph>=1.2.24`, `langgraph-sdk>=0.3.15`, `langgraph-api>=0.10.0`, patched `mcp` |
| 4 | **3. Security Controls → 3.8 Incident Agent Replay** | **Incident Agent Replay** | 30-case incident investigation replay suite: fixed triage pipeline, ReAct loop, multi-agent orchestrator, guardrails, webhook handling | `uv run python -m pytest -v --tb=long --durations=10 tests/test_incident_investigator.py -k replay` | 30-case suite passes; wrong root cause graded as failure |
| 5 | **3. Security Controls → 3.4 RAG Triad Scoring** | **RAG Triad Scoring** | RAG Triad evaluation: Context Relevance, Faithfulness (hallucination detection), Answer Relevance; graceful refusal on unanswerable queries | `uv run python -m pytest -v --tb=long --durations=10 tests/test_deep_eval.py` | Grounded answer PASSes, hallucinated FAILs, `"I don't know"` with no context is faithful |
| 6 | **3. Security Controls → 3.7 Repo Maturity** | **Repo Maturity Score** | Autonomy Maturity Model (Factory.ai 8 pillars): L1–L5 readiness assessment for autonomous SDLC capability | `uv run python -m pytest -v --tb=long --durations=10 tests/test_agent.py -k autonomy_maturity -s; uv run python -c "from agent.workflow import AutonomyMaturityEvaluator; from pathlib import Path; r = AutonomyMaturityEvaluator.evaluate_repository(Path.cwd()); print(f'{r.maturity_level} - {r.maturity_name} - Score: {r.total_score}/100 - Agent Ready: {r.is_agent_ready}')"` | Returns `0–100` readiness report (`L1–L5`) with detailed score |
| 7 | **3. Security Controls → 3.6 Agent Diff Evaluation** | **2026 CVE Floor & Loader Audit** | Verify patched floors for `CVE-2026-34070` (`langchain-core>=1.2.22`), `CVE-2026-32871`/`CVE-2026-27124` (`fastmcp>=3.2.0`; note `requirements-gateway.txt` still caps `fastmcp<3`), `CVE-2026-55236` (`langgraph-api>=0.10.0`), and absence of legacy `load_prompt` / `load_prompt_from_config` calls | `uv pip list \| Select-String "langchain-core\|fastmcp\|langgraph-api"; Get-ChildItem -Path agent,app -Recurse -Filter *.py \| Select-String -Pattern "load_prompt(_from_config)?\("` | `langchain-core>=1.2.22`, `fastmcp>=3.2.0`, `langgraph-api>=0.10.0`; zero legacy prompt-loader hits |
| 8 | **3. Security Controls → 3.6 Agent Diff Evaluation** | **EU AI Act Omnibus & AgBOM** | Verify `Reg. (EU) 2026/1744` Dec 2, 2026 `Art. 50(2)` synthetic-output marking & `Art. 5` prohibitions alignment, `EN 18286:2026` / `ISO/IEC 42001` standards in `policy://agbom`, and `allow_subagent_delegation: false` | `uv run python -c "from agent.workflow import build_agbom; import json; a=build_agbom(); print(json.dumps(a, indent=2))"; Select-String -Path agent\*.py -Pattern "allow_subagent_delegation"` | `agbom_sha256` (64 hex), `NIST-AASI-2026`, `EU-AI-ACT-EN-18286:2026`, `ISO/IEC-42001` present; delegation disabled |
| 9 | **3. Security Controls → 3.6 Agent Diff Evaluation** | **Agent Identity & AOF Burst Defense** | Verify NIST CAISI AASI / NCCoE non-shared principal isolation and CISA/FBI AOF (ARTEX/Cairn/PentAGI) burst/session-exhaustion limits | `uv run python -m pytest -v --tb=short tests/test_agent.py -k "session_guard or dns_rebinding"` | Malformed/untrusted `Host` blocked; session cap returns `429`; `DELETE` & TTL eviction free slots |

## 6. Interview Q and A
- **Q1: Why enforce RBAC in PostgreSQL (`FORCE RLS` + `allowed_roles ?|`) instead of filtering retrieved chunks in Python?**
  Post-filtering top-k results in the application layer leaks restricted documents into the candidate pool and starves narrow roles of recall. Pushing `allowed_roles ?| $2::text[]` into SQL with `jsonb_ops` GIN and `hnsw.iterative_scan='relaxed_order'` guarantees zero post-filter leakage and preserves recall.
- **Q2: Why use `halfvec(1536)` with Matryoshka embeddings instead of full 3072-dim `float32` vectors?**
  Cutting 3072 to 1536 dims saves 50% RAM, and `halfvec` 16-bit storage saves another 50% (75% total RAM reduction) while keeping >98% recall. NaN/Inf values are scrubbed to `0.0` before write so index builds never fail.
- **Q3: How does Hybrid RRF improve over pure dense vector search?**
  Dense embeddings miss exact identifiers (error codes, CVE IDs, symbol names), while BM25/keyword search misses semantic paraphrases. Reciprocal Rank Fusion (RRF) merges both ranked lists without requiring score normalization, and optional cross-encoder reranking refines the top candidates.
- **Q4: Why normalize canonical headers and reorder chunks to the extremities (`[rank_1, rank_3, ..., rank_4, rank_2]`)?**
  Canonical header normalization stabilizes the prompt prefix for higher provider KV cache hit rates, while extremity reordering mitigates the "lost in the middle" effect by placing the highest-ranked chunks at the start and end of the context window.
- **Q5: How do you secure the FastMCP tool gateway against prompt injection and unauthorized tool calls?**
  Every tool contract uses strict Pydantic `extra="forbid"` schemas, defaults to read-only access, pins tool manifests, validates origins, and enforces fail-closed per-tool OAuth/RBAC checks (`app/mcp/gateway.py::check_tool_permission`) before execution.
- **Q6: How do you prevent runaway agent loops and unbounded LLM spend?**
  The gateway enforces a 60 req/min sliding-window rate limit, token circuit breakers (8K per request / 50K per issue) with a DB kill switch (`token_managed_limits.is_blocked`), and a 12-step recursion cap with stagnation detection in the incident loop.
- **Q7: How do you govern AI-generated code and coding-agent contributions?**
  Generated patches are treated as untrusted: they must pass AST static analysis (`exec`/`eval` bans), secret and quality gates (`quality-gate`), hermetic `pytest -W error` runs—including `tests/test_architectural_invariants.py` and `tests/test_role_sanitization_contract.py`—and human-in-the-loop (HITL) approval before merge.