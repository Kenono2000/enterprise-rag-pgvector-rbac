# Enterprise Zero-Trust RAG and Autonomous SDLC
- **Purpose:** Reference architecture & interview study guide for an enterprise **Zero-Trust RAG + Autonomous SDLC** platform (access-control enforcement, auditability, and agentic guardrails). Verify live test counts with `pytest`.
- **Contents:** [1. Overview and Design Decisions](#1-overview-and-design-decisions) · [2. Architecture and MCP Auth](#2-architecture-and-mcp-auth) · [3. Security Controls and Evaluation](#3-security-controls-and-evaluation) · [4. Pre-Commit and CI Quality Gate](#4-pre-commit-and-ci-quality-gate)
## 1. Overview and Design Decisions
### Key Numbers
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

### Design Decisions
| Decision | Why we chose it | Trade-off handled |
|---|---|---|
| **PG16 `FORCE RLS` + GIN `jsonb_ops`** | Access control lives in the database, so no app bug can bypass it | Pre-filter on roles before vector search avoids leaking data and wasted scans |
| **`halfvec(1536)` + Matryoshka dims** | 75% RAM reduction, and HNSW supports up to 4,000 dims | NaN/Inf values are scrubbed to 0.0 before write |
| **Stateless HMAC PKCE + cookie** | No Redis needed; works across multiple workers and load balancers | Short TTLs bound the attack window |
| **Hybrid RRF + RAG Triad** | Dense (semantic) + sparse (keyword) search, then a grounding check | Ungrounded answers are refused, not guessed |
| **FastMCP gateway** | Standard tool interface for AI clients | Origin checks, manifest hashing, and per-tool permission checks |
| **LangGraph + CrewAI** | Repeatable, checkpointed agent loops | Recursion limit and stagnation breaker stop runaway agents |

### 3.1 Model Roles
| Role | Model | Used for |
|---|---|---|
| **RAG generation** | `gpt-4o-mini` | Answers, UI, token accounting |
| **SDLC coding** | `gpt-4o` | Patch generation |
| **Embeddings** | `text-embedding-3-small` | 1536-dim vectors |
| **Reranking** | Cross-encoder (optional) | Reorders retrieved chunks; falls back to RRF |
| **Independent judge** | Gemini Pro | Verifies agent diffs (LLM-as-a-judge) |
| **Local** | Ollama | Local model execution |

## 2. Architecture and MCP Auth
A production-style RAG and autonomous SDLC platform with **security enforced in the database**, not just in the app.
| Layer | Implementation |
|---|---|
| **Data layer** | PostgreSQL 16 + pgvector with `FORCE ROW LEVEL SECURITY` and GIN pre-filtering on roles |
| **Identity** | Stateless OAuth 2.0 PKCE with HMAC-signed state and cookies |
| **Retrieval** | Hybrid dense + keyword search (RRF) with grounding checks (RAG Triad) |
| **Tool gateway** | FastMCP server that fails closed on permissions and pins tool manifests |
| **Agents** | LangGraph + CrewAI workflow that can self-heal code, with guardrails on every step |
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
### 4.1 Retrieval Path (In-Database RBAC)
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
| **Why GIN before HNSW** | Filtering roles first avoids *recall starvation* (vector search returning zero results because candidates are filtered out afterward) |
| **Write locks** | Retrieval runs in `read_only` mode; the connection pool resets RLS context on release |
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
| PKCE Term | What it is | Stays private? |
|---|---|---|
| **`code_verifier`** | Random secret the app generates | **Yes**, only sent in the back-channel token exchange |
| **`code_challenge`** | SHA-256 hash of the verifier | No, sent in the browser redirect |
| **`code`** | One-time code from the IdP | No, comes back through the browser |

**Why it's secure:** an attacker who intercepts the `code` can't redeem it without the verifier, and they can't derive the verifier from the challenge because hashes are one-way.
**Other safeguards:** `state` is HMAC-signed (300 s TTL); the ID token is verified with leeway of 60 s for clock skew; user claims are validated with strict schemas that reject unknown fields.
### 4.3 Ingestion and Hybrid RAG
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
### 4.4 Agent Gateway and SDLC Loop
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
- **Agent loop:** initialize (input guard) → synthesize → audit → test → repair, with checkpoints in PostgreSQL.
- **Human approval:** irreversible actions (merges, schema changes) require explicit confirmation; the patch hash is pinned so approval can't be swapped.
### 4.5 Multi-Cloud Switching
`RETRIEVAL_BACKEND` selects the adapter: pgvector, Azure AI Search, GCP Vertex AI, Databricks, or Microsoft Foundry (OneLake). Each backend keeps its native RBAC pre-filtering.
### 4.6 Autonomous SDLC Architecture — LangGraph + CrewAI + Hermes
A **stateful LangGraph state machine** orchestrates three CrewAI role agents, with Hermes skill memory for self-improvement. Each task runs on the cheapest model that can do it well.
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
#### Model Tier Routing
Bound in `SDLCCrewOrchestrator` (`agent/workflow.py`); tiers are published in the AgBOM (`build_agbom()`: `"model_tiers": {"architect": "inherit", "auditor": "pro", "triager": "flash"}`).
- **Principal SDLC Architect** — *Spec name:* `arch-synthesizer`; *Tier:* `inherit`; *Backing subagent:* `PayloadPatchAgent` → `gpt-4o` (`SDLC_CODING_MODEL`); *Nodes:* `propose_patches`, `repair_patches`
- **Lead Security and AST Auditor** — *Spec name:* `cross-model-judge`; *Tier:* `pro`; *Backing subagent:* `CrossModelJudgeSubagent` → Gemini Pro; *Nodes:* `audit_patches`
- **Site Reliability and Pytest Triager** — *Spec name:* `test-triager`; *Tier:* `flash`; *Backing subagent:* `TestTriagerSubagent` → Gemini Flash; *Nodes:* `run_tests`
- `inherit` = the primary/frontier model; `pro` = independent LLM-as-a-judge (PASS/FAIL, score 0.0–1.0, line references); `flash` = fast mechanical failure classification (compilation_error / assertion_failure / timeout + failing targets).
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
### MCP and Auth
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
| Identifier traversal & namespace bypass (`CVE-2026-118667`, `CVE-2026-48776`, `CVE-2026-118668`) | `PolicyEngine.validate_safe_identifier()`, server-derived store namespaces, `langgraph-sdk>=0.3.15` | API, MCP, LangGraph |
| Loopback webhook & unauthenticated runtime bypass (`CVE-2026-55235`, `CVE-2026-143808`) | Auth enforcement on internal webhook routes (`langgraph-api>=0.10.0`), zero unauthenticated MCP exposure | API, MCP, Agent runtime |
| Task cache & object-revival flaws (`CVE-2026-14742`, `CVE-2026-44843`) | Strong task-cache hashing (`langgraph>=1.2.24`) + constructor-kwarg allowlists (`langchain-core`) | Agent state |
| SSRF & MCP sampling injection (`CVE-2026-88713`, `ASI01`, `ASI02`) | `verify_safe_url_and_traversal()`, `AST009`, `guard_mcp_sampling_request()` | Agent + MCP gateway |
| Node privilege & inter-agent drift (`ASI03`, `ASI07`, `NIST CAISI AASI`) | `verify_node_tool_privilege()` (`NODE_ALLOWED_TOOLS`), `allow_subagent_delegation: false` (`policy://agbom`) | Agent loop |
| HITL TOCTOU & trust exploitation (`ASI09`, `EU AI Act Art. 14`) | `ApprovalCard.patch_sha256` pinning + post-resume re-audit on high-risk targets | Agent loop |
| EU AI Act & ISO 42001 / EN 18286 (`Art. 50`, `Art. 12`, `EN 18286:2026`) | Art. 50 AI-interaction disclosure + synthetic output marking, >=6 mo tamper-evident `rag_access_audit_log`, ISO/IEC 42001 + `EN 18286:2026` QMS artifacts | UI, API, Database |

### 6.1 Pre-Commit and CI Gate
Run locally before committing:
```powershell
.venv\Scripts\python.exe -m scripts.agent_quality_gate --staged --prove .pytest_cache/quality_proof.json
```
Exits `0` only when there are zero blocking findings. Checks: scope (protected paths), secrets, unsafe AST calls, and Ruff (`E,W,F,I,B,S`).
### 6.2 Per-Surface Auth
| Surface | Auth mechanism |
|---|---|
| **REST API** (queries, documents, memory, tokens) | Bearer token (`get_current_user`) |
| **Health checks, metrics, GitHub webhook** | Public, but webhook requires HMAC signature |
| **MCP gateway (`/mcp`)** | Bearer token in header or `auth_token` argument |
### 6.3 Agentic Governance and 2026 CVE Hardening
- **Dependency & CVE Floors (OWASP ASI04/ASI05):** Maintain `langgraph>=1.2.24` (`CVE-2026-14742` weak `_freeze` task-cache key; `CVE-2026-28277` checkpointer deserialization), `langgraph-api>=0.10.0` (`CVE-2026-55235` loopback webhook auth bypass; `CVE-2026-118668` cross-user store namespace isolation), `langgraph-sdk>=0.3.15` (`CVE-2026-48776` / `CVE-2026-118667` identifier path traversal), `langchain-core` patched for constructor revival (`CVE-2026-44843`), and `mcp` patched for WebSocket/session DoS (`CVE-2026-59950`, `CVE-2026-59951`, Go SDK `CVE-2026-34742` `>=1.4.0`).
- **Machine-Speed Exposure & Least Privilege (AWS MadPot Dec 2026 / OWASP ASI02, ASI03, ASI07 / NIST CAISI AASI & IR 8596):** Never expose unauthenticated MCP or agent endpoints (`CVE-2026-143808`; AWS MadPot Dec 2026 observed an 800% surge in AI exploit probes and autonomous intrusions against decoy MCP servers in 12.7 min). Enforce `PolicyEngine.verify_safe_url_and_traversal()` + `AST009` (`CVE-2026-88713` internal-host SSRF), `guard_mcp_sampling_request()`, per-node tool allowlists (`NODE_ALLOWED_TOOLS`), `allow_subagent_delegation: false` in `policy://agbom`, and NIST AI RMF `Manage 2.4`/`Manage 4.1` kill switches (`TokenCircuitBreaker.set_blocked()`).
- **EU AI Act (Dec 2, 2026) & ISO/IEC 42001 + EN 18286:2026:** Enforce **Art. 50** AI-interaction disclosures (active Aug 2026) and machine-readable synthetic-content marking (`Art. 50(2)` transition ended Dec 2, 2026), retain **Art. 12** append-only action/policy-verdict records in `rag_access_audit_log` (>=6 months), require true in-loop **Art. 14** pause gates (`ApprovalCard.patch_sha256` + post-resume re-audit, mitigating **ASI09**), and layer **EN 18286:2026** (Implementing Decision (EU) 2026/2274, Oct 14, 2026) QMS artifacts atop **ISO/IEC 42001** ahead of the Dec 2, 2027 Annex III deadline.
### 6.4 30-Second Security Summary
| Control area | What the project does | Where |
|---|---|---|
| Data access control | PostgreSQL 16 `FORCE ROW LEVEL SECURITY` + GIN role pre-filter before vector search | [Section 3](#3-design-decisions), [Section 4.1](#41-retrieval-path-in-database-rbac) |
| Identity and sessions | Stateless OAuth 2.0 PKCE, HMAC-signed state/cookies, 300 s state TTL, 15 min idle / 12 h max session | [Section 2](#2-key-numbers), [Section 4.2](#42-login-flow-oauth-20-pkce) |
| Tool gateway (MCP) | Bearer auth, token audience binding (RFC 8707), host/origin allowlist, SHA-256 tool-manifest pinning, 60 req/min | [Section 5](#5-mcp--auth), [Section 6.2](#62-per-surface-auth) |
| Output safety | Grounding gate (RAG Triad), prompt-injection sanitizer, secret redaction | [Section 6](#6-security-controls), [Section 7](#7-model-evaluation-scoring--reporting) |
| Agent safety | AST policy (`eval`/`exec`/`shell=True`), per-node tool allowlists, recursion/stagnation/token breakers (8k/50k), kill switch | [Section 6](#6-security-controls), [Section 6.3](#63-agentic-governance-and-2026-cve-hardening) |
| Audit logging | Append-only `rag_access_audit_log`, >=6 months retention | `app/observability.py` |
| Supply chain | Dependency version floors, AgBOM (`policy://agbom`), pre-commit/CI quality gate with SHA-256 attestation | [Section 6.1](#61-pre-commit-and-ci-gate), [Section 8](#8-pre-commit--ci-quality-gate) |
### 6.5 Verify It Yourself
Run these commands to verify controls live:
- **Safeguard tests** (*Pass condition:* All pass; traversal rejected, hosts/sessions enforced, `patch_sha256` pinned, tamper detected):
```powershell
.venv\Scripts\python.exe -m pytest -q tests/test_safeguards_2026_daily.py tests/test_agentic_ai_2026_updates.py tests/test_enterprise_rag_guardrails_2026_v2.py tests/test_security_guardrails_2026.py
```
- **Quality gate** (*Pass condition:* Exit `0`, `blocking_count == 0`, attestation JSON written):
```powershell
.venv\Scripts\python.exe -m scripts.agent_quality_gate --staged --prove .pytest_cache/quality_proof.json
```
- **Dependency floors** (*Pass condition:* `langgraph>=1.2.24`, `langgraph-sdk>=0.3.15` and `langgraph-api>=0.10.0` if deployed, patched `mcp`):
```powershell
.venv\Scripts\python.exe -m pip list | Select-String "langgraph|langchain|mcp|fastmcp"
```
- **RAG Triad scoring** ([Section 7.1](#71-rag-triad-evaluation--appragevaluatorpy)) (*Pass condition:* grounded answer scores PASS, hallucinated answer FAILs, "I don't know" with no context is faithful):
```powershell
.venv\Scripts\python.exe -m pytest -q tests/test_deep_eval.py
```
- **Incident agent replay evaluation** ([Section 7.8](#78-incident-agent-replay-evaluation--incident_agentevalpy)) (*Pass condition:* 30-case suite passes and a wrong root cause is graded as a failure):
```powershell
.venv\Scripts\python.exe -m pytest -q tests/test_incident_investigator.py -k replay
```
- **Repo maturity score** ([Section 7.7](#77-repo-maturity-and-qc-reporting--agentworkflowpy-agentquality_controlpy)) (*Pass condition:* returns a 0–100 readiness report):
```powershell
.venv\Scripts\python.exe -m pytest -q tests/test_agent.py -k autonomy_maturity
```
- **Score your own answer manually** — no CLI exists for these evaluators (`agent`'s CLI has `status`, `recall`, `crew`, `synthesize`, `checkpoints` only), so call them from Python in the project environment, e.g. `python -c` or a script run from the repo root:
```python
from app.rag.evaluator import RAGTriadEvaluator
chunks = [{"id": "1", "chunk_index": 0, "title": "Security Architecture", "text": "All database access requires zero-trust RBAC role evaluation.", "document_id": "d1", "metadata": {}}]
s = RAGTriadEvaluator.evaluate_triad("What are the RBAC requirements?", "All database access requires RBAC role evaluation [Doc: Security Architecture, Chunk 0].", chunks)
print(s.status, s.composite_score, s.faithfulness, s.diagnostics)
```
Replay suite: `asyncio.run(ReplayEvaluator().run_suite())` (`incident_agent.eval`) returns a `Scoreboard`; maturity: `AutonomyMaturityEvaluator.evaluate_repository(Path("."))` (`agent`). `[UNVERIFIED]` these snippets were written from the source signatures, not executed.

### Model Evaluation, Scoring & Reporting
> Embedded across all three workflows: **RAG** (`7.1–7.4`), **SDLC** (`7.5–7.7`), and **Incident Agent** (`7.8`).
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TB
    subgraph RAG ["RAG Workflow (7.1-7.4)"]
        direction TB
        R1["Retrieve + RRF &amp; Rerank (7.4)"] --> R2["Generate Answer"] --> R3["RAGTriadEvaluator (7.1)"] --> R4["enforce_grounding_gate (7.2)"] --> R5["OTel + rag_access_audit (7.3)"]
    end
    subgraph SDLC ["SDLC Workflow (7.5-7.7)"]
        direction TB
        S1["propose_patches"] --> S2["audit_patches: JudgeVerdict (7.5)"] --> S3["run_tests: TriageSummary (7.5)"] --> S4["synthesize_hermes: RL Reward (7.6)"] --> S5["QualityControlPipeline (7.7)"]
    end
    subgraph INC ["Incident Agent (7.8)"]
        direction TB
        I1["On-Demand: ReplayEvaluator (30 cases)"]
    end
    style RAG fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style SDLC fill:#fdf4ff,stroke:#c026d3,stroke-width:1.5px
    style INC fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
```
| Evaluator | Manual Command | Sample Output / Result | Where Stored |
|---|---|---|---|
| **RAG Triad (`7.1`)** | `.venv\Scripts\python.exe -m pytest -q tests/test_deep_eval.py` | `RAGTriadScore(status='PASS', composite_score=0.88, context_relevance=0.92, faithfulness=0.90, answer_relevance=0.82)` | Ring buffer (cap `1000`), OTel spans (`rag.triad.*`), `rag_access_audit` |
| **Repo Maturity (`7.7`)** | `.venv\Scripts\python.exe -m pytest -q tests/test_agent.py -k autonomy_maturity` | `0–100` score, level `L1–L5` (`L3` = production-grade floor), 8-pillar breakdown | In-memory only (on-demand) |
| **QC Reporting (`7.7`)** | `.venv\Scripts\python.exe -m scripts.agent_quality_gate --staged --prove .pytest_cache/quality_proof.json` | `QUALITY_GATE_PASSED (audit_id=qc-..., files=..., warnings=0)` + `.pytest_cache/quality_proof.json` | Stdout by default; JSON at `--prove <PATH>` |
| **Incident Replay (`7.8`)** | `.venv\Scripts\python.exe -m pytest -q tests/test_incident_investigator.py -k replay` | `Scoreboard` across `30` cases (`10 × 3 × 3`): tool, args, root cause, trajectory pass rates + failure taxonomy | In-memory `Scoreboard` (on-demand) |

| Value | How Evaluation Results Are Used |
|---|---|
| **Stop hallucinations (RAG)** | `RAGTriadEvaluator` + `enforce_grounding_gate()` block ungrounded answers (`SAFE_REFUSAL_TEXT`) before delivery |
| **Self-healing code (SDLC)** | `JudgeVerdict` + `TriageSummary` feed line-level errors back into `repair_patches`; `QualityControlPipeline` blocks unsafe commits |
| **Lower cost (Hermes RL)** | `judge_score` and `repairs_used` compute RL reward and distill verified fixes into `SKILL.md` playbooks, cutting future repair loops |
| **Audit & regression safety** | `rag_access_audit` + OTel spans provide traceability; `--prove` emits SHA-256 CI receipts; `ReplayEvaluator` catches regressions |
### 7.1–7.3 RAG Triad, Grounding Gate & Reporting — `app/rag/evaluator.py`, `app/main.py`, `app/observability.py`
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
### 7.4 Retrieval and Rerank Scoring
RRF in `app/db/manager.py` fuses dense and sparse ranks into `rrf_score`. `rerank_candidates` (`libs/utilities.py`) uses a cross-encoder `rerank_score`, or the deterministic fallback `base_sim × 0.5 + term_overlap × 0.35 + rrf × 0.15`; this feeds citation `similarity_score`.
### 7.5 Agent Diff Evaluation and 7.6 RL Reward — `agent/workflow.py`
- **Judge** (Gemini Pro, `JudgeVerdict`): `verdict`, `passed`, `score`, `line_references`, `findings`. Runs `PolicyEngine.evaluate_patch` (AST, secrets, scope) and forbidden-token scans (`eval(`, `exec(`, `__import__(`, secret patterns). `score = round(max(0.0, 1.0 − penalty), 2)`, 0.5 per violation. Runs in `audit_patches`, gating pass / repair / rollback.
- **Triage** (Gemini Flash, `TriageSummary`): `failure_category` (none / compilation_error / assertion_failure / timeout), `failing_targets`, `concise_summary`; runs in `run_tests`.
- **Trajectory** (`HermesTrajectoryRecord`, ShareGPT): `judge_score`, `repairs_used`, `reward = round(max(0.0, judge_score − repairs_used × 0.25), 3)`, `token_efficiency_score = round(max(0.2, 1.0 − repairs_used × 0.2), 2)`.
### 7.7 Repo Maturity and QC Reporting — `agent/workflow.py`, `agent/quality_control.py`
| Component | Plain-English Purpose | Details |
|---|---|---|
| **Repo Maturity** (`AutonomyMaturityEvaluator.evaluate_repository()`) | *"Is this repo ready for an AI agent to work on?"* (on-demand home-inspection checklist) | Grades 8 pillars (style, build, testing, docs, dev env, code quality, observability, security) → `0–100` → levels `L1–L5` (`L3` = production-grade floor) |
| **QC Reporting** (`QualityControlPipeline.evaluate_files()` + `--prove`) | *"Did this specific code change pass all safety checks?"* (pass/fail receipt per commit/CI run) | Emits `QualityControlReport` (`passed`, `risk_tier`, `audit_id`, `findings`, `blocking_count`, `warning_count`, `checked_files`); `--prove` writes `QualityProofAttestation` (`diff_sha256`, `timestamp_utc`) |
### 7.8 Incident Agent Replay Evaluation — `incident_agent/eval.py`
- **SQLite `solved_incidents` store (`incident_agent/memory.py`):** Uses SQLite (`data/incident_memory.db` or `INCIDENT_MEMORY_DB`) instead of PostgreSQL for two reasons:
  - **Offline, zero-dependency operation:** `IncidentMemory` implements deterministic retrieval (service match + token overlap) so the incident investigator agent works offline without requiring a running PostgreSQL server or embedding model.
  - **Hermetic testing:** Keeps `incident_agent` unit and replay tests fast and self-contained.
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TB
    Seed["10 Seeded Incidents<br/>x 3 permutations x 3 runs"] --> Eval["ReplayEvaluator.run_suite()<br/>Tools + Args + Root Cause + Steps"] --> Board["Scoreboard<br/>Pass rates + failure taxonomy"]
    style Seed fill:#f1f5f9,stroke:#475569,stroke-width:1.5px
    style Eval fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style Board fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
```
| Aspect | Details |
|---|---|
| **Purpose** | Benchmarks and regression-tests the incident investigation agent across 10 seeded incidents × 3 permutations × 3 runs (30 cases) on tool selection, argument validity, root-cause accuracy, and trajectory step cap, outputting a `Scoreboard` with pass rates and failure taxonomy |
| **Test coverage** (`tests/test_incident_investigator.py`) | Fixed triage/routing, reason-act loop (step cap, error handling, truncation), 6 read-only MCP tools + RBAC/rate-limit dispatch, SQLite similarity memory, 3-analyst orchestrator synthesis, 30-case replay suite (`-k replay`), guardrails (token/time budgets, `tool_output` fencing), and webhook HMAC verification |
| **Run on demand** | Not part of the pre-commit/CI quality gate; run via `pytest` or `ReplayEvaluator().run_suite()` below |
```powershell
.venv\Scripts\python.exe -m pytest -q tests/test_incident_investigator.py -k replay
.venv\Scripts\python.exe -c "import asyncio; from incident_agent.eval import ReplayEvaluator; print(asyncio.run(ReplayEvaluator().run_suite()))"
```
## 4. Pre-Commit and CI Quality Gate
- **Reusable Governance Toolkit (`quality-gate`):** Core **access-control enforcement** (`RolePolicy`, `AccessDecision`), **auditability** (`AuditLogger`, `AuditEvent`), and **agentic guardrails** (`SlidingWindowRateLimiter`, `TokenCircuitBreaker`, `StaticPolicyScanner`) are extracted into the standalone [`quality-gate`](https://github.com/Kenono2000/quality-gate) repository for multi-repo reuse. This repo consumes `SlidingWindowRateLimiter` from `quality_gate` in [`agent/guardrails.py`](agent/guardrails.py).
  - **Setup in a new repo:** Install via `pip install "quality-gate @ git+https://github.com/Kenono2000/quality-gate.git@main"` (or `uv pip install -e ../quality-gate` locally), then import `from quality_gate import RolePolicy, AuditLogger, SlidingWindowRateLimiter, TokenCircuitBreaker, StaticPolicyScanner`.
### 8.1 Overview
A pip-installable, multi-language **pre-commit and CI quality gate** that blocks risky code (secrets, unsafe calls, lint errors) and produces a verifiable proof the check passed.
- **Languages:** Python, JS/TS, Dart, plus language-agnostic secret checks. **Integration:** pre-commit hook, reusable GitHub Actions workflow, or CLI. **Output:** text, JSON, SARIF 2.1.0 (GitHub Code Scanning), attestation file. **Consumers:** `enterprise-rag-pgvector-rbac`, `poc`, `abyssium-studio`.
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
### 8.2 How It Works
1. **Select files:** paths, `--staged`, or `--commit REF` (plus `.quality-gate.yaml` policy). 2. **Scope check (`ScopeGuard`):** `SCP001`–`SCP004` path/size rules. 3. **AST & secret gates:** `AST001`–`AST010` (syntax, `eval`/`exec`, `shell=True`, secrets, SSRF). 4. **Ruff & Markdown:** `RuffStandardsGate` (`RUFF-*`) and Markdown/Mermaid fence checks (external `quality-gate` CLI also checks JS/TS `eval()` and `dart analyze`). 5. **Result:** exit `0` with no blocking findings, else `1`.
**Diff-only mode** (CI): only changed lines are checked, so legacy debt doesn't block new work.
### 8.3 Rules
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
### 8.4 Usage
```bash
quality-gate [paths...] [--staged] [--commit REF] [--diff-base REF] [--allow-prefix PREFIX] [--no-ruff] [--prove PATH] [--json] [--sarif]
pip install "quality-gate[python] @ git+https://github.com/Kenono2000/quality-gate.git@main"
```
| Command / Config (`python -m scripts.agent_quality_gate ...`) | Purpose |
|---|---|
| `<paths...>` | Check specific files or directories (auto-loads `.quality-gate.yaml`) |
| `--staged` | Check only `git` staged changes (pre-commit check) |
| `--commit <REF>` | Check files changed in a specific git commit |
| `--diff-base <REF>` | Check everything changed since a base ref |
| `--policy <PATH> <paths...>` | Load a custom `.quality-gate.yaml` policy file |
| `--allow-prefix <PREFIX> <paths...>` | Restrict edits to allowed path prefixes (repeatable) |
| `--no-ruff <paths...>` | Skip Ruff lint/security checks (minimal environments) |
| `--prove <PATH> <paths...>` | Write a SHA-256 `QualityProofAttestation` JSON file |
| `--json` / `--sarif` | Emit structured JSON or SARIF 2.1.0 output |
| `.quality-gate.yaml` | Auto-loaded from repo root; configures `allowed_prefixes`, `forbidden_prefixes` (`SCP002`), `max_lines_per_file` (`SCP004`, default `800`), `no_ruff`, and `rules` (`AST001`–`AST010`, `SCP001`–`SCP004`, `RUFF`) |
```yaml
# .pre-commit-config.yaml — runs quality-gate automatically on every local `git commit`
repos:                                                     # List of pre-commit hook repositories
  - repo: https://github.com/Kenono2000/quality-gate       # Source repository for the quality-gate hook
    rev: main                                              # Branch or tag to pin the hook version
    hooks:                                                 # Hooks enabled from this repository
      - id: quality-gate                                   # Hook ID to run on staged files
# GitHub Actions — runs quality-gate automatically on pull requests / pushes
jobs:                                                      # Workflow jobs
  gate:                                                    # Job name
    uses: Kenono2000/quality-gate/.github/workflows/reusable-quality-gate.yml@main # Reusable CI workflow
    with: { paths: ".", diff-only: true, python-version: "3.11", enable-ruff: true } # Scan changed lines in "." with Python 3.11 + Ruff
```
### 8.5 Outputs
- **Text:** `[quality-gate] PASSED | files=2 | langs=python,typescript | blocking=0 | warnings=0`
- **`--prove`:** SHA-256 of file paths and contents, timestamp, file count, pass/fail counts. **`--sarif`:** SARIF 2.1.0 with file/line numbers in GitHub Code Scanning.
### 8.7 What I'd Build Next
- **Runtime & CI hardening:** `--stdin` pre-disk patch gate, `--strict` fail-closed mode when `ruff`/`dart` is missing, `--strict-allow` for new suppressions, and built-in agentic sink AST rules (`ASI05`).
- **Audit & escalation:** Hash-chained `--prove` attestations (`policy_sha256`, `prev_proof_sha256`, HMAC/Sigstore) and `Severity.ESCALATE` (exit `2`) for high-risk paths.
