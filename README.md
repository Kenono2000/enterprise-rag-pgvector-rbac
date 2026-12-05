# Enterprise Zero-Trust RAG & Autonomous SDLC: Interview Study Guide

**Contents:** [1. Pitch](#1-pitch) · [2. Key Numbers](#2-key-numbers) · [3. Design Decisions](#3-design-decisions) · [4. Architecture](#4-architecture) · [4.6 Autonomous SDLC Architecture](#46-autonomous-sdlc-architecture) · [5. MCP & Auth](#5-mcp-auth) · [6. Security Controls](#6-security-controls) · [7. Model Evaluation, Scoring & Reporting](#7-model-evaluation-scoring-reporting) · [8. Pre-Commit & CI Quality Gate](#8-pre-commit-ci-quality-gate) · [9. Glossary](#9-glossary)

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
- **Prompt injection defense:** detects hidden Unicode, encoded payloads, and delimiter escapes; untrusted text is wrapped in explicit `<<<UNTRUSTED_DATA>>>` markers. Applied at ingestion to retrieved document chunks (quarantined/fenced) and at query time to the user's search request text before it reaches the LLM prompt.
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

### 4.6 Autonomous SDLC Architecture — LangGraph + CrewAI + Hermes

The SDLC workflow is a **stateful LangGraph state machine** orchestrating three CrewAI role-based agents, with Hermes skill memory for self-improvement. Model tier routing cuts inference cost by running each task on the cheapest model that can do it well: architect (inherit/frontier), auditor (pro), triager (flash).

```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    GH["GitHub<br/>webhook issue"] --> Init["initialize<br/>sanitize + recall skills"] --> Propose["propose_patches<br/>architect (inherit)"] --> Apply["apply_patches<br/>sandbox write"]
    Apply --> Audit["audit_patches<br/>auditor (pro) + AST gate"] --> Test["run_tests<br/>triager (flash) + pytest"]
    Test -->|"passed"| Hermes["synthesize_hermes_skill<br/>SKILL.md + RL trajectory"]
    Test -->|"failed"| Repair["repair_patches<br/>architect (inherit)"] --> Apply
    Audit -->|"fail"| Repair
    Audit -->|"rollback"| Rollback["rollback_patches<br/>restore snapshots"] --> END
    Hermes --> Final["finalize<br/>HITL gate + commit + PR"] --> END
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

Three CrewAI agent roles, each bound to a model tier in `SDLCCrewOrchestrator` (`agent/workflow.py`):

| Crew Role | Spec Name | Model Tier | Backing Subagent | LangGraph Node |
|-----------|-----------|------------|------------------|----------------|
| Principal SDLC Architect | `arch-synthesizer` | `inherit` | `PayloadPatchAgent` → `gpt-4o` (via `SDLC_CODING_MODEL`) | `propose_patches`, `repair_patches` |
| Lead Security & AST Auditor | `cross-model-judge` | `pro` | `CrossModelJudgeSubagent` → Gemini Pro (`.agents/agents/gemini-judge.md`) | `audit_patches` |
| Site Reliability & Pytest Triager | `test-triager` | `flash` | `TestTriagerSubagent` → Gemini Flash (`.agents/agents/test-triager.md`) | `run_tests` |

- **`inherit`** = use the primary/frontier model the orchestrator runs on (default `gpt-4o`, configurable via `SDLC_CODING_MODEL`).
- **`pro`** = independent LLM-as-a-judge for diff auditing; emits PASS/FAIL verdict, rubric score 0.0–1.0, and line references.
- **`flash`** = high-speed mechanical failure classification (compilation_error / assertion_failure / timeout + failing targets), offloaded from the architect to reduce latency and token spend.

The tier mapping is published in the AgBOM (`agent/guardrails.py`, `build_agbom()`):
```json
"model_tiers": { "architect": "inherit", "auditor": "pro", "triager": "flash" }
```

Every task emission records `model_tier` in `CrewTaskOutput`, accumulating in `state["crew_trace"]` for auditable per-tier routing.

#### LangGraph — Workflow Engine & State

`LangGraphSDLCWorkflow` (`agent/workflow.py`, line 1252) compiles a `StateGraph(AgentState)` with these nodes:

```
initialize → propose_patches → apply_patches → audit_patches → run_tests → [repair_patches / rollback_patches] → synthesize_hermes_skill → finalize → END
```

**Responsibilities:**
- **State:** owns `AgentState` — event, branch, patches, violations, judge verdict, triage summary, crew trace, hermes artifacts, approval card, token circuit breaker.
- **Tool privilege gates:** every node calls `PolicyEngine.verify_node_tool_privilege(node, tool)` (e.g. `propose_patches` needs `llm_propose`, `apply_patches` needs `workspace_write`, `finalize` needs `git_commit`).
- **Token budget:** `TokenCircuitBreaker` — 8k tokens per request, 50k per issue (matches README Key Numbers).
- **Static policy gate:** `PolicyEngine.evaluate_patch()` runs AST safety + secret scanning before tests execute; unsafe code is never run by pytest.
- **Checkpointing:** `PostgresSaver` checkpoints every step to PostgreSQL, enabling resume and native LangGraph `interrupt()` for human-in-the-loop.
- **Parallel verify mode** (`SDLC_PARALLEL_VERIFY=true`): auditor + triager run concurrently via `asyncio.gather()`, gated by a clean static analysis result.

**Control flow:**
- `audit_patches` → pass → `run_tests`; fail → `repair_patches`; rollback → `synthesize_hermes_skill`
- `run_tests` → passed/max_attempts → `synthesize_hermes_skill`; failed → `repair_patches`
- `repair_patches` → loops back to `apply_patches`, bounded by `max_attempts` (default 3)
- `rollback_patches` → restores pre-patch file snapshots → END

#### CrewAI — Role-Based Agent Personas

`SDLCCrewOrchestrator` (`agent/workflow.py`, line 574) defines CrewAI-style `CrewAgentSpec` objects with `role`, `goal`, `backstory`, and `model_tier`:

```python
ARCHITECT = CrewAgentSpec(
    name="arch-synthesizer",
    role="Principal SDLC Architect",
    model_tier="inherit",
)
AUDITOR = CrewAgentSpec(
    name="cross-model-judge",
    role="Lead Security & AST Auditor",
    model_tier="pro",
)
TRIAGER = CrewAgentSpec(
    name="test-triager",
    role="Site Reliability & Pytest Triager",
    model_tier="flash",
)
```

Each LangGraph node calls `self.crew.record_task(spec, task_name, summary)` to emit a `CrewTaskOutput` capturing `agent_name`, `role`, `model_tier`, `status`, and `summary`. The crew trace order is `arch-synthesizer → cross-model-judge → test-triager`.

CLI (`agent/__main__.py`, `hermes status`) reports each crew agent's `model_tier`, and tests assert the routing (`subagent_routing.triager == "flash (test-triager)"`, `subagent_routing.judge == "pro (cross-model-judge)"`).

#### Hermes — Self-Improvement & Memory

`HermesSkillSynthesizer` (`agent/workflow.py`, line 805) distills each resolved issue into two artifacts:

**1. SKILL.md** — reusable playbook saved to `.agent/skills/hermes-<issue-id>-<slug>/SKILL.md` (only when `SDLC_PERSIST_HERMES_SKILL=true`):
- YAML frontmatter (`name`, `description`) per `agentskills.io` convention
- Minimal-whitespace formatting (compact vertical spacing, no trailing spaces)
- Includes judge verdict score and test triage summary so consumers know it was a *verified* fix

**2. ShareGPT RL trajectory** — `conversations` array in ShareGPT `from`/`value` format for Atropos GRPO / vLLM training:
- Reward: `reward = max(0.0, judge_score − repairs_used × 0.25)`
- Token efficiency: `token_efficiency_score = max(0.2, 1.0 − repairs_used × 0.2)`

**Integration into the LangGraph loop:**
- **`initialize`:** `recall_relevant_skills()` scans `.agent/skills/hermes-*/SKILL.md`, matches tokens from the issue title/description, and returns up to 2 relevant skills to prime the Architect's context window as `RECALLED HERMES SKILLS`.
- **`synthesize_hermes_skill`:** after tests pass, writes SKILL.md (if persisting) and exports the ShareGPT trajectory with Atropos reward scoring.
- **Closed loop:** future similar issues recall prior skills → architect generates correct patches faster → fewer repair loops → higher Hermes reward → lower inference cost.

#### End-to-End Data Flow (one issue)

```
1. GitHub webhook arrives
   │
2. LangGraph "initialize"
   ├─ Parse issue, sanitize input (prompt injection guardrail, ASI01)
   ├─ Create git branch feature/AGENT-<n>-<slug>
   ├─ Hermes.recall_relevant_skills() → prior SKILL.md playbooks for context
   └─ Set up AgentState (token breaker, crew trace, etc.)
   │
3. LangGraph "propose_patches"  [CrewAI: arch-synthesizer / inherit]
   ├─ PayloadPatchAgent.propose() calls LLM (gpt-4o)
   ├─ Context: issue + recalled Hermes skills
   └─ Output: PatchProposals + SHA-256 pin
   │
4. LangGraph "apply_patches"
   ├─ Apply patches to sandbox files, snapshot originals
   └─ Output: file_snapshots
   │
5. LangGraph "audit_patches"    [CrewAI: cross-model-judge / pro]
   ├─ Static AST/secret policy gate (PolicyEngine)
   ├─ CrossModelJudgeSubagent.evaluate_diff() → PASS/FAIL verdict + score
   └─ Output: violations, judge_verdict
   │
6. LangGraph "run_tests"        [CrewAI: test-triager / flash]
   ├─ Run pytest in sandbox
   ├─ TestTriagerSubagent.classify_failure() → category + targets
   └─ Output: test_result, triage_summary
   │
7. (if failed) → "repair_patches" [architect] → loop back to apply_patches (max 3 attempts)
   (if rollback) → "rollback_patches" → restore snapshots → END
   │
8. LangGraph "synthesize_hermes_skill" [Hermes]
   ├─ synthesize_skill() → SKILL.md (persisted if enabled)
   ├─ export_rl_trajectory() → ShareGPT + Atropos reward
   └─ Output: hermes_skill, hermes_trajectory
   │
9. LangGraph "finalize"
   ├─ Build ApprovalCard (risk tier, HITL gate if high-risk files)
   ├─ LangGraph interrupt() for human approval on high-risk
   ├─ git commit + push + PR creation
   └─ Output: final status, approval_card, pr_url
```

#### Approval & Human-in-the-Loop

`finalize` builds an `ApprovalCard` with:
- `risk_tier`: `low_risk` or `high_risk` (from `PolicyEngine.classify_autonomy_risk` on affected files)
- `requires_human_approval`: true when high-risk and `SDLC_REQUIRE_HITL_HIGH_RISK=true`
- `patch_sha256`: deterministic digest pinned so approval can't be swapped (ASI08/ASI09)
- On high-risk: native LangGraph `interrupt()` pauses execution and surfaces the review payload to the PostgreSQL checkpoint; resume only on human approval

## 5. MCP & Auth

- **Gateway server:** `SDLC-Harness-Gateway` exposes 12 tools, including `search_sdlc_context`, `propose_patch`, `run_sdlc_crew`, and memory tools.
- **Transports:** `stdio` (default) or HTTP at `http://127.0.0.1:8000/mcp`.
- **Token audience:** tokens must be minted for *your* app's OAuth client ID. Tokens from `gcloud` have a different audience and fail verification.
- **Discovery:** `/.well-known/oauth-protected-resource` (RFC 9728) tells clients where to log in. Static bearer tokens expire after 1 hour; clients refresh via OAuth or service accounts.

## 6. Security Controls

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

```bash
python -m scripts.agent_quality_gate --staged --prove .pytest_cache/quality_proof.json
```

Exits `0` only when there are zero blocking findings. Checks: scope (protected paths), secrets, unsafe AST calls, and Ruff (`E,W,F,I,B,S`).

### 6.2 Per-Surface Auth

| Surface | Requirement |
|---|---|
| REST API (queries, documents, memory, tokens) | Bearer token (`get_current_user`) |
| Health checks, metrics, GitHub webhook | Public, but webhook requires HMAC signature |
| MCP gateway (`/mcp`) | Bearer token in header or `auth_token` argument |
### 6.3 Agentic Governance and 2026 CVE Hardening
- **Dependency & CVE Floors (OWASP ASI04/ASI05):** Maintain `langgraph>=1.2.24` (`CVE-2026-14742` weak `_freeze` task-cache key; `CVE-2026-28277` checkpointer deserialization), `langgraph-api>=0.10.0` (`CVE-2026-55235` loopback webhook auth bypass; `CVE-2026-118668` cross-user store namespace isolation), `langgraph-sdk>=0.3.15` (`CVE-2026-48776` / `CVE-2026-118667` identifier path traversal), `langchain-core` patched for constructor revival (`CVE-2026-44843`), and `mcp` patched for WebSocket/session DoS (`CVE-2026-59950`, `CVE-2026-59951`, Go SDK `CVE-2026-34742` `>=1.4.0`).
- **Machine-Speed Exposure & Least Privilege (AWS MadPot Dec 2026 / OWASP ASI02, ASI03, ASI07 / NIST CAISI AASI & IR 8596):** Never expose unauthenticated MCP or agent endpoints (`CVE-2026-143808`; AWS MadPot Dec 2026 observed an 800% surge in AI exploit probes and autonomous intrusions against decoy MCP servers in 12.7 min). Enforce `PolicyEngine.verify_safe_url_and_traversal()` + `AST009` (`CVE-2026-88713` internal-host SSRF), `guard_mcp_sampling_request()`, per-node tool allowlists (`NODE_ALLOWED_TOOLS`), `allow_subagent_delegation: false` in `policy://agbom`, and NIST AI RMF `Manage 2.4`/`Manage 4.1` kill switches (`TokenCircuitBreaker.set_blocked()`).
- **EU AI Act (Dec 2, 2026) & ISO/IEC 42001 + EN 18286:2026:** Enforce **Art. 50** AI-interaction disclosures (active Aug 2026) and machine-readable synthetic-content marking (`Art. 50(2)` transition ended Dec 2, 2026), retain **Art. 12** append-only action/policy-verdict records in `rag_access_audit_log` (>=6 months), require true in-loop **Art. 14** pause gates (`ApprovalCard.patch_sha256` + post-resume re-audit, mitigating **ASI09**), and layer **EN 18286:2026** (Implementing Decision (EU) 2026/2274, Oct 14, 2026) QMS artifacts atop **ISO/IEC 42001** ahead of the Dec 2, 2027 Annex III deadline.
### 6.4 Safeguard Verification Drills
Note: `safeguard_tests.md` is consolidated into this section per [AGENTS.md](AGENTS.md) Single-File Documentation Policy and backed by [tests/test_safeguards_2026_daily.py](tests/test_safeguards_2026_daily.py).
| Drill | Command / Probe | Expected Pass Condition |
|---|---|---|
| Identifier traversal, MCP Host/Session & AgBOM | `pytest -q tests/test_safeguards_2026_daily.py` | Rejects `../` `thread_id` (`ValidationError`/`ValueError`), enforces `MCP_ALLOWED_HOSTS` + `MCPSessionGuard` (`400`/`429`), verifies `agbom_sha256` + `allow_subagent_delegation: false`, down-ranks `quarantined` chunks |
| SSRF, AST009, ASI03 & checkpoint re-audit | `pytest -q tests/test_agentic_ai_2026_updates.py tests/test_enterprise_rag_guardrails_2026_v2.py tests/test_security_guardrails_2026.py` | Blocks metadata/loopback SSRF, enforces `NODE_ALLOWED_TOOLS`, triggers `guard_mcp_sampling_request()`, pins `patch_sha256`, and verifies HMAC checkpoint tamper detection |
| Dependency & CVE floor audit | `pip list \| Select-String "langgraph\|langchain\|mcp\|fastmcp"` | Confirms `langgraph>=1.2.24`, `langgraph-api>=0.10.0` (if deployed), `langgraph-sdk>=0.3.15` (if deployed), and patched `mcp` |
| Pre-commit & CI quality gate | `python -m scripts.agent_quality_gate --staged --prove .pytest_cache/quality_proof.json` | Exits `0` with `blocking_count == 0` and writes SHA-256 attestation JSON |

## 7. Model Evaluation, Scoring & Reporting

> Evaluation and scoring are embedded in request/response and agent-loop lifecycles (no separate nightly benchmark).

### 7.1 RAG Triad Evaluation — `app/rag/evaluator.py`

Scores every RAG response across three dimensions, producing a structured `RAGTriadScore` with diagnostics.

| Dimension | What it measures | Calculation |
|---|---|---|
| **Context Relevance** | Query concepts present in retrieved chunks | `0.70 × term_coverage + 0.30 × avg_similarity` |
| **Faithfulness** | Claims grounded in authorized context (anti-hallucination) | `0.40 × citation_validity + 0.60 × sentence_support` |
| **Answer Relevance** | Answer addresses prompt without drift | `0.80 × term_overlap + 0.20 × length_penalty` |

**Composite score** (faithfulness weighted 1.5× to strongly penalize hallucination):

```
composite = (cr × 1.0 + faith × 1.5 + ar × 1.0) / 3.5
```

**Status thresholds** (`PASS_THRESHOLD = 0.70`, `WARNING_THRESHOLD = 0.45`):

| Status | Condition |
|---|---|
| **PASS** | composite ≥ 0.70 **and** faithfulness ≥ 0.70 |
| **WARNING** | composite ≥ 0.45 **and** faithfulness ≥ 0.45 |
| **FAIL** | otherwise |

**Context Relevance** (0–1): extracts keywords from the question (3+ char tokens, stopwords removed); term coverage = fraction of query keywords found in combined chunk text; average similarity = mean of chunk `similarity` values (defaults to 0.80 if absent). Combined 70/30, clamped to [0, 1].

**Faithfulness** (0–1): empty answer → 0.0; no context → 1.0 only if answer admits unknown ("I do not have sufficient information..."), else 0.0 (hallucination risk). Citation factor (40%) = fraction of `[Doc: <Title>, Chunk <Index>]` citations referencing valid chunk indices. Sentence support (60%) = fraction of sentences where ≥40% of informative keywords appear in context.

**Answer Relevance** (0–1): empty answer → 0.0; correct refusal with no context → 1.0. Term overlap (80%) = fraction of query keywords in the answer. Length penalty (20%) = 1.0 normally, 0.5 if answer < 15 chars and not a refusal.

### 7.2 Grounding Gate — `app/main.py`

`RAGTriadEvaluator.enforce_grounding_gate()` runs immediately after LLM generation, before delivery, in both `/api/v1/query` and `/api/v1/query/stream`. It runs the full Triad evaluation and optionally checks a minimum context similarity floor (`RAG_MIN_CONTEXT_SIMILARITY`, default 0.0). In **strict mode** (`RAG_STRICT_GROUNDING_GATE=true`), a FAIL status or sub-threshold similarity triggers a refusal (`SAFE_REFUSAL_TEXT`) and emits a `guardrail` SSE event.

### 7.3 RAG Scoring Reporting — `app/observability.py`

Each `rag_triad_evaluation` is recorded to an in-memory ring buffer (capped at 1000), an OpenTelemetry span (`rag.triad.composite`, `rag.triad.faithfulness`, `rag.triad.context_relevance`, `rag.triad.answer_relevance`, `rag.triad.status`), and a structured log. `get_metrics_summary()` aggregates pass rate and averages **by model** for cross-model comparison. A related `rag_access_audit` event records caller, roles, query hash, document IDs, chunk indices, and `triad_status` for SOC 2 / EU AI Act traceability.

### 7.4 Retrieval & Rerank Scoring — Pre-Generation

**RRF (Reciprocal Rank Fusion)** in `app/db/manager.py` fuses dense and sparse ranks into an `rrf_score` per chunk at retrieval time.

**Rerank scoring** in `libs/utilities.py` (`rerank_candidates`):
- With a cross-encoder model: `model.predict(pairs)` produces a `rerank_score` per candidate.
- Deterministic fallback: `rerank_score = base_sim × 0.5 + term_overlap × 0.35 + rrf × 0.15`.

This feeds the `similarity_score` on citations returned to the client.

### 7.5 Agent Diff Evaluation — `agent/workflow.py`

**Cross-model judge** (`Gemini Pro`, `CrossModelJudgeSubagent`, `JudgeVerdict` schema): `verdict` (PASS/FAIL), `passed`, `score` (0.0–1.0), `line_references`, `findings`. Runs `PolicyEngine.evaluate_patch` (AST safety, secrets, scope) and scans for forbidden tokens (`eval(`, `exec(`, `__import__(`, secret patterns). `score = round(max(0.0, 1.0 - penalty), 2)`; each violation adds 0.5 penalty; clean pass = 1.0.

**Trigger:** after agent proposes patches, before tests run (in `audit_patches` node). Gates `passed` / `repair` / `rollback` in the SDLC loop.

**Test triage** (`Gemini Flash`, `TriageSummary`): `failure_category` (none/compilation_error/assertion_failure/timeout), `failing_targets`, `concise_summary`. Runs after pytest (in `run_tests` node).

### 7.6 RL Trajectory Reward — `agent/workflow.py`

`HermesTrajectoryRecord` (ShareGPT format) after tests pass:
- `judge_score` (0–1)
- `repairs_used`
- `reward` — Atropos GRPO scalar: `round(max(0.0, judge_score - repairs_used × 0.25), 3)`
- `token_efficiency_score`: `round(max(0.2, 1.0 - repairs_used × 0.2), 2)`

### 7.7 Repo Maturity & QC Reporting — `agent/workflow.py`, `agent/quality_control.py`

**`AutonomyMaturityEvaluator.evaluate_repository()`** scores the repo across 8 pillars (style, build, testing, docs, dev env, code quality, observability, security) → 0–100 total → maturity levels L1–L5 (L3 = production-grade floor).

**`QualityControlPipeline.evaluate_files()`** returns `QualityControlReport` (`passed`, `risk_tier`, `audit_id`, `findings`, `blocking_count`, `warning_count`, `checked_files`) with agent-feedback strings (`QUALITY_GATE_PASSED` / `QUALITY_GATE_FAILED`).

**`QualityProofAttestation`** — verifiable commit proof: `audit_id`, `passed`, `risk_tier`, `target_ref`, `diff_sha256`, `checked_files`, `blocking_count`, `warning_count`, `standards`, `timestamp_utc`. Written by the pre-commit CI gate via `--prove`.

### 7.8 Incident Agent Replay Evaluation — `incident_agent/eval.py`

Standalone suite (30 cases: 10 seeded incidents × 3 deterministic permutations, each run 3 times). Graded per case on 4 dimensions: tool selection, arguments validity, final answer (root-cause change matches ground truth), trajectory (step cap, no stuck loops). `Scoreboard` aggregates pass rates per dimension plus a failure taxonomy. Triggered on-demand via `ReplayEvaluator.run_suite()`.

### 7.9 Evaluation & Reporting Overview

- **Embedded evaluation & scoring** — evaluation and scoring are embedded in request/response and agent-loop lifecycles (no separate nightly benchmark).
- **RAG Triad evaluation** — `app/rag/evaluator.py` scores every RAG response across Context Relevance (query-term coverage + vector similarity), Faithfulness (citation validity + sentence grounding), and Answer Relevance (query-term overlap + conciseness). Composite weights faithfulness 1.5×; status is PASS (≥0.70), WARNING (≥0.45), or FAIL. Outputs a structured `RAGTriadScore` with diagnostics.
- **Grounding gate** — `app/main.py` query and stream endpoints run `RAGTriadEvaluator.enforce_grounding_gate()` immediately after LLM generation, before delivery. In strict mode (`RAG_STRICT_GROUNDING_GATE=true`) FAIL status or sub-threshold context similarity triggers a refusal and emits a `guardrail` SSE event.
- **RAG scoring reporting** — `app/observability.py` records each `rag_triad_evaluation` to an in-memory ring buffer, an OpenTelemetry span (`rag.triad.composite`, `rag.triad.faithfulness`, etc.), and a structured log; `get_metrics_summary()` aggregates pass rate and averages by model.
- **Retrieval scoring** — `app/db/manager.py` fuses dense/sparse ranks into `rrf_score`; `libs/utilities.py` reranks with an optional cross-encoder or a deterministic hybrid (`base_sim × 0.5 + term_overlap × 0.35 + rrf × 0.15`).
- **Agent diff evaluation** — `agent/workflow.py` `CrossModelJudgeSubagent` (Gemini Pro) scores patches 0.0–1.0 via AST safety, secret, and scope checks; `TriageSummary` (Gemini Flash) classifies pytest failures. Judge verdict gates `passed` / `repair` / `rollback` in the SDLC loop.
- **RL trajectory reward** — `HermesTrajectoryRecord` combines `judge_score`, `repairs_used`, and Atropos GRPO `reward = max(0.0, judge_score − repairs × 0.25)` plus `token_efficiency_score`.
- **Repo maturity & QC reporting** — `AutonomyMaturityEvaluator` scores the repo 0–100 across 8 pillars (L1–L5); `QualityControlPipeline` returns a `QualityControlReport` (passed, risk tier, findings); `QualityProofAttestation` writes the pre-commit CI attestation JSON.
- **Incident agent replay** — `incident_agent/eval.py` grades a 30-case suite (10 incidents × 3 permutations × 3 runs) on tool selection, arguments, final answer, and trajectory, producing a `Scoreboard` with pass rates and a failure taxonomy.

## 8. Pre-Commit & CI Quality Gate

**Contents:** [8.1 Overview](#81-overview) · [8.2 How It Works](#82-how-it-works) · [8.3 Rules](#83-rules) · [8.4 Usage](#84-usage) · [8.5 Outputs](#85-outputs) · [8.7 Roadmap](#87-roadmap)

### 8.1 Overview

A pip-installable, multi-language **pre-commit and CI quality gate**. It blocks risky code (secrets, unsafe calls, lint errors) before it reaches the repo, and it produces a verifiable proof that the check passed.

- **Languages:** Python, JavaScript/TypeScript, Dart, plus language-agnostic secret checks.
- **Integration:** pre-commit hook, reusable GitHub Actions workflow, or local CLI.
- **Output:** text, JSON, SARIF 2.1.0 (for GitHub Code Scanning), and a signed-style attestation file.
- **Consumers:** `enterprise-rag-pgvector-rbac`, `poc`, and `abyssium-studio`.

```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    A["Files / git diff"] --> B["Scope check"] --> C["Universal checks<br/>(secrets, conflicts)"]
    C --> D["Language analyzers"] --> E["Report"]
    E --> F["Text / JSON / SARIF"]
    E --> G["Proof file"]
    style A fill:#f1f5f9,stroke:#475569,stroke-width:1.5px
    style B fill:#fefce8,stroke:#ca8a04,stroke-width:1.5px
    style C fill:#fee2e2,stroke:#dc2626,stroke-width:1.5px
    style D fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px
    style E fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px
```

### 8.2 How It Works

1. **Select files:** from paths, `--staged`, `--commit REF`, or `--diff-base REF`.
2. **Scope check:** reject files outside allowed prefixes.
3. **Universal checks:** secrets, cloud keys, private keys, connection strings, merge-conflict markers.
4. **Language checks:** Python syntax and Ruff; JS/TS `eval()` detection; Dart analysis.
5. **Result:** exit `0` if no blocking findings, otherwise exit `1`.

**Diff-only mode:** in CI, only changed lines are checked, so legacy debt doesn't block new work.

### 8.3 Rules

| Rule | Severity | Checks |
|---|---|---|
| `GIT-001` | Blocking | Unresolved merge conflict markers |
| `SEC-001` | Blocking | AWS access key IDs |
| `SEC-002` | Blocking | GitHub tokens |
| `SEC-003` | Blocking | Private key PEM headers |
| `SEC-004` | Blocking | AWS secret access keys |
| `SEC-005` | Blocking | Hardcoded API keys or auth tokens |
| `SEC-006` | Blocking | Database URLs with embedded credentials |
| `SCOPE-001` | Blocking | File outside allowed prefixes |
| `PY-SYNTAX` | Blocking | Python syntax errors |
| `RUFF-*` | Blocking | Ruff lint and security findings |
| `JS-001` | Blocking | Unsafe `eval()` in JS/TS |
| `DART-ANALYZE` | Blocking | `dart analyze` errors |

**Suppression:** add `# quality-gate:allow` (or `# gitleaks:allow`) on the same line for false positives.

### 8.4 Usage

**CLI:**

```bash
quality-gate [paths...] [--staged] [--commit REF] [--diff-base REF] \
  [--allow-prefix PREFIX] [--no-ruff] [--prove PATH] [--json] [--sarif]
```

| Flag | Purpose |
|---|---|
| `--staged` | Check staged changes |
| `--commit REF` | Check one commit |
| `--diff-base REF` | Check everything since a base branch |
| `--allow-prefix` | Restrict to path prefixes (repeatable) |
| `--no-ruff` | Skip Ruff |
| `--prove PATH` | Write attestation JSON |
| `--json` / `--sarif` | Structured output |

**Pre-commit:**

```yaml
repos:
  - repo: https://github.com/Kenono2000/quality-gate
    rev: main
    hooks:
      - id: quality-gate
```

**GitHub Actions:**

```yaml
jobs:
  gate:
    uses: Kenono2000/quality-gate/.github/workflows/reusable-quality-gate.yml@main
    with:
      paths: "."
      diff-only: true
      python-version: "3.11"
      enable-ruff: true
```

**Install locally:**

```bash
pip install "quality-gate[python] @ git+https://github.com/Kenono2000/quality-gate.git@main"
```

### 8.5 Outputs

- **Default text:** `[quality-gate] PASSED | files=2 | langs=python,typescript | blocking=0 | warnings=0`
- **`--prove`:** SHA-256 of file paths and contents, timestamp, file count, and pass/fail counts.
- **`--sarif`:** SARIF 2.1.0, so findings appear in GitHub Code Scanning with file and line numbers.

### 8.7 Roadmap

*Planned, not yet implemented:*

| Feature | Goal |
|---|---|
| Policy files (`--policy`, `.quality-gate.yaml`) | Replace hardcoded scope rules with declarative policy |
| Runtime agent gate (`--stdin`) | Check agent patches before they reach disk |
| `--strict-allow` | Flag new suppressions in diffs |
| Signed attestations | Record caller identity and policy hash in the proof file |
| Fail-closed analyzer mode (`--strict`) | Exit non-zero if `ruff`/`dart` is unavailable instead of silently skipping |
| Built-in agentic sink AST rules | Block `exec`, `eval`, `shell=True`, unsafe `pickle`/`msgpack`, and SSRF literals even with `--no-ruff` (OWASP `ASI05` / `CVE-2026-33017`) |
| HITL escalation verdict (`Severity.ESCALATE`) | Emit exit `2` + `approval_required: true` + `patch_sha256` pinning for high-risk paths (EU AI Act Art. 14 / `ASI09`) |
| Hash-chained audit attestations | Extend `--prove` with `policy_sha256`, `actor_id`, `prev_proof_sha256` chain, and optional HMAC/Sigstore signing (EU AI Act Art. 12) |

## 9. Glossary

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
