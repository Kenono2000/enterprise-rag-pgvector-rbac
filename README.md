# Enterprise Zero-Trust RAG and Autonomous SDLC
**Purpose:** A reference implementation of a retrieval-augmented generation (RAG) and agentic-SDLC platform for security reviewers, compliance officers and engineers evaluating **access-control enforcement, auditability and human oversight** of AI systems. It is a self-assessed engineering project, **not a certified or audited product** (see [Limitations and Non-Claims](#limitations-and-non-claims)).
**Contents:** [At a Glance](#security-and-governance-at-a-glance) · [Framework Mapping](#framework-mapping-and-gaps) · [Evidence Index](#evidence-index) · [Limitations and Non-Claims](#limitations-and-non-claims) · [Reference and Interview Notes](#reference-and-interview-notes)
**Labels used:** `[VERIFIED-IN-REPO]` = a file or test named in this README implements it, but this README does not itself show the test was run on a given date · `[UNVERIFIED]` = claim carried over from earlier notes with no evidence here · `[OPINION]` = author judgment · `[DATA NEEDED]` = evidence absent · Confidence: High / Medium / Low.
## Security and Governance at a Glance
| Control area | What the project does | Status / evidence |
|---|---|---|
| Data access control | PostgreSQL 16 `FORCE ROW LEVEL SECURITY` plus GIN role pre-filter before vector search | Implemented `[VERIFIED-IN-REPO]` ([Section 3](#3-design-decisions), [Section 4.1](#41-retrieval-path-in-database-rbac)); "24 cross-engine RBAC contract tests" cited in [Section 2](#2-key-numbers). Confidence: Medium. No independent pen-test `[DATA NEEDED]` |
| Identity and sessions | Stateless OAuth 2.0 PKCE, HMAC-signed state/cookies, 300 s state TTL, 15 min idle / 12 h max session | Implemented `[VERIFIED-IN-REPO]` ([Section 2](#2-key-numbers), [Section 4.2](#42-login-flow-oauth-20-pkce)). Confidence: Medium |
| Tool gateway (MCP) | Bearer auth, token audience binding (RFC 8707), host/origin allowlist, SHA-256 tool-manifest pinning, rate limit 60 req/min | Implemented `[VERIFIED-IN-REPO]` ([Section 5](#5-mcp--auth), [Section 6](#6-security-controls), [Section 6.2](#62-per-surface-auth)). Confidence: Medium |
| Output safety | Grounding gate (RAG Triad), prompt-injection sanitizer, secret redaction | Implemented `[VERIFIED-IN-REPO]` ([Section 6](#6-security-controls), [Section 7](#7-model-evaluation-scoring--reporting)). Effectiveness against adaptive attackers `[DATA NEEDED]`; thresholds such as context precision >0.90 are `[UNVERIFIED]` here |
| Agent safety | AST policy blocking `eval`/`exec`/`shell=True`, per-node tool allowlists, recursion/stagnation/token breakers (8k/request, 50k/issue), kill switch | Implemented `[VERIFIED-IN-REPO]` ([Section 6](#6-security-controls), [Section 6.3](#63-agentic-governance-and-2026-cve-hardening)). Confidence: Medium |
| Audit logging | Append-only `rag_access_audit_log`, stated retention >=6 months, tamper-evident | Implemented per notes `[VERIFIED-IN-REPO]`; tamper-evidence mechanism and retention enforcement `[DATA NEEDED]` |
| Supply chain | Dependency version floors, AgBOM inventory (`policy://agbom`), pre-commit/CI quality gate emitting SHA-256 attestation | Implemented `[VERIFIED-IN-REPO]` ([Section 6.1](#61-pre-commit-and-ci-gate), [Section 6.3](#63-agentic-governance-and-2026-cve-hardening), [Section 8](#8-pre-commit--ci-quality-gate)). CVE identifiers in [Section 6](#6-security-controls) are `[UNVERIFIED]` here (not independently checked) |
| Test evidence | 351 passed, 2 skipped, 0 failed (cited in [Section 2](#2-key-numbers)) | `[UNVERIFIED]` as a point-in-time figure: no run date or commit. Re-run to confirm `[DATA NEEDED]` |

## Framework Mapping and Gaps
Target frameworks: EU AI Act, NIST AI RMF, ISO/IEC 42001. "Supports" means the feature can produce evidence toward an obligation; it does **not** mean the obligation is met.
| Project feature | EU AI Act | NIST AI RMF | ISO/IEC 42001 |
|---|---|---|---|
| Append-only audit log | Art. 12 record-keeping (supports; log content/retention fit for a given system classification `[DATA NEEDED]`) | Measure / Manage (supports, High) `[OPINION]` | Operational records (supports, Low) `[OPINION]` |
| Final Pull Request review (autonomous SDLC runs with `never_ask_approval`) | Art. 14 human oversight (partial: human review occurs at final PR merge, not mid-workflow) | Govern / Manage (supports, Medium) `[OPINION]` | Not mapped |
| AI-interaction disclosure and synthetic output marking | Art. 50 transparency (claimed in [Section 6](#6-security-controls); implementation location `[DATA NEEDED]`) | Not addressed | Not addressed |
| Kill switch (`TokenCircuitBreaker.set_blocked()`) | Not addressed | Manage 2.4 / 4.1 as cited by author `[UNVERIFIED]` | Not addressed |
| RBAC in database, injection/poisoning controls, AST policy | Art. 15 accuracy, robustness, cybersecurity (supports; no conformity assessment) | Measure / Manage (supports, Medium) `[OPINION]` | Not mapped |
| RAG Triad evaluation, eval reports ([Section 7](#7-model-evaluation-scoring--reporting)) | Art. 15 (partial) | Measure (supports, Medium) `[OPINION]` | Not mapped |
| QMS artifacts (`ISO/IEC 42001`, `EN 18286:2026`) | Art. 17 quality management | Govern | Clause-level mapping **Not addressed**; artifacts `[DATA NEEDED]` |
**Explicit gaps (Not addressed in this repo):**
- Art. 9 risk-management system and Art. 10 data governance (bias, representativeness): no documented process.
- Art. 11 / Annex IV technical documentation and Art. 13 instructions for use.
- Risk classification of the intended use (Annex III vs. not high-risk) `[DATA NEEDED]`.
- Conformity assessment, CE marking, EU database registration, post-market monitoring.
- Third-party/model-provider obligations (OpenAI, Google, Ollama models are external).
- ISO/IEC 42001 certification, Statement of Applicability, internal audit and management review.
- NIST AI RMF formal profile and Govern-function policies (roles, accountability).
- Privacy law (GDPR) and data-residency analysis.
- Regulatory dates and standards cited in [Section 6.3](#63-agentic-governance-and-2026-cve-hardening) (e.g. Art. 50 timing, `EN 18286:2026`, Implementing Decision 2026/2274, Dec 2027 Annex III deadline) are `[UNVERIFIED]`; confirm against the Official Journal before relying on them.
## Evidence Index
| Evidence | Location |
|---|---|
| Safeguard tests | `tests/test_safeguards_2026_daily.py`, `tests/test_agentic_ai_2026_updates.py`, `tests/test_enterprise_rag_guardrails_2026_v2.py`, `tests/test_security_guardrails_2026.py` (run commands in [Section 6.4](#64-safeguard-verification-drills)) |
| Quality gate and attestation | `python -m scripts.agent_quality_gate --staged --prove .pytest_cache/quality_proof.json` ([Section 6.1](#61-pre-commit-and-ci-gate)) |
| Threat to control table | [Section 6](#6-security-controls) below |
| Evaluation methods | [Section 7](#7-model-evaluation-scoring--reporting) below |
Reviewers: run the [Section 6.4](#64-safeguard-verification-drills) drills yourself; do not rely on figures quoted here.
## Limitations and Non-Claims
- **No certification:** not certified, audited or attested under ISO/IEC 42001, SOC 2, or any scheme; not CE-marked.
- **No legal compliance claim:** nothing here establishes compliance with the EU AI Act, GDPR or any regulation. Mapping above is engineering support only, not legal advice.
- **No independent security assessment:** no external penetration test, red-team or code audit is documented `[DATA NEEDED]`.
- **Self-reported metrics:** performance, cost (~65% lower), RAM (75%) and recall figures are author-reported `[UNVERIFIED]`.
- **LLM limits:** grounding gates and sanitizers reduce, not eliminate, hallucination and prompt injection.
- **Scope:** controls cover this repository's code paths; deployments, cloud configuration, key management and third-party model providers are out of scope.
- **Time-sensitive content:** CVE, regulation and standard references are dated and may be outdated or incorrect.
## Reference and Interview Notes
*Secondary material.* Everything below is the original study guide and cheatsheet, preserved unchanged in substance. "Section N" links in the tables above jump to it. Claims here follow the labels above: treat uncited figures as `[UNVERIFIED]`. Original title: "Enterprise Zero-Trust RAG & Autonomous SDLC: Interview Study Guide".
**Notes contents:** [1. Pitch](#1-pitch) · [2. Key Numbers](#2-key-numbers) · [3. Design Decisions](#3-design-decisions) · [4. Architecture](#4-architecture) · [5. MCP and Auth](#5-mcp--auth) · [6. Security Controls](#6-security-controls) · [7. Model Evaluation](#7-model-evaluation-scoring--reporting) · [8. Quality Gate](#8-pre-commit--ci-quality-gate) · [9. Glossary](#9-glossary)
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
A **stateful LangGraph state machine** orchestrates three CrewAI role agents, with Hermes skill memory for self-improvement. Each task runs on the cheapest model that can do it well.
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
Bound in `SDLCCrewOrchestrator` (`agent/workflow.py`); tiers are published in the AgBOM (`build_agbom()`: `"model_tiers": {"architect": "inherit", "auditor": "pro", "triager": "flash"}`).
| Crew role | Spec name | Tier | Backing subagent | Nodes |
|---|---|---|---|---|
| Principal SDLC Architect | `arch-synthesizer` | `inherit` | `PayloadPatchAgent` → `gpt-4o` (`SDLC_CODING_MODEL`) | `propose_patches`, `repair_patches` |
| Lead Security and AST Auditor | `cross-model-judge` | `pro` | `CrossModelJudgeSubagent` → Gemini Pro | `audit_patches` |
| Site Reliability and Pytest Triager | `test-triager` | `flash` | `TestTriagerSubagent` → Gemini Flash | `run_tests` |
- `inherit` = the primary/frontier model; `pro` = independent LLM-as-a-judge (PASS/FAIL, score 0.0–1.0, line references); `flash` = fast mechanical failure classification (compilation_error / assertion_failure / timeout + failing targets).
- Every task records `model_tier` in `CrewTaskOutput` → `state["crew_trace"]` (auditable per-tier routing; order `arch-synthesizer → cross-model-judge → test-triager`). Tests assert the routing.
#### LangGraph — Workflow Engine and State
`LangGraphSDLCWorkflow` compiles `StateGraph(AgentState)`: `initialize → propose_patches → apply_patches → audit_patches → run_tests → [repair_patches / rollback_patches] → synthesize_hermes_skill → finalize → END`.
- **State:** event, branch, patches, violations, judge verdict, triage summary, crew trace, Hermes artifacts, approval card, token breaker.
- **Tool privilege gates:** each node calls `PolicyEngine.verify_node_tool_privilege(node, tool)` (e.g. `propose_patches` needs `llm_propose`, `apply_patches` needs `workspace_write`, `finalize` needs `git_commit`).
- **Token budget:** `TokenCircuitBreaker`, 8k per request / 50k per issue.
- **Static policy gate:** `PolicyEngine.evaluate_patch()` runs AST safety and secret scanning before tests; unsafe code is never run by pytest.
- **Checkpointing:** `PostgresSaver` checkpoints every step, enabling resume and native `interrupt()` for human-in-the-loop.
- **Parallel verify** (`SDLC_PARALLEL_VERIFY=true`): auditor and triager run concurrently, gated by a clean static analysis.
- **Control flow:** audit pass → `run_tests`; audit fail or test fail → `repair_patches` → back to `apply_patches` (max `max_attempts`, default 3); rollback → restore pre-patch snapshots → END; tests passed or attempts exhausted → `synthesize_hermes_skill`.
#### CrewAI — Role Personas
`SDLCCrewOrchestrator` defines `CrewAgentSpec` objects (`name`, `role`, `goal`, `backstory`, `model_tier`) for the three roles above. Each node calls `self.crew.record_task(spec, task_name, summary)` to emit a `CrewTaskOutput` (`agent_name`, `role`, `model_tier`, `status`, `summary`). `hermes status` in the CLI reports each agent's tier.
#### Hermes — Self-Improvement and Memory
`HermesSkillSynthesizer` distills each resolved issue into two artifacts:
1. **SKILL.md** playbook at `.agent/skills/hermes-<issue-id>-<slug>/SKILL.md` (only if `SDLC_PERSIST_HERMES_SKILL=true`): YAML frontmatter per `agentskills.io`, includes judge score and triage summary so consumers know it was a *verified* fix.
2. **ShareGPT RL trajectory** for Atropos GRPO / vLLM: `reward = max(0.0, judge_score − repairs_used × 0.25)`, `token_efficiency_score = max(0.2, 1.0 − repairs_used × 0.2)`.
- **`initialize`:** `recall_relevant_skills()` matches issue tokens against `.agent/skills/hermes-*/SKILL.md` and primes the architect with up to 2 skills (`RECALLED HERMES SKILLS`).
- **`synthesize_hermes_skill`:** after tests pass, writes the skill (if enabled) and exports the trajectory.
- **Closed loop:** prior skills → faster correct patches → fewer repairs → higher reward → lower cost.
#### End-to-End Flow (one issue)
1. Webhook arrives → `initialize`: sanitize input (prompt-injection guard, ASI01), create branch `feature/AGENT-<n>-<slug>`, recall Hermes skills, set up `AgentState`.
2. `propose_patches` [architect]: LLM (`gpt-4o`) returns patch proposals + SHA-256 pin → `apply_patches`: write to sandbox, snapshot originals.
3. `audit_patches` [judge]: AST/secret policy gate + `evaluate_diff()` → verdict and score.
4. `run_tests` [triager]: pytest in sandbox + `classify_failure()`.
5. Failure → `repair_patches` → loop (max 3); rollback → restore snapshots → END.
6. `synthesize_hermes_skill` → `finalize`: build `ApprovalCard`, `interrupt()` on high-risk, then commit, push, open PR.
#### Approval and Human-in-the-Loop
`finalize` builds an `ApprovalCard` (`risk_tier`, `patch_sha256`), though the active SDLC GitHub webhook endpoint (`app/main.py`) enforces the `never_ask_approval` policy and never pauses for HITL approval; human oversight occurs only at final Pull Request review.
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
Scores every RAG response into a structured `RAGTriadScore` with diagnostics.
| Dimension | Measures | Calculation |
|---|---|---|
| **Context Relevance** | Query concepts present in retrieved chunks | `0.70 × term_coverage + 0.30 × avg_similarity` |
| **Faithfulness** | Claims grounded in authorized context | `0.40 × citation_validity + 0.60 × sentence_support` |
| **Answer Relevance** | Answer addresses the prompt | `0.80 × term_overlap + 0.20 × length_penalty` |
**Composite** (faithfulness weighted 1.5× to penalize hallucination): `(cr × 1.0 + faith × 1.5 + ar × 1.0) / 3.5`. **Status:** PASS = composite ≥ 0.70 and faithfulness ≥ 0.70; WARNING = both ≥ 0.45; else FAIL.
- **Context Relevance:** keywords = 3+ char non-stopword tokens; term coverage = share found in chunk text; avg similarity defaults to 0.80 if absent; clamped to [0, 1].
- **Faithfulness:** empty answer → 0.0; no context → 1.0 only if the answer admits it doesn't know, else 0.0. Citation factor = share of `[Doc: <Title>, Chunk <Index>]` citations with valid indices; sentence support = share of sentences with ≥40% of informative keywords in context.
- **Answer Relevance:** empty → 0.0; correct refusal with no context → 1.0; length penalty 0.5 if answer < 15 chars and not a refusal.
### 7.2 Grounding Gate — `app/main.py`
`enforce_grounding_gate()` runs after generation and before delivery in `/api/v1/query` and `/api/v1/query/stream`, also checking a similarity floor (`RAG_MIN_CONTEXT_SIMILARITY`, default 0.0). With `RAG_STRICT_GROUNDING_GATE=true`, a FAIL or sub-floor similarity returns `SAFE_REFUSAL_TEXT` and emits a `guardrail` SSE event.
### 7.3 RAG Scoring Reporting — `app/observability.py`
Each evaluation goes to an in-memory ring buffer (cap 1000), an OpenTelemetry span (`rag.triad.*`) and a structured log. `get_metrics_summary()` aggregates pass rate and averages by model. A `rag_access_audit` event records caller, roles, query hash, document IDs, chunk indices and `triad_status` for SOC 2 / EU AI Act traceability (a traceability aid, not a compliance claim).
### 7.4 Retrieval and Rerank Scoring
RRF in `app/db/manager.py` fuses dense and sparse ranks into `rrf_score`. `rerank_candidates` (`libs/utilities.py`) uses a cross-encoder `rerank_score`, or the deterministic fallback `base_sim × 0.5 + term_overlap × 0.35 + rrf × 0.15`; this feeds citation `similarity_score`.
### 7.5 Agent Diff Evaluation and 7.6 RL Reward — `agent/workflow.py`
- **Judge** (Gemini Pro, `JudgeVerdict`): `verdict`, `passed`, `score`, `line_references`, `findings`. Runs `PolicyEngine.evaluate_patch` (AST, secrets, scope) and forbidden-token scans (`eval(`, `exec(`, `__import__(`, secret patterns). `score = round(max(0.0, 1.0 − penalty), 2)`, 0.5 per violation. Runs in `audit_patches`, gating pass / repair / rollback.
- **Triage** (Gemini Flash, `TriageSummary`): `failure_category` (none / compilation_error / assertion_failure / timeout), `failing_targets`, `concise_summary`; runs in `run_tests`.
- **Trajectory** (`HermesTrajectoryRecord`, ShareGPT): `judge_score`, `repairs_used`, `reward = round(max(0.0, judge_score − repairs_used × 0.25), 3)`, `token_efficiency_score = round(max(0.2, 1.0 − repairs_used × 0.2), 2)`.
### 7.7 Repo Maturity and QC Reporting — `agent/workflow.py`, `agent/quality_control.py`
- `AutonomyMaturityEvaluator.evaluate_repository()`: 8 pillars (style, build, testing, docs, dev env, code quality, observability, security) → 0–100 → levels L1–L5 (L3 = production-grade floor).
- `QualityControlPipeline.evaluate_files()` → `QualityControlReport` (`passed`, `risk_tier`, `audit_id`, `findings`, `blocking_count`, `warning_count`, `checked_files`) with `QUALITY_GATE_PASSED` / `QUALITY_GATE_FAILED` feedback.
- `QualityProofAttestation` (via `--prove`): `audit_id`, `passed`, `risk_tier`, `target_ref`, `diff_sha256`, `checked_files`, counts, `standards`, `timestamp_utc`.
### 7.8 Incident Agent Replay Evaluation — `incident_agent/eval.py`
30 cases (10 seeded incidents × 3 permutations, each run 3 times), graded on tool selection, argument validity, final answer (root cause matches ground truth) and trajectory (step cap, no stuck loops). `Scoreboard` aggregates per-dimension pass rates and a failure taxonomy. On demand via `ReplayEvaluator.run_suite()`.
## 8. Pre-Commit & CI Quality Gate
### 8.1 Overview
A pip-installable, multi-language **pre-commit and CI quality gate** that blocks risky code (secrets, unsafe calls, lint errors) and produces a verifiable proof the check passed.
- **Languages:** Python, JS/TS, Dart, plus language-agnostic secret checks. **Integration:** pre-commit hook, reusable GitHub Actions workflow, or CLI. **Output:** text, JSON, SARIF 2.1.0 (GitHub Code Scanning), attestation file. **Consumers:** `enterprise-rag-pgvector-rbac`, `poc`, `abyssium-studio`.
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
1. **Select files:** paths, `--staged`, `--commit REF` or `--diff-base REF`. 2. **Scope check:** reject files outside allowed prefixes. 3. **Universal checks:** secrets, cloud keys, private keys, connection strings, merge-conflict markers. 4. **Language checks:** Python syntax and Ruff; JS/TS `eval()`; Dart analysis. 5. **Result:** exit `0` with no blocking findings, else `1`.
**Diff-only mode** (CI): only changed lines are checked, so legacy debt doesn't block new work.
### 8.3 Rules
All rules are **Blocking**. `GIT-001` merge-conflict markers · `SEC-001` AWS access key IDs · `SEC-002` GitHub tokens · `SEC-003` private key PEM headers · `SEC-004` AWS secret keys · `SEC-005` hardcoded API keys/auth tokens · `SEC-006` DB URLs with credentials · `SCOPE-001` file outside allowed prefixes · `PY-SYNTAX` Python syntax errors · `RUFF-*` Ruff lint/security findings · `JS-001` unsafe `eval()` in JS/TS · `DART-ANALYZE` `dart analyze` errors.
**Suppression:** `# quality-gate:allow` (or `# gitleaks:allow`) on the same line for false positives.
### 8.4 Usage
```bash
quality-gate [paths...] [--staged] [--commit REF] [--diff-base REF] [--allow-prefix PREFIX] [--no-ruff] [--prove PATH] [--json] [--sarif]
pip install "quality-gate[python] @ git+https://github.com/Kenono2000/quality-gate.git@main"
```
Flags: `--staged` staged changes · `--commit REF` one commit · `--diff-base REF` everything since a base · `--allow-prefix` restrict paths (repeatable) · `--no-ruff` skip Ruff · `--prove PATH` write attestation JSON · `--json`/`--sarif` structured output.
```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Kenono2000/quality-gate
    rev: main
    hooks:
      - id: quality-gate
# GitHub Actions
jobs:
  gate:
    uses: Kenono2000/quality-gate/.github/workflows/reusable-quality-gate.yml@main
    with: { paths: ".", diff-only: true, python-version: "3.11", enable-ruff: true }
```
### 8.5 Outputs
- **Text:** `[quality-gate] PASSED | files=2 | langs=python,typescript | blocking=0 | warnings=0`
- **`--prove`:** SHA-256 of file paths and contents, timestamp, file count, pass/fail counts. **`--sarif`:** SARIF 2.1.0 with file/line numbers in GitHub Code Scanning.
### 8.7 Roadmap
*Planned, not yet implemented:*
| Feature | Goal |
|---|---|
| Policy files (`--policy`, `.quality-gate.yaml`) | Declarative policy instead of hardcoded scope rules |
| Runtime agent gate (`--stdin`) | Check agent patches before they reach disk |
| `--strict-allow` | Flag new suppressions in diffs |
| Signed attestations | Record caller identity and policy hash in the proof |
| Fail-closed mode (`--strict`) | Exit non-zero if `ruff`/`dart` is missing instead of skipping |
| Built-in agentic sink AST rules | Block `exec`, `eval`, `shell=True`, unsafe `pickle`/`msgpack`, SSRF literals even with `--no-ruff` (OWASP `ASI05` / `CVE-2026-33017`) |
| HITL escalation verdict (`Severity.ESCALATE`) | Exit `2` + `approval_required: true` + `patch_sha256` pinning for high-risk paths (EU AI Act Art. 14 / `ASI09`) |
| Hash-chained audit attestations | `--prove` gains `policy_sha256`, `actor_id`, `prev_proof_sha256` chain, optional HMAC/Sigstore signing (EU AI Act Art. 12) |

## 9. Glossary
| Term | Meaning |
|---|---|
| **AgBOM** | Agent Bill of Materials: inventory of agent tools, policies, and models |
| **`ApprovalCard`** | Approval record with risk tier and pinned `patch_sha256` |
| **AST** | Abstract Syntax Tree: parsed code structure used by the policy gate to block unsafe calls |
| **Attestation** | Signed-style proof file (`--prove`) that the quality gate passed on a given diff |
| **BM25** | Keyword-based ranking function used as the sparse half of hybrid search |
| **Checkpointer** | Persists graph state each step (PostgreSQL) for resume and interrupts |
| **Circuit breaker** | Hard token budget (8k/request, 50k/issue) with a kill switch |
| **`code_verifier` / `code_challenge`** | PKCE secret and its SHA-256 hash (see 4.2) |
| **Confused deputy** | A service tricked into using its authority for the wrong party; mitigated by token audience binding (RFC 8707) |
| **Corpus poisoning** | Planting malicious or false content in the documents that get ingested |
| **CrewAI** | Framework for role-based agent teams |
| **Cross-encoder** | Model that scores query and chunk pairs together to rerank results |
| **CVE** | Common Vulnerabilities and Exposures identifier (2026 IDs here are `[UNVERIFIED]`) |
| **DNS rebinding** | Attack that points a trusted hostname at an internal address; blocked by host/origin allowlist |
| **EU AI Act** | EU regulation on AI; Art. 12 record-keeping, Art. 14 human oversight, Art. 50 transparency |
| **Fail closed** | On error or missing permission, deny access instead of allowing it |
| **Faithfulness** | RAG Triad dimension: are claims supported by authorized context (anti-hallucination) |
| **GIN** | Generalized Inverted Index in PostgreSQL; here used to pre-filter chunks by `allowed_roles` |
| **Grounding gate** | Check that refuses answers not supported by retrieved context |
| **`halfvec`** | pgvector 16-bit float vector type that halves storage |
| **Hermes** | Self-improvement layer: writes reusable `SKILL.md` playbooks and RL trajectories |
| **HITL** | Human-in-the-Loop: a person must approve high-risk actions |
| **HMAC** | Keyed hash used to detect tampering with state and cookies |
| **HNSW** | Approximate nearest-neighbor index for fast vector search |
| **ISO/IEC 42001** | AI management system standard (certifiable; this project is not certified) |
| **JWKS** | Public keys published by an identity provider for verifying tokens |
| **LangGraph** | Framework for stateful, checkpointed agent graphs |
| **LLM-as-a-judge** | A separate model that scores or verifies another model's output |
| **Manifest pinning** | Hashing (SHA-256) tool definitions so tampering (tool poisoning) is detected |
| **Matryoshka embeddings** | Embeddings that can be truncated (3072→1536 dims) with little quality loss |
| **MCP** | Model Context Protocol: standard for connecting AI clients to tools |
| **Model tier** | `inherit` (frontier), `pro` (judge), `flash` (fast triage) routing of tasks to models |
| **NIST AI RMF** | NIST AI Risk Management Framework (Govern, Map, Measure, Manage) |
| **OpenTelemetry (OTel)** | Standard for traces and metrics |
| **OWASP ASI** | OWASP risk categories for agentic AI systems (ASI01–ASI10) |
| **pgvector** | PostgreSQL extension for vector similarity search |
| **PKCE** | Proof Key for Code Exchange: binds login start to token exchange |
| **Prompt injection** | Malicious text that tries to override model instructions |
| **Provenance tier** | Chunk trust label (`verified` or `quarantined`) assigned at ingestion |
| **QMS** | Quality Management System |
| **RAG Triad** | Context relevance, faithfulness, and answer relevance checks |
| **RAG** | Retrieval-Augmented Generation: the LLM answers using retrieved documents as context |
| **RBAC** | Role-Based Access Control: permissions granted by user role |
| **Recall starvation** | A vector search returns too few results because most candidates are filtered out afterward |
| **RFC 9728** | OAuth Protected Resource Metadata (`/.well-known/oauth-protected-resource`) used for discovery |
| **RLS** | Row-Level Security: database rules that filter rows per user |
| **RRF** | Reciprocal Rank Fusion: merges ranked lists from different searches |
| **SARIF** | Static Analysis Results Interchange Format (2.1.0) for code-scanning findings |
| **ShareGPT / GRPO / Atropos** | Conversation data format and RL training tools used for trajectory export |
| **SOC 2** | Audit framework for service-organization controls; referenced, not claimed |
| **SSRF** | Server-Side Request Forgery: tricking a server into calling internal or unintended URLs |
| **TOCTOU** | Time-of-check to time-of-use: approved content changed before it is applied; prevented by hash pinning and re-audit |
| **Token audience** | The intended recipient (client ID) a token was minted for; checked on verification |
