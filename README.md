# 🛡️ Enterprise Zero-Trust RAG (pgvector + RBAC)
**One-liner:** A production RAG platform that enforces role-based access control *inside PostgreSQL, before vector ranking* — so restricted chunks never reach app memory or the LLM prompt — plus guarded autonomous SDLC and incident agents.
> Companion toolkit: [`quality-gate`](../quality-gate/README.md) supplies the shared contracts, AST policy, and runtime governance used here.
## Why it exists
- **Problem:** filtering vector results in Python *after* retrieval causes **recall starvation** (top-k misses valid docs) and leaks restricted data into the app/prompt.
- **Fix:** push RBAC into the SQL pre-filter, make every default fail-closed, and guard the agents that run on top.
## Architecture (simple flow)
```
OAuth 2.0 PKCE / JWKS  →  FastAPI + FastMCP  →  PostgreSQL + pgvector  →  Hybrid RAG + grounding  →  SDLC / Incident agents
   (stateless, signed)      (RBAC, 429s)        (in-DB RBAC pre-filter)    (citations + triad)        (budgets, HITL)
```
![Zero-Trust Enterprise AI Control Planes](images/Zero-Trust_Enterprise_AI_Control_Planes.png)
## Core design decisions (and why)
| Decision | What it does | Why it matters |
|---|---|---|
| **In-DB RBAC pre-filter** | `WHERE d.allowed_roles ?\| $2::text[]` before `ORDER BY` similarity, backed by a `jsonb_ops` GIN index | Unauthorized rows never enter ranking or RAM; `jsonb_ops` (not `jsonb_path_ops`) is what accelerates `?\|` |
| **`halfvec(1536)` + iterative HNSW** | 16-bit vectors; HNSW `iterative_scan = 'relaxed_order'` | ~50% vector RAM savings (~75% with truncation), zero recall starvation on narrow roles |
| **Single-pass SQL RRF** | Dense (`halfvec`) + sparse (`tsvector`) merged with Reciprocal Rank Fusion (`k=60`) in one CTE | The two scores have incompatible scales; rank fusion is scale-free and one round-trip |
| **Empty-role short-circuit** | Empty roles return `[]` without touching the DB pool | Fail-closed and cheap |
| **Multi-tenant isolation** | `tenant_id` + PostgreSQL RLS (`app.current_tenant_id`) | Strict tenant boundaries on every query path |
| **Loop-scoped async pools** | Cache the pool per running event loop | Prevents `Event loop is closed` across Streamlit reruns |
| **Strict Pydantic v2** | `extra="forbid"` on all REST/MCP/JWT models | Unknown fields rejected (422); secure by default |

**The centerpiece SQL:**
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
## Security & guardrails
- **Identity:** OAuth 2.0 PKCE + stateless HMAC-signed sessions (15-min idle / 12-h max), JWKS RS256 verification with `issuer=iss` binding, strict `UserClaims`.
- **RBAC:** one canonical `sanitize_roles_for_query()` used across pgvector, all cloud adapters, shared memory, and REST/MCP paths; `@secured_mcp_tool` + `require_roles()` guards.
- **Zero AST dynamic execution:** no `eval`/`exec`/`compile`/`__import__`/`os.system`/`pickle.loads` (scanned via `quality_gate.ai_governance.ast_policy`).
- **Prompt-injection defense:** retrieved chunks are untrusted — fenced with source tags, `PromptInjectionGuard` sanitizes, `GroundingGuardrail` rejects answers without verifiable `[Doc, Chunk]` citations.
- **Agent brakes:** 60 req/min rate limit, 8K/request + 50K/issue token circuit breakers (DB ledger), 12-step loop cap, repeat-tool guard, `is_blocked` emergency kill switch, hard `asyncio.wait_for` timeouts.
- **Output governance:** moderation, PII redaction, domain disclaimers (`healthcare`/`legal`/`financial`), and `X-AI-Generated` / `X-AI-Model` provenance headers.
## Subsystems
- **Hybrid ingestion & RAG:** 64KB SHA-256 de-dup (unchanged files skipped), contextual chunk headers, 800-token chunks, batch embeddings with backoff, RRF hybrid search, optional CrossEncoder re-rank, `reorder_chunks_extremities()` anti-"lost in the middle", `thinking_budget` context scaling (up to 32K).
- **RAG Triad evaluator:** Context Relevance / Faithfulness / Answer Relevance; `PASS ≥ 0.70`, `WARNING ≥ 0.45`, else `FAIL`.
- **FastMCP gateway:** Streamable HTTP, RFC 9728 metadata, RFC 8707 resource binding, strict schemas, rate limiter + token breakers.
- **Observability:** OpenTelemetry (OTLP gRPC + Azure App Insights) with `rag_triad_evaluation` / `rag_access_audit` spans, plus audit tables.
- **Autonomous SDLC:** LangGraph `PostgresCheckpointSaver` (time-travel replay), CrewAI tiered roles (`arch-synthesizer` / `cross-model-judge` / `test-triager`), Hermes skills — runs under `autonomous_pr_review` (bounded by AST checks + tests).
- **Incident investigator:** fixed triage pipeline escalating to a 12-step Reason-Act-Observe loop; 6 read-only MCP tools; logs/metrics/changes analysts; `oncall-lead` HITL approval before rollback or flag-flip.
- **Multi-cloud:** `RETRIEVAL_BACKEND` switches between `pgvector` / `azure` / `gcp` / `databricks`; all adapters share the `VectorSearchProvider` protocol and `sanitize_roles_for_query()`.
## Tech stack
Python · FastAPI · FastMCP · Streamlit · PostgreSQL 18 + pgvector · OpenTelemetry · LangGraph · CrewAI · OAuth 2.0 PKCE / JWKS · Docker Compose / Kubernetes.
## Testing
- `python -m pytest -W error` → **390 passed, 1 skipped, 0 warnings** (hermetic: `conftest.py` pins deterministic env).
- `tests/test_architectural_invariants.py` pins the six invariants (in-DB RBAC, empty-role short-circuit, structural subtyping, loop-scoped pools, strict Pydantic, zero AST execution).
## Interview Q&A
| Question | Answer |
|---|---|
| Why filter in the DB instead of Python? | Post-filtering top-k causes recall starvation and leaks restricted data into RAM/prompt. The pre-filter excludes rows before ranking. |
| Why `jsonb_ops` over `jsonb_path_ops`? | `jsonb_path_ops` only speeds up containment (`@>`); `?\|` needs `jsonb_ops`. |
| Why RRF for hybrid search? | Dense and sparse scores are on different scales; rank-based fusion avoids distortion. |
| How do you stop an agent looping or overspending? | Rate limit + token budgets + step cap + repeat guard + kill switch. |
| Why autonomous SDLC but HITL in incidents? | SDLC runs on an isolated branch/PR bounded by tests; incident remediation mutates live production, so it defaults read-only and needs approval. |
| How do you defend against poisoned documents? | Treat chunks as untrusted: fence with source tags, sanitize, and require verifiable citations. |

## Key numbers
~75% vector RAM savings · 60 req/min · 8K/req & 50K/issue token budgets · 12-step cap · **390 tests pass** · AMM maturity **106/100 (Level 5)**.
## 2.c Multi-Tenant, Revocation and Adversarial Threat Matrix
| Threat Vector | Enforcement & Design Boundary | Known Limit / Scale-Out Trade-Off | Test Coverage |
|---|---|---|---|
| Cross-Tenant + Role Leakage | Fail-closed `sanitize_roles_for_query()` + `WHERE d.allowed_roles ?| $2::text[]` before vector ranking; empty roles short-circuit to `[]` without hitting the DB pool across all 4 engines. | Current schema models tenant/role boundaries inside `allowed_roles` JSONB; at high tenant count, partition `document_chunks` by `tenant_id` for physical isolation. | `tests/test_security_rbac.py`, `tests/test_role_sanitization_contract.py` |
| Token Expiry & Worker Revocation | Stateless OAuth 2.0 PKCE + HMAC-signed sessions (15-min idle / 12-h max) + JWKS RS256 verification requiring `exp`, `iat`, `sub`, `iss`, `aud`. | Stateless JWT validation scales across workers with zero Redis; mid-TTL revocation relies on short token lifetimes (or a shared `jti` denylist / `token_managed_limits.is_blocked`). | `tests/test_auth.py`, `tests/test_mcp_auth.py` |
| Indirect Prompt Injection | Retrieved chunks fenced with source tags, `PromptInjectionGuard` sanitizes, `GroundingGuardrail` rejects answers without verifiable `[Doc, Chunk]` citations; `extra="forbid"` MCP tool schemas. | Regex/structural quarantine catches known directive/DOM smuggling; novel semantic jailbreaks bounded by read-only default tools and groundedness checks. | `tests/test_safeguards_2026_daily.py`, `tests/test_agentic_ai_2026_updates.py` |
## 7.c Verification and 2026 Safeguards Matrix
| # | Safeguard / Standard | Control & Module | Test Coverage | Pass Condition |
|---|---|---|---|---|
| 1 | **2026 Daily Safeguards Regression** | `tests/test_safeguards_2026_daily.py` (CVE-2026-118667, CVE-2026-59950/59951, CVE-2026-52869, CVE-2026-148943/77625/95858/82400) | `tests/test_safeguards_2026_daily.py` | All daily safeguard tests pass |
| 2 | **Unpatched `orjson` & Compromised MCP (`CVE-2026-120505`/`120506`, `zotero-mcp-server 0.18.1`/`0.18.2`)** | `ASTPolicyGate` (`DEP001`) + `SupplyChainAuditGate.scan_manifest` (`DEP002`) | `tests/test_safeguards_2026_daily.py` | Direct `orjson` imports and vulnerable/compromised lockfile pins flagged |
| 3 | **JWKS Issuer & `aud` Binding (`CVE-2026-67532`, `CVE-2026-115413`)** | `app/auth/jwks.py::verify_jwt_token` (`issuer=iss`) + `app/mcp/gateway.py::validate_mcp_token_binding` | `tests/test_safeguards_2026_daily.py` | Untrusted `iss` rejected pre-JWKS; mismatched `aud` rejected |
| 4 | **Shell Bypass, Hidden HTML & Relay Egress (`CVE-2026-149833`, GitLab `ai-context`, Zenity)** | `PolicyEngine.validate_shell_command`, public egress relay hosts, `PromptInjectionSanitizer` (`hidden_html_injection`) | `tests/test_safeguards_2026_daily.py` | `${_@P}`, `display:none`/`ai-context`, and relay hosts blocked |
| 5 | **NIST SI RMF 2.0 & EU AI Act (`SP 2400-101.ipd`, `EN 18286:2026`, `ISO/IEC 27090:2026`)** | `build_agbom()` (`human_override_telemetry`, `NIST-SP-2400-101.ipd`) | `tests/test_safeguards_2026_daily.py` | `agbom_sha256` + all standards and `human_override_telemetry` present |
| 6 | **MCP Stdio/CSRF, OAuth Discovery & LangChain Deser (`CVE-2026-90898`, `105697`, `148796`, `115563`, `34070`, `44843`)** | `validate_mcp_stdio_registration()`, `validate_mcp_origin()` (`Sec-Fetch-Site`/form CSRF), `validate_oauth_server_metadata()`, `ASTPolicyGate` (`AST011`) | `tests/test_safeguards_2026_daily.py` | Unauth/shell stdio, cross-site/form CSRF, cross-origin OAuth endpoints, `load_prompt`/`allowed_objects='all'` blocked |
| 7 | **Compose/SQL RCE, Delegated Identity Escalation, Opaque Handoffs & EU CRA (`CVE-2026-150649`, `150496`, `ASI07`/`ASI10`, `EU-CRA-2026`)** | `validate_sql_safety()`, `validate_compose_security()`, `validate_delegated_agent_spec()`, `validate_inter_agent_message()`, `generate_agbom()` | `tests/test_safeguards_2026_daily.py` | `COPY FROM PROGRAM`, wildcard Compose DB/hardcoded pass, non-admin secret/unpinned skill/MCP refs, opaque handoffs, unallowlisted peers blocked; `EU-CRA-2026` in AgBOM |
| 8 | **MCP Toolbox Auth, Deeplink UI Misrepresentation, LangGraph Webhook/Cache CVEs & CBAC (`CVE-2026-115487`, `149027`, `55235`/`55236`, `14742`)** | `validate_mcp_tool_auth_posture()`, `validate_mcp_install_uri()`, `validate_webhook_target()`, `filter_tools_for_phase()`, `SupplyChainAuditGate` (`DEP003`–`DEP005`) | `tests/test_safeguards_2026_daily.py` | Unauth/non-OAuth privileged MCP overrides, tab-padded/double-encoded deeplinks, relative/loopback webhooks, vulnerable `genai-toolbox`/`langgraph-api`/`langgraph` pins, tainted write tools blocked |
| 9 | **LangGraph SDK Auth Decorator Bypass (`CVE-2026-104873`)** | `app/main.py` (`/api/v1/documents` fails closed `401` when `REQUIRE_GOOGLE_AUTH=true`), `uv.lock` (`langgraph-sdk` pin audited) | `tests/test_safeguards_2026_daily.py` | Auth-required endpoints return `401` without token and `uv.lock` pin verified |
| 10 | **OWASP ASI01–ASI10 Agentic Security** | ASI01 LangGraph `initialize()` input guardrail; ASI02 SSRF; ASI03 node-level least privilege; ASI04 AgBOM; ASI06 quarantined-chunk fencing; ASI07 opaque inter-agent blobs; ASI08 stagnation circuit breaker; ASI09 HITL patch digest pinning; ASI10 unallowlisted peer agents | `tests/test_agentic_ai_2026_updates.py`, `tests/test_safeguards_2026_daily.py` | All ASI01–ASI10 guardrail tests pass |
## Quick start
```bash
pip install -r requirements.txt
python -m pytest -W error -v          # 1. test suite
docker compose up -d                   # 2. PG18 + pgvector (auto-loads schema.sql)
python -m uvicorn app.main:app --port 8000   # 3. FastAPI + FastMCP (/mcp)
python -m streamlit run streamlit_app.py     # 4. Streamlit UI (:8501)
python -m agent status                 # 5. SDLC CLI
```
