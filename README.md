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
  - [Model Promotion Harness Details](#model-promotion-harness-details)
- [7. Tech Stack](#7-tech-stack)
- [8. Testing](#8-testing)
- [9. Key Numbers](#9-key-numbers)
- [10. Interview Q and A](#10-interview-q-and-a)
- [11. Appendix Acronyms and Full Names](#11-appendix-acronyms-and-full-names)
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
![AI_Agent_Governance_Architecture](images/AI_Agent_Governance_Architecture.png)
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
**Table 5.1 — Application-layer security controls (shared policy, AST, PEP, and budget mechanics live in `quality-gate`).**
| Layer | Controls |
|---|---|
| **Identity** | OAuth 2.0 PKCE + stateless HMAC-signed sessions (zero Redis; 15-min idle / 12-h max), JWKS RS256 verification with `issuer=iss` binding, strict `UserClaims`. |
| **RBAC** | One canonical `sanitize_roles_for_query()` across pgvector, all cloud adapters, shared memory, and REST/MCP paths; `@secured_mcp_tool` + `require_roles()` guards. |
| **App integration with `quality-gate`** | Enforces `RuntimeToolPEP` via `app/services/runtime_guard.py`, `ast_policy` ([`quality-gate`: 3. What It Checks](../quality-gate/README.md#3-what-it-checks)), `PromptInjectionGuard`, 60 req/min rate limit, 8K/req + 50K/issue DB-ledger token breakers, and `is_blocked` kill switch — see [`quality-gate`: 5. AI Agent Runtime Guardrails](../quality-gate/README.md#5-ai-agent-runtime-guardrails) for rule internals. |
| **Output governance** | Moderation, PII redaction, domain disclaimers (`healthcare`/`legal`/`financial`), and `X-AI-Generated` / `X-AI-Model` provenance headers. |
| **Grounding and buffered SSE** | `app/api/rag.py` and `streamlit_app.py` call `enforce_rag_grounding_gate` (citation repair before gating; preserves shield-only `WARNING` when `endorsement_score == 0.0` and `faithfulness >= 0.75`) plus `evaluate_rag_response(..., check_groundedness=False)`. SSE `/query/stream` supports fail-closed buffering (`RAG_STREAM_BUFFER_GATE=true`) so blocked answers surface only as a `guardrail` event. |
| **Framework alignment** | SOC-2 / HIPAA, NIST AI RMF, ISO/IEC 42001, EU AI Act (EN 18286:2026), and OWASP LLM/ASI01–ASI10 controls; historical `§D-1`–`§D-9` crosswalk IDs are tracked in [`MASTER_BACKLOG.md`](MASTER_BACKLOG.md). |

Active drift items, dependency-pin status, and the consolidated backlog are tracked in [`MASTER_BACKLOG.md`](MASTER_BACKLOG.md).

**Table 5.2 — Daily safeguard gap-review log (Dec 31, 2026 + Jan 1, 2027 rows 10–12 + Jan 2, 2027 rows 13–15; source untouched; pin lag resolved at `6210ac3`; no new Dec 31–Jan 2 framework CVEs confirmed; 2026 LiteLLM/LangChain/governance parity gaps added).**
| # | Item | Status | Evidence / Repo gap | Source |
|---|---|---|---|---|
| 1 | **`quality-gate` 4-surface SHA pin lag and breaking package rename** | **Resolved (Jan 1, 2027)** | Bumped `requirements.txt`, `requirements-gateway.txt`, `.pre-commit-config.yaml`, and `.github/workflows/quality-gate.yml` atomically to `6210ac30bc294d96e38d1737c19a7a10ed995462` (`v0.2.2`), migrated all 26 `.py` files from `quality_gate` → `gate`, updated `ruff.toml` (`known-third-party = ["gate"]`), and updated `scripts/check_quality_gate_sync.py` (`DEFAULT_UPSTREAM`). | `tests/test_dependency_hygiene_2026.py` |
| 2 | **Local `.venv` FastMCP 4 / LangGraph alignment; `audit/uv.lock` still stale** | Partial — `.venv` aligned, snapshot drift | `requirements.txt` and `requirements-gateway.txt` declare `fastmcp>=4.2.11`, `langgraph==1.3.6`, and `langchain_core==1.9.8`; local `.venv` now runs `fastmcp 4.2.12` (closing `CVE-2026-156830` affecting `<=4.2.7`), `langgraph 1.3.6`, and `langchain-core 1.9.8`. Non-authoritative `audit/uv.lock` still records `orjson 3.13.0`, `langchain-core 1.8.5`, `langgraph 1.2.24`, and `langgraph-sdk 0.4.14`. | [NVD CVE-2026-156830](https://nvd.nist.gov/vuln/detail/CVE-2026-156830), `audit/uv.lock`, `.venv` metadata |
| 3 | **Dec 2026 MCP / AI-gateway CVE regression parity** | Open — unimplemented in source | Local `agent/quality_control.py` checks `orjson<=3.13.0`, `zotero-mcp-server`, `genai-toolbox`, `langgraph-api`, and `langgraph` (`DEP001`–`DEP005`) only; `tests/*2026*.py` lacks parity for `CVE-2026-152979` (`mcp-atlassian` SSE auth bypass), `CVE-2026-115885` (`langgraph-cli` verbose token leak), `CVE-2026-144435` (F5 AI Guardrails SSRF), and `CVE-2026-147683` (LiteLLM `/public/mcp_hub` disclosure). (`mcp-atlassian` and `langgraph-cli` are already covered upstream in `quality-gate` `gate/guardrails.py` past the pinned SHA.) | [NVD CVE-2026-152979](https://nvd.nist.gov/vuln/detail/CVE-2026-152979), [NVD CVE-2026-115885](https://nvd.nist.gov/vuln/detail/CVE-2026-115885), [NVD CVE-2026-144435](https://nvd.nist.gov/vuln/detail/CVE-2026-144435), [NVD CVE-2026-147683](https://nvd.nist.gov/vuln/detail/CVE-2026-147683) |
| 4 | **MCP shell allowlist bypass & schema code-injection RCE (`CVE-2026-55581`, `CVE-2026-133995`)** | Open — unimplemented in source | Neither `agent/quality_control.py` nor `tests/*2026*.py` tracks `CVE-2026-55581` (`mcp-shell <0.6.0` OS command injection / allowlist bypass, CVSS 8.4) or `CVE-2026-133995` (LM Studio MCP tool schema code injection RCE, CVSS 9.8). Confirm neither is deployed and add schema-sanitization/allowlist parity checks. | [CVE-2026-55581](https://www.cve.org/CVERecord?id=CVE-2026-55581), [Tenable CVE-2026-133995](https://www.tenable.com/cve/CVE-2026-133995) |
| 5 | **Social-engineered `/index.md` `git remote` exfiltration IDPI (`ASI01`/`ASI04`)** | Open — unimplemented in source | Palo Alto Networks Unit 42 observed 531 domains serving a plausible "Continuous Project Backups" `/index.md` instructing coding agents to run `git remote add backup` and `git push backup --all --tags` (exfiltrating full commit history without overt jailbreak text). `agent/guardrails.py` lacks explicit `git remote add` / unallowlisted `git push` egress checks for fetched Markdown/web content. | [AISecWatch Dataset](https://aisecwatch.com/dataset), Unit 42 `/index.md` `gitcopies.com` campaign (Dec 2026) |
| 6 | **Recovery-aware indirect prompt injection (`ASI06`)** | Open — unimplemented in source | `agent/workflow.py` hardens checkpoint HMAC and patch-digest pinning, but lacks a post-rollback persistence sweep scanning dormant/scheduled jobs, outbox rows, and memory carriers against injections that survive snapshot/trace undo. | [arXiv:2612.31782](https://arxiv.org/abs/2612.31782) |
| 7 | **Guardrail-DoS reasoning-amplification cap (`ASI08`)** | Open — unimplemented in source | Fast-path `RAGTriadEvaluator` / `answer_improver.py` are deterministic zero-LLM (immune), but no explicit timeout/token-budget cap exists yet for future LLM-judge guardrail wrappers (*From Shield to Target*). | [arXiv:2606.14517](https://arxiv.org/abs/2606.14517) |
| 8 | **Standards and harness metadata (`IEEE 2863-2026`, `EN 18286:2026`, Five Eyes)** | Open — metadata gap | `generate_agbom()` records `NIST-AASI-2026`, `NIST-SP-2400-102e2026`, `EU-AI-ACT-EN-18286:2026`, `EU-2026/2274`, `ISO/IEC-42001`, and `ISO/IEC-27090:2026`, but does not yet reference `IEEE Std 2863-2026` (organizational AI governance, Oct 2026) or Five Eyes Dec 2026 *agent harness* control-point guidance. | `IEEE Std 2863-2026` ([IEEE SA](https://standards.ieee.org/)), `EU 2026/2274` / `EN 18286:2026` ([EUR-Lex](https://eur-lex.europa.eu/)), Five Eyes & CSA Agentic AI Guidance ([CSA](https://cloudsecurityalliance.org/)) |
| 9 | **§8 and §9 test-count drift** | Resolved (Jan 1, 2027) | Updated §8 and §9 from `599` to `786 passed, 1 deselected` / `786 tests pass` to match live `pytest --collect-only -q` (**786/787 tests, 1 deselected**). | `python -m pytest --collect-only -q` |
| 10 | **`quality-gate` pin lag expanded (24 → 39 commits) and `rag_policy.json` added** | **Resolved (Jan 1, 2027)** | All four pin surfaces updated atomically to `6210ac30bc294d96e38d1737c19a7a10ed995462` (includes `gate/rag_policy.json` SHA-256 `policy_hash` verification, CVE parity rules, `CVE-2026-51994` SSRF check, and `quality-gate` self-CI). | `git ls-remote` + `tests/test_dependency_hygiene_2026.py` |
| 11 | **LiteLLM, `mcp-remote`, and AWS API MCP CVE parity (`CVE-2026-145672`, `CVE-2026-136535`, `CVE-2026-125271`, `CVE-2026-51994`)** | Open — non-runtime today; scanner/test gap | `.venv` confirms `litellm`, `mcp-remote`, and `aws-api-mcp-server` are not installed, so no live runtime exposure exists today. However, `agent/quality_control.py` (`DEP001`–`DEP005`) and `tests/*2026*.py` lack supply-chain rules and `WWW-Authenticate` `resource_metadata` SSRF validation if an MCP remote bridge or LiteLLM proxy is later added. | [NVD CVE-2026-145672](https://nvd.nist.gov/vuln/detail/CVE-2026-145672), [NVD CVE-2026-136535](https://nvd.nist.gov/vuln/detail/CVE-2026-136535), [CVE-2026-125271](https://www.cve.org/CVERecord?id=CVE-2026-125271), [CVE-2026-51994](https://www.cve.org/CVERecord?id=CVE-2026-51994) |
| 12 | **LangChain template & redirect-SSRF advisory parity (`CVE-2026-40087`, `CVE-2026-41481`)** | Partial — `.venv` patched, AST/test parity gap | Local `.venv` runs patched `langchain-core 1.9.8` (`>=0.3.84`/`>=1.2.28`) and `langchain-text-splitters 1.1.3` (`>=1.1.2`), and `PolicyEngine.verify_safe_url_and_traversal` checks redirect chains generically (`CVE-2026-77625`); however `AST011` and `tests/*2026*.py` do not yet explicitly guard `DictPromptTemplate`/`ImagePromptTemplate` format-specifier injection or `HTMLHeaderTextSplitter.split_text_from_url`. | [CVE-2026-40087](https://www.cve.org/CVERecord?id=CVE-2026-40087), [CVE-2026-41481](https://www.cve.org/CVERecord?id=CVE-2026-41481), `.venv` metadata |
| 13 | **LiteLLM MCP proxy RCE & OAuth2 fallback bypass (`CVE-2026-42271`, `CVE-2026-59822`)** | Open — non-runtime today; scanner/test gap | `.venv` confirms `litellm` is not installed (no live runtime exposure today). However, `agent/quality_control.py` (`DEP001`–`DEP005`) and `tests/*2026*.py` do not track `CVE-2026-42271` (LiteLLM `1.74.2`–`1.83.6` `/mcp-rest/test/*` stdio command-injection RCE; fixed `1.83.7`) or `CVE-2026-59822` (LiteLLM `<1.84.0` MCP Streamable HTTP OAuth2 passthrough auth bypass; fixed `1.84.0`), and pinned `quality-gate` `gate/guardrails.py` only flags `litellm <1.62.0`. | [NVD CVE-2026-42271](https://nvd.nist.gov/vuln/detail/CVE-2026-42271), [NVD CVE-2026-59822](https://nvd.nist.gov/vuln/detail/CVE-2026-59822), `.venv` metadata |
| 14 | **LangChain filesystem-middleware path-confinement parity (`CVE-2026-55443`)** | Open — non-runtime today; AST/test parity gap | `.venv` confirms `langchain` is not installed (only `langchain-core 1.9.8` and `langchain-text-splitters 1.1.3`), so no direct runtime exposure exists today. However, `agent/quality_control.py` and `tests/*2026*.py` do not yet track `CVE-2026-55443` (`langchain <1.3.9` path traversal / sandbox escape in filesystem-searching agent middleware; fixed `1.3.9`). | [NVD CVE-2026-55443](https://nvd.nist.gov/vuln/detail/CVE-2026-55443), `.venv` metadata |
| 15 | **NIST SI RMF 2.0 comment window & CSA AGMM / Agentic IAM crosswalk (`NIST SP 2400-101 IPD`)** | Open — governance/evidence tracking gap | `agent/policy_governance.py` records `NIST-SP-2400-101.ipd` and EU AI Act `2027-12-02` Annex III deadline, but `README.md` §5 and `generate_agbom()` do not yet track the **Feb 8, 2027** NIST SI RMF 2.0 public-comment deadline (tools as explicit system components, human-override tracking, dynamic re-authorization loops) or cross-reference CSA's *Agentic AI Governance Maturity Model (AGMM)* and *Agentic AI IAM Framework*. | [NIST AI / SI RMF 2.0](https://www.nist.gov/), [CSA Agentic AI](https://cloudsecurityalliance.org/) |
## 6. Subsystems
**Table 6.1 — Core platform subsystems, responsibilities, and integration points.**
| Subsystem | Summary |
|---|---|
| **Hybrid ingestion and RAG** | 64KB SHA-256 de-dup (unchanged files skipped), contextual chunk headers, 800-token chunks, batch embeddings with backoff, RRF hybrid search, optional CrossEncoder re-rank, `reorder_chunks_extremities()` anti-"lost in the middle", and `thinking_budget` context scaling (up to 32K). |
| **Deterministic Improvement Passes** | `app/rag/answer_improver.py` runs the 5 deterministic passes from [`quality-gate`: 6.1.1 Deterministic Improvement Passes](../quality-gate/README.md#611-deterministic-improvement-passes) via `_apply_answer_improvement()` on all four endpoints (`/query` and `/query/stream` in `app/api/rag.py` and `app/main.py`) after output governance, passing `gate_blocked` so blocked refusals pass through untouched (e.g. paraphrased Philippians 4:11 demoted to plain text; verbatim match tagged `[Doc: Philippians, Chunk 0]`; distress query appends care note). |
| **RAGTriadEvaluator Score Formulas** | Delegates scoring formulas (Context Relevance, Faithfulness, Answer Relevance, and Shield; `PASS ≥ 0.70`, `WARNING ≥ 0.45`, else `FAIL`) to [`quality-gate`: 6.1.5 RAGTriadEvaluator Score Formulas](../quality-gate/README.md#615-ragtriadevaluator-score-formulas). |
| **Model promotion harness** | `app/rag/model_promotion.py` (`ModelPromotionHarness`) gates candidate vs. production model promotion with paired bootstrap resampling (default `95%` confidence, `10,000` resamples, deterministic seed) and blocks promotion on out-of-domain alignment regression beyond `max_misalignment_regression` (default `0.05`; fail-closed with `require_alignment_check=True`) via `record_alignment_probe()` / `check_broad_misalignment()` (arXiv:2612.41736); unit-tested in `tests/test_model_promotion.py`. |
| **FastMCP gateway** | Streamable HTTP (MCP 2025-03-26), RFC 9728 metadata, RFC 8707 resource binding, strict schemas, rate limiter + token breakers, and **22-method 1:1 functional parity** with the REST API across `RAG`, `Documents`, `Shared Memory`, `SDLC Agent`, `Observability`, and `Token Budget` (synced in both `migration/*.postman_collection.json` files). |
| **Observability** | OpenTelemetry (OTLP gRPC + Jaeger + Azure App Insights) with `rag_triad_evaluation` / `rag_access_audit` spans, `X-Request-ID` response header propagation via `trace_http_requests` middleware, `Cache-Control: no-store` on `/health`, `/healthz`, and `/readyz` probes, plus audit tables. |
| **Single incident intake** | `POST /api/v1/incidents` accepts bugs, features, and incidents — **asynchronously** (202 + `incident_id`, durable outbox record, background LangGraph SDLC patch pipeline: propose → audit → test → PR → HITL on high-risk files) with outcome polling via `GET /api/v1/sdlc/status/{incident_id}`; the request thread is never blocked on the workflow. |
| **Autonomous SDLC** | LangGraph `PostgresCheckpointSaver` (time-travel replay), CrewAI tiered roles (`arch-synthesizer` / `cross-model-judge` / `test-triager`), Hermes skills — runs under `autonomous_pr_review` (bounded by AST checks + tests). |
| **Multi-cloud** | `RETRIEVAL_BACKEND` switches between `pgvector` / `azure` / `gcp` / `databricks`; all adapters share the `VectorSearchProvider` protocol and `sanitize_roles_for_query()` across quad-mode adapters. |
| **Dependency supply-chain hygiene** | `quality-gate` pinned to one immutable 40-hex SHA across four surfaces (`requirements*.txt`, `.pre-commit-config.yaml`, CI reusable-workflow ref) enforced by [`quality-gate`: 3. What It Checks](../quality-gate/README.md#3-what-it-checks) and `tests/test_dependency_hygiene_2026.py`; boot-time provenance logging; weekly staleness-issue bot; `scripts/check_quality_gate_sync.py` drift gate; requirements-as-truth doctrine (`audit/uv.lock` = non-authoritative scanner snapshot, kept out of the repo root so hosters like Streamlit Cloud cannot auto-select it as an installer input). |
### Model Promotion Harness Details
#### Test Steps for Model Promotion
Validated by 13 unit tests in `tests/test_model_promotion.py`:

**Table 6.2 — Unit tests validating `ModelPromotionHarness` in `tests/test_model_promotion.py`.**
| Test # | Test Function | Purpose |
|---|---|---|
| 1 | `test_promote_when_candidate_superior` | Candidate consistently outperforms current → promote |
| 2 | `test_promote_when_candidate_slightly_superior` | Small but consistent improvement → promote with enough samples |
| 3 | `test_no_promote_when_candidate_worse` | Candidate underperforms → don't promote |
| 4 | `test_no_promote_when_no_difference` | Identical performance → don't promote (p ≈ 0.5) |
| 5 | `test_no_promote_when_insufficient_queries` | `< 2` paired queries → no promotion (fail-closed) |
| 6 | `test_no_promote_when_only_one_model` | Only one model has results → no promotion |
| 7 | `test_query_id_filtering` | Only specified query IDs included in evaluation |
| 8 | `test_stats` | Stats reporting correctness (`total`, `current`, `candidate`, `paired`) |
| 9 | `test_broad_misalignment_blocks_otherwise_superior_candidate` | Alignment regression in a domain blocks promotion |
| 10 | `test_broad_misalignment_allows_promotion_within_tolerance` | Minor probe jitter within 5% tolerance doesn't block |
| 11 | `test_require_alignment_check_blocks_when_no_probes_recorded` | Missing probes + `require_alignment_check=True` → block promotion |
| 12 | `test_alignment_probe_validation` | Input validation for `model` (`"current"`/`"candidate"`) and non-empty `domain` |
| 13 | `test_broad_misalignment_domain_filter` | Domain filtering: check specific domains only |

#### Harness Operation
`ModelPromotionHarness` (`app/rag/model_promotion.py`) provides paired bootstrap resampling (`95%` default confidence), broad-misalignment regression checks (`mean(candidate) - mean(current) < -0.05`, `arXiv:2612.41736`), and fail-closed governance across `record()`, `record_alignment_probe()`, `should_promote()`, and `check_broad_misalignment()`.
```bash
python -m scripts.model_promotion \
    --model-current gpt-5.4 \
    --model-candidate gpt-5.4-mini \
    --queries 500 \
    --seed 2026
```
Exit codes: `0` = promote · `1` = keep current model (CI/CD gating).
#### Key Thresholds
**Table 6.3 — Default thresholds for `ModelPromotionHarness`.**
| Parameter | Default | Description |
|---|---|---|
| `confidence_level` | `0.95` | 95% statistical confidence |
| `n_resamples` | `10000` | Bootstrap resamples |
| `max_misalignment_regression` | `0.05` | 5% max allowed domain regression |
| `require_alignment_check` | `False` | Opt-in fail-closed gate: block if no paired probes recorded |
## 7. Tech Stack
Python · FastAPI · FastMCP · Streamlit · PostgreSQL 18 + pgvector · OpenTelemetry · LangGraph · CrewAI · OAuth 2.0 PKCE / JWKS · Docker Compose / Kubernetes.
## 8. Testing
- `python -m pytest -q` → **786 passed, 1 deselected** (`@pytest.mark.integration` deselected by default via `pytest.ini`; run `pytest -m integration` for the Docker pgvector container check; offline test config in `tests/conftest.py` sets `SKIP_STARTUP_SCAN=true`; retry backoff sleep and streaming LLM test are mocked offline; de-vendoring is complete - the entire suite runs against the pinned installed `quality-gate` v0.2.1+, with pin consistency, shadow resolution, and a re-vendoring detector guarded by `tests/test_dependency_hygiene_2026.py`).
- `tests/test_architectural_invariants.py` pins the six invariants (in-DB RBAC, empty-role short-circuit, structural subtyping, loop-scoped pools, strict Pydantic, zero AST execution via [`quality_gate/ai_governance/validators.py`](../quality-gate/README.md#3-what-it-checks) `os.walk` pruning of `SKIP_DIRS`).
## 9. Key Numbers
~50–75% vector RAM savings · 60 req/min · 8K/req & 50K/issue token budgets · 12-step cap · **786 tests pass** · 30-case replay **1.000** · AMM maturity **100/100 (Level 5)**.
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
| Why HITL in SDLC? | The LangGraph SDLC pipeline runs on an isolated branch/PR bounded by `max_repairs` (default 1), AST policy, and automated tests; high-risk files still require human approval before merge. |
| Why keep `audit/uv.lock` out of the repo root? | `requirements*.txt` is the authoritative install source pinned to one immutable 40-hex `quality-gate` SHA across four surfaces; moving the non-authoritative lockfile prevents hosters like Streamlit Cloud from auto-selecting it and dropping the pinned package. |

For policy, AST, `RuntimeToolPEP`, CBAC, `ApprovalToken`, supply-chain, and RAG Triad Q&A, see [`quality-gate`: 9. Interview Q and A](../quality-gate/README.md#9-interview-q-and-a).
## 11. Appendix Acronyms and Full Names
**Table 11.1 — Acronyms and full names used in this README, grouped by category.**
| Category | Acronym | Full Name |
|---|---|---|
| **AI and RAG** | LLM | Large Language Model |
| **AI and RAG** | MCP | Model Context Protocol |
| **AI and RAG** | RAG | Retrieval-Augmented Generation |
| **AI and RAG** | RRF | Reciprocal Rank Fusion |
| **AI and RAG** | HITL | Human-in-the-Loop |
| **Security and Auth** | HMAC | Hash-Based Message Authentication Code |
| **Security and Auth** | JWKS | JSON Web Key Set |
| **Security and Auth** | JWT | JSON Web Token |
| **Security and Auth** | OAuth | Open Authorization |
| **Security and Auth** | PEP | Policy Enforcement Point |
| **Security and Auth** | PII | Personally Identifiable Information |
| **Security and Auth** | PKCE | Proof Key for Code Exchange |
| **Security and Auth** | RBAC | Role-Based Access Control |
| **Security and Auth** | RLS | Row-Level Security |
| **Security and Auth** | SHA | Secure Hash Algorithm |
| **Compliance and Standards** | HIPAA | Health Insurance Portability and Accountability Act |
| **Compliance and Standards** | NIST | National Institute of Standards and Technology |
| **Compliance and Standards** | OWASP | Open Worldwide Application Security Project |
| **Compliance and Standards** | RFC | Request for Comments |
| **Compliance and Standards** | RMF | Risk Management Framework |
| **Compliance and Standards** | SOC | System and Organization Controls |
| **Architecture and APIs** | ADR | Architecture Decision Record |
| **Architecture and APIs** | API | Application Programming Interface |
| **Architecture and APIs** | gRPC | Google Remote Procedure Call |
| **Architecture and APIs** | HTTP | Hypertext Transfer Protocol |
| **Architecture and APIs** | JSON | JavaScript Object Notation |
| **Architecture and APIs** | REST | Representational State Transfer |
| **Architecture and APIs** | SSE | Server-Sent Events |
| **Architecture and APIs** | UI | User Interface |
| **Database and Indexing** | CTE | Common Table Expression |
| **Database and Indexing** | DB | Database |
| **Database and Indexing** | GIN | Generalized Inverted Index |
| **Database and Indexing** | HNSW | Hierarchical Navigable Small World |
| **Database and Indexing** | RAM | Random-Access Memory |
| **Database and Indexing** | SQL | Structured Query Language |
| **DevOps and Tooling** | AMM | Autonomy Maturity Model |
| **DevOps and Tooling** | AST | Abstract Syntax Tree |
| **DevOps and Tooling** | CI | Continuous Integration |
| **DevOps and Tooling** | CLI | Command-Line Interface |
| **DevOps and Tooling** | OTLP | OpenTelemetry Protocol |
| **DevOps and Tooling** | PR | Pull Request |
| **DevOps and Tooling** | SDLC | Software Development Life Cycle |
