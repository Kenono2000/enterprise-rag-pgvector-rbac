# AGENTS.md — working agreements for coding agents

This repo is a **zero-trust enterprise RAG platform** (FastAPI + FastMCP + LangGraph SDLC agent) whose
defenses are enforced *inside PostgreSQL before vector ranking* and at every agent/tool boundary.
Treat every guardrail below as load-bearing; changing one requires updating its regression test.

## Orientation

| Area | Where | Notes |
|---|---|---|
| API composition root | `app/main.py` | mounts routers; **query pipeline lives in `app/api/rag.py`** (single source) |
| MCP gateway | `app/mcp/gateway.py` | 12 tools + 2 policy resources; manifest-hash pinned (anti-rug-pull) |
| DB / retrieval | `app/db/manager.py`, `app/db/adapters.py` | pgvector hybrid RRF + Azure/GCP/Databricks adapters |
| Autonomous SDLC agent | `agent/workflow.py` | LangGraph state machine; hardened Postgres checkpointing |
| Quality control library | `agent/quality_control.py` | AST/secret/injection/scope gates used at ingestion & audit |
| Shared governance contracts | installed `quality-gate` package | **never vendor or shadow it** (`app/auth/quality_gate/` was deleted for this reason) |
| Declarative local policy | `.quality-gate.yaml` | consumed by `scripts/agent_quality_gate.py` |

## Commands

```bash
python -m pytest -q                      # full suite (hermetic; integration marker deselected)
python -m pytest -m integration          # Docker pgvector container checks
python scripts/agent_quality_gate.py --staged --prove .pytest_cache/quality_proof.json
python scripts/check_quality_gate_sync.py --strict    # single-source sentinel
python scripts/ingest.py <path> --roles '["engineer"]'
python -m uvicorn app.main:app --port 8000
python -m streamlit run streamlit_app.py
python -m agent status                    # SDLC CLI
python -m streamlit run scripts/rbac_viz_lab.py   # RBAC teaching lab (fixture data only, no DB/network)
```

## Hard rules (do not violate)

1. **Dependency pins are immutable and atomic.** `quality-gate` is pinned to one 40-hex SHA across
   four surfaces: `requirements.txt`, `requirements-gateway.txt`, `.pre-commit-config.yaml` rev,
   `.github/workflows/quality-gate.yml` uses-ref. Bumps happen in ONE commit, human-reviewed
   (guardrail-scope changes), with `tests/test_dependency_hygiene_2026.py` green. Never use
   `@main`/branch refs; never add a vendored `quality_gate/` tree.
2. **RBAC fails closed everywhere.** Empty/invalid roles ⇒ `[]` without touching the pool. SQL is
   always parameterized (`allowed_roles ?| $N::text[]`); never inline role strings. RLS GUCs
   (`app.current_user_roles`, `app.current_tenant_id`) are set per query and cleared on pool release.
3. **Untrusted content is fenced.** Retrieved chunks, issue bodies, memory writes, and MCP tool
   output pass through `PromptInjectionSanitizer`/`IngestionSecurityScanner`; never bypass fencing
   or drop `[REDACTED:*]`/`<<<UNTRUSTED_DATA>>>` handling.
4. **No dynamic execution.** No `eval`/`exec`/`compile`/`__import__`/`os.system`/`pickle.loads`/
   `shell=True` — scanned by both `quality_gate.ai_governance.ast_policy` and local `ASTPolicyGate`.
5. **Scope discipline.** Max 800 lines per modified file target (SCP004); forbidden prefixes:
   `.git/`, `.env`, `secrets/`, `.github/workflows/` (SCP002). Protected paths in the SDLC agent:
   `agent/guardrails.py`, schema/auth/db prefixes require HITL.
6. **Secrets never land in the repo.** Service-account JSON files stay gitignored and untracked;
   reference them via env (`GOOGLE_APPLICATION_CREDENTIALS`, `FIREBASE_SERVICE_ACCOUNT_PATH`).
7. **Outbound HTTP refuses redirects** (`follow_redirects=False` / no-redirect openers) so bearer
   credentials can never be replayed to a 3xx hop.
8. **Strict schemas:** all request/response models keep `extra="forbid"`; add new fields explicitly.

## Verification expectations for any change

- Full suite green (`python -m pytest -q`); add a regression test naming the CVE/control fixed.
- `ruff check --select E,W,F,I,B,S` clean on touched files.
- Security-relevant changes: update the matching `tests/test_*2026*.py` safeguard row and, if the
  behavior is contractual, `README.md` §4/§11. Standards mapping lives in
  `docs/OWASP_2026_ALIGNMENT.md` - update its rows/gap register in the same commit as any control change.
- Dependency changes: atomic four-surface bump + hygiene tests (rule 1).

## Incident intake & SDLC flow (quick map)

`POST /api/v1/incidents` → 202 + `incident_id` → background LangGraph run
(propose → apply → audit ∥ tests → repair → Hermes skill → PR) → poll
`GET /api/v1/sdlc/status/{incident_id}` → high-risk outcomes pause for
`POST /api/v1/sdlc/approve` (HITL, patch-SHA256 pinned). Secret/protected-path violations are
non-retryable hard blocks that roll back automatically.