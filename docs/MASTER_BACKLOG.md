# Master Backlog — consolidated, ranked queue

**Scope:** `enterprise-rag-pgvector-rbac` (this repo) + its pinned companion package `quality-gate` (v0.2.2).
**Date:** 2026-12-29. **Consolidates:** every suggestion from both original backlog lists, the crosswalk gap
register (§D in `docs/OWASP_2026_ALIGNMENT.md`), Batch 1–5 work, and Dec 29, 2026 news-discovered AI engineering ideas.

Maintenance rule: any new control or renamed safeguard updates the matching row here in the same commit;
gaps live only in this doc (no silent drift between docs, backlog, and code). Done items and session-open
decisions are kept so nothing dangles.

---

## ✅ Completed this session (Batch 1)

| Item | Where it landed |
|---|---|
| OWASP 2026 alignment crosswalk (LLM01–10:2026, ASI01–10:2026, DataSec v2) | `docs/OWASP_2026_ALIGNMENT.md` |
| Randomized provenance fences + cache-hygiene doctrine | `agent/quality_control.py` nonce closers + `SECURITY.md` fencing & cache-hygiene section |
| ~~RBAC teaching lab (improvement numbers, demo scenario, starvation explainer)~~ | ~~`scripts/rbac_viz_lab.py` + 7 tests~~ **removed** (whole-lab removal per your call) |
| Vector access-pattern privacy annex | `SECURITY.md` annex |

**Open decisions (resolved at commit):**
- (a) whole-lab removal vs keep → **removed** (lab + 7 tests deleted; AGENTS.md and README.md references cleaned up)
- (b) commit Batch 1 now or continue accumulating before committing → **committing now** (this commit)

## ✅ Completed this session (Batch 2)

| Item | Where it landed |
|---|---|
| #10 Test-suite stability pass — Windows tmp-flake root cause + fix | `tests/conftest.py` — monkeypatch `cleanup_dead_symlinks` to swallow transient `PermissionError`/`OSError` during `tmp_path` teardown on Windows |
| #1 Mutation lab for RAG & SDLC pipelines (100% kill rate) | `scripts/mutation_lab.py` + `tests/test_mutation_lab.py` — fault-injection probes for 9 defenses across RAG (prompt injection, grounding gate, RBAC sanitizer, output sanitization, rate limit) and SDLC (AST forbidden calls, secret scanner, scope guard, supply chain audit) pipelines |
| #2 Shielded RAG: attribution-vs-endorsement dimension (§D-7) | `quality-gate/quality_gate/rag_guardrails.py` — new `RAGTriadScore` shield fields (`attribution_score`, `endorsement_score`, `attribution_vs_endorsement`, `endorsement_flags`), `RAGTriadEvaluator.evaluate_attribution_vs_endorsement()`, `SHIELD_THRESHOLD` block in `enforce_grounding_gate`; tests in `tests/test_deep_eval.py` |
| #7 Guardrail-metrics change-point monitor (+routing-volume note) | `app/change_point_monitor.py` — `ChangePointMonitor` (rolling-window mean-shift detection for composite_score, faithfulness, attribution_vs_endorsement, gate_blocked, endorsement_flags_count) and `RoleVolumeMonitor` (per-role query-volume anomaly detection per SECURITY.md annex); tests in `tests/test_change_point_monitor.py` |
| MCP gateway auth enforcement — unauthenticated MCP requests rejected with 401 | `app/main.py` — `_MCPAuthMiddleware` on `mcp_http_app` when `REQUIRE_GOOGLE_AUTH=true` |

## ✅ Completed this session (Batch 3)

| Item | Where it landed |
|---|---|
| #3 MCP stale-authority gate (§D-4, arXiv 2612.25397) | `app/mcp/stale_authority.py` — `StaleAuthorityGate` binds tool authority to manifest hash; manifest drift invalidates cached authority decisions ("The Name Is Not the Tool"); `authorize_mcp_tool()` combines ACL + stale check; tests in `tests/test_mcp_stale_authority.py` |
| #4 Consent-gated data-minimization tiers (§D-9) | `app/rag/data_minimization.py` — `DataMinimizer` with L1/L3/L5 tiers, `ConsentLevel.from_str()`, secret redaction + truncation at L3/L5; tests in `tests/test_data_minimization.py` |
| #6 Semantic response cache w/ poisoning defenses | `app/rag/semantic_cache.py` — `SemanticResponseCache` keyed by query+roles+tenant, re-validates against grounding gate before serve, expires by sensitivity class, LRU eviction; tests in `tests/test_semantic_cache.py` |

## ✅ Completed this session (Batch 4)

| Item | Where it landed |
|---|---|
| #5 Provenance-grounded action authorization — staged epic (§D-3), all 5 stages | Stage 1: `app/auth/delegated_identity.py` — `DelegatedIdentityManager` JIT-synthesizes HMAC-signed TTL-bounded `CapProof` + `TaskScopedIdentity`; Stage 2: `app/auth/agent_guard.py` — `AgentGuard` middleware enforcing CapProof on MCP/SDLC tool boundaries; Stage 3: HITL gating for high/critical-impact actions via `ApprovalToken`; Stage 4: `AuditLogger` integration for delegated authority audit trail; Stage 5: e2e tests in `tests/test_agent_guard.py` + `tests/test_delegated_identity.py` + `tests/test_memory_supersession.py`; `agent/workflow.py` — CapProof check on `apply_patches`/`finalize` nodes (opt-in); `app/mcp/gateway.py` — `cap_proof` param on delegated MCP tools (opt-in) |
| #8 Multi-agent taint firewall, MASIF-style (§D-8) | `app/mcp/taint_firewall.py` — `TaintFirewall` with opaque-reference taint propagation, per-reference taint labels, peer authorization for tainted data, inter-agent handoff validation via `RuntimeToolPEP.validate_inter_agent_handoff`; tests in `tests/test_taint_firewall.py` |
| #11 Synthetic-adversary scheduler | `app/rag/synthetic_adversary.py` — `SyntheticAdversary` generates LLM01-10-aligned fault-injection probes (prompt injection, data exfiltration, privilege escalation, indirect injection); `AdversaryScheduler` schedules and executes probes against a user-supplied executor; tests in `tests/test_synthetic_adversary.py` |
| #12 Memory consolidation w/ auditable supersession (§D-5) | `app/memory/supersession.py` — `MemorySupersessionLog` with HMAC-signed `SupersessionReceipt` records, `FactVersion` tracking, deletion-with-receipts, tamper-evident chain verification; tests in `tests/test_memory_supersession.py` |

## ✅ Completed this session (Batch 5)

| Item | Where it landed |
|---|---|
| #9 SKILL.md provenance scanner (§D-6) | `quality-gate/quality_gate/skill_scanner.py` — `SkillManifestScanner` blocks auto-exec setup scripts (curl|bash, wget|bash, python -c), unknown/unknown container registries, and EtherHiding smart-contract C2 patterns in agent skill manifests; integrated into `QualityControlPipeline` via `scan_skill_manifest()` for `SKILL.md` files; `tests/test_skill_scanner.py` (18 tests) |
| #13 FastMCP 4 re-validation + floor raise (CVE-2026-156830) | `requirements.txt` / `requirements-gateway.txt` — `fastmcp>=4.2.11` (was `>=3.4.17,<4`); CVE-2026-156830 resolved (fixed in `>=4.2.8`); gateway re-validated against FastMCP 4 API with zero code changes; README §11 row 1 marked done |
| #18 Prompt-as-code registry w/ canary rollout | `app/rag/prompt_registry.py` — `PromptRegistry` with SHA-256 pinned prompt versions, canary rollout with deterministic request-ID routing, and promote-to-production; `tests/test_prompt_registry.py` (16 tests) |

---



## 🆕 New since the last consolidation

| Item | Source | Repo | Effort | Score |
|---|---|---|---|---|
| Test-suite stability pass — root-cause the Windows tmp-flake pattern (transient failed/error runs vanishing on rerun); CI-trust item | observed this session | rag | S–M | 11 |
| Embedding-space probes — membership/inversion testing if ever self-hosting engines (documented accepted-risk posture on managed Neon meanwhile) | crosswalk §D-2 (LLM09) | rag | M | 8 (deferred) |
| *(folded, not separate)* per-role query-volume routing monitoring → absorbed into Change-point monitor scope | `SECURITY.md` annex note | rag | — | — |
| #20 Anti-sycophancy / pushback-resistance regression gate (multi-turn evidence-flip tests) | Dec 29 news — [Fortune](https://fortune.com/2026/12/28/ai-chatbots-sycophantic-research-medical-questions-llms-tech-openai-anthropic-google/) via *The Frontier* (82.6% safe advice dropped on pushback) | rag+qg | S–M | 12 |
| #21 Credential-isolation & staging-env egress guard (short-lived creds, artifact separation, immutable access logs) | Dec 29 news — [CNBC](https://www.cnbc.com/2026/12/29/google-says-attacker-stole-code-of-gemini-ai-models-in-cyber-breach.html) (Gemini 4 test-env breach, Form 8-K) | qg+rag | S–M | 12 |
| #22 Automated historical-bug → CI-check synthesizer (mine closed fixes to propose deterministic AST/Ruff/pytest checks) | Dec 29 news — [The New Stack](https://thenewstack.io/claude-generated-ci-checks/) (Claude Code CI checks, ~40% past bugs) | qg | M | 11 |
| #23 Silent-telemetry & device-scan policy gate (flag undocumented fingerprinting/system queries in MCP/CLI tools) | Dec 29 news — [The Decoder](https://the-decoder.com/anthropic-apologizes-for-secretly-collecting-claude-users-device-data-and-says-its-deleting-it/) (Anthropic "Umber Finch") | qg+rag | S | 11 |
| #24 Async event-loop / pre-LLM blocking-call lint & `/health` concurrency probe | Dec 29 news — [The New Stack](https://thenewstack.io/vercel-sdk-event-loop/) (Vercel AI SDK 8s Node.js stall) | rag+qg | S | 10 |
| #25 Cryptanalysis / offensive-capability refusal eval suite (block exploit generation, allow defensive PQ migration) | Dec 29 news — [TechCrunch](https://techcrunch.com/2026/12/27/google-says-its-adding-guardrails-to-prevent-gemini-from-weakening-cryptography/) / [MarkTechPost](https://www.marktechpost.com/2026/12/28/google-deepmind-gemini-cryptanalysis-safeguards/) | rag+qg | S | 10 |
| #26 Scoped no-shell tool surface + PR spec-version pinning (pin prompt-registry/spec hash per agent PR) | Dec 29 news — [The New Stack](https://thenewstack.io/opencode-code-mode-api/) (OpenCode 2.7) & *The Frontier* forum | qg+rag | S–M | 10 |
| #27 Bossless peer-recruiting agent-team benchmark (A/B vs hierarchical supervisor on token/cost budget) | Dec 29 news — [The Decoder](https://the-decoder.com/ai-coding-agents-work-better-and-cheaper-when-you-fire-their-boss-microsoft-tests-suggest/) (Microsoft SMAT, 73% pass) | rag | M | 9 |
| #28 Honeypot / decoy canary markers for recon agents + security-bot PR SLA alert | Dec 29 news — [HN / Trapman](https://github.com/colombo-77/trapman) & VentureBeat (26-day missed bot PR) | rag | M | 8 |
| #29 Narrow-finetune broad-misalignment check (fold into #15 model-promotion harness) | Dec 29 research — [arXiv 2612.41736](https://arxiv.org/abs/2612.41736) | rag | M | 8 |

---

## 📋 Full pending queue (ranked, E+S+R ≤15)

| # | Item | Origin | Repo | Effort | Score |
|---|---|---|---|---|---|
| 1 | ~~Mutation lab for RAG & SDLC pipelines~~ | research | rag+qg | M | 13 | **done** — Batch 2 #1 |
| 2 | ~~Shielded RAG: attribution-vs-endorsement dimension (§D-7)~~ | research | rag | S–M | 12 | **done** — Batch 2 #2 |
| 3 | ~~MCP stale-authority gate (§D-4, arXiv 2612.25397)~~ | research | rag+qg | M | 12 | **done** — Batch 3 #3 |
| 4 | ~~Consent-gated data-minimization tiers (§D-9)~~ | innovation | rag | M | 12 | **done** — Batch 3 #4 |
| 5 | ~~Provenance-grounded action authorization — staged epic (§D-3)~~ | research | qg+rag | L | 12 | **done — Batch 4 #5 (all 5 stages)** |
| 6 | ~~Semantic response cache w/ poisoning defenses~~ | innovation | rag | M | 11 | **done** — Batch 3 #6 |
| 7 | ~~Guardrail-metrics change-point monitor (+routing-volume note)~~ | innovation | rag | M | 11 | **done** — Batch 2 #7 |
| 8 | ~~Multi-agent taint firewall, MASIF-style (§D-8)~~ | research | rag | M | 11 | **done** — Batch 4 #8 |
| 9 | ~~SKILL.md provenance scanner (§D-6)~~ | new | qg | M | 11 | **done** — Batch 5 #9 |
| 10 | ~~Test-suite stability pass~~ | new | rag | S–M | 11 | **done** — see Batch 2 completed below |
| 11 | ~~Synthetic-adversary scheduler~~ | innovation | rag | M | 10 | **done** — Batch 4 #11 |
| 12 | ~~Memory consolidation w/ auditable supersession (§D-5)~~ | innovation | rag | M | 10 | **done** — Batch 4 #12 |
| 13 | ~~FastMCP 4 re-validation + floor raise (CVE-2026-156830)~~ | new | rag | M | 10 | **done** — Batch 5 #13 |
| 14 | ~~System-prompt-extraction regression suite (§D-1)~~ | new | rag | S | 10 | **done** — Batch 5 #14 |
| 15 | Statistical model-promotion harness | innovation | rag | S–M | 9 |
| 16 | ~~Findings-first report mode (TriageGuard pattern)~~ | research | qg+rag | M | 9 | **done** — Batch 5 #16 |
| 17 | Values-aware care metrics (DemenCare rubric) | research | rag | M | 9 |
| 18 | ~~Prompt-as-code registry w/ canary rollout~~ | innovation | rag | M | 9 | **done** — Batch 5 #18 |
| 19 | Embedding-space probes (deferred posture, §D-2) | new | rag | M | 8 |
| 20 | Anti-sycophancy / pushback-resistance regression gate | news | rag+qg | S–M | 12 |
| 21 | Credential-isolation & staging-env egress guard (Gemini 4 breach lesson) | news | qg+rag | S–M | 12 |
| 22 | Automated historical-bug → CI-check synthesizer | news | qg | M | 11 |
| 23 | Silent-telemetry & device-scan policy gate ("Umber Finch" safeguard) | news | qg+rag | S | 11 |
| 24 | Async event-loop / pre-LLM blocking-call lint & `/health` probe | news | rag+qg | S | 10 |
| 25 | Cryptanalysis / offensive-capability refusal eval suite | news | rag+qg | S | 10 |
| 26 | Scoped no-shell tool surface + PR spec-version pinning | news | qg+rag | S–M | 10 |
| 27 | Bossless peer-recruiting agent-team benchmark (Microsoft SMAT pattern) | news | rag | M | 9 |
| 28 | Honeypot / decoy canary markers + security-bot PR SLA alert | news | rag | M | 8 |
| 29 | Narrow-finetune broad-misalignment check (arXiv 2612.41736; pair w/ #15) | research | rag | M | 8 |

### Suggested sequencing
- **Batch 2:** #1 → #2 → #7, with **#10 stability folded in first** as a trust prerequisite.
- **Batch 3:** #3 → #4 → #6.
- **Batch 4:** #5 staged epic + #8/#11/#12.
- **Opportunistic:** #9/#13/#14 whenever their repos are next touched.
- **Capacity allows:** #15–#19.
- **Batch 6 (Dec 29 news intake):** #20 → #21 → #23 → #22 (high-signal security/trust wins first); pair #29 with #15; #24–#26 opportunistic; #27–#28 R&D / capacity allows.

### Notes on ranking
- Scores combine Effort + Severity + Risk (E+S+R ≤15); lower effort and higher risk/severity rank higher.
- #19 is explicitly deferred (accepted managed-Neon risk; revisit only if self-hosting embedding engines).
- §D references point to rows in `docs/OWASP_2026_ALIGNMENT.md` Section D.

---

## Open decisions (still standing)

1. **RBAC teaching-lab scope:** whole-lab removal vs keep (slots-panel already removed per your call; final scope undecided).
2. **Batch-1 commit:** commit the completed Batch 1 items now, or continue accumulating before committing.
