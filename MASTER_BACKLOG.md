# Master Backlog Consolidated Ranked Queue
**Scope:** `enterprise-rag-pgvector-rbac` (this repo) + its pinned companion package `quality-gate` (v0.2.2).
**Date:** 2027-01-01. **Consolidates:** every suggestion from both original backlog lists, historical OWASP 2026 crosswalk gap IDs (`§D-1`–`§D-9`), Batch 1–5 work, Dec 29, 2026 news-discovered AI engineering ideas, Dec 31 `quality-gate` additions (`#30`), and the Kafka R&D investigation (`#31–#35`).
Maintenance rule: any new control or renamed safeguard updates the matching row here in the same commit; gaps live only in this doc (no silent drift between docs, backlog, and code). **Wire-or-defer DoD:** an item is only `done` when invoked from a live route, gateway, hook, or CI workflow — standalone module + unit test alone is not sufficient.
> **Jan 1, 2027 wiring & hardening update:** Wired `#3` (`stale_authority.py` → `app/mcp/gateway.py`), `#8` (`taint_firewall.py` → `app/mcp/gateway.py`), `#4` (`data_minimization.py` → `app/api/rag.py`), and `#12` (`supersession.py` → `app/memory/store.py`). Hardened `quality-gate` (`6210ac30bc294d96e38d1737c19a7a10ed995462`, `v0.2.2`) with `CVE-2026-55581`/`133995`/`144435`/`145672`/`136535`, `RuntimeToolPEP.validate_resource_metadata_header()` (`CVE-2026-51994`), SHA-256 `policy_hash` in `gate/rag_policy.json`, `.github/workflows/ci.yml`, and Ruff-clean `golden-set/` (`183 passed`). Bumped all 4 pin surfaces atomically to `6210ac30bc294d96e38d1737c19a7a10ed995462` and migrated all 26 `.py` files from `quality_gate` → `gate` (`219 passed`). Remaining manual ops: repair 2 corrupt loose blobs in local `D:\src\quality-gate/.git` if needed (`2896e6ee...`, `364f8f7d...`) and confirm external rotation of `GOLDEN_SET_ID_TOKEN`.
> **Note on `docs/OWASP_2026_ALIGNMENT.md`:** References to `§D-1`–`§D-9` below are historical crosswalk IDs from the earlier `docs/OWASP_2026_ALIGNMENT.md` file, which was removed from `docs/` in commit `3d463b9` (cleanup of obsolete docs). Do not treat it as an active file path.
## ✅ Completed Batch 1
| Item | Where it landed |
|---|---|
| OWASP 2026 alignment crosswalk (LLM01–10:2026, ASI01–10:2026, DataSec v2) | Formerly `docs/OWASP_2026_ALIGNMENT.md` (removed in commit `3d463b9`; `§D-x` IDs retained for traceability) |
| Randomized provenance fences + cache-hygiene doctrine | `agent/quality_control.py` nonce closers + `SECURITY.md` fencing & cache-hygiene section |
| ~~RBAC teaching lab (improvement numbers, demo scenario, starvation explainer)~~ | ~~`scripts/rbac_viz_lab.py` + 7 tests~~ **removed** (whole-lab removal; `AGENTS.md` and `README.md` references cleaned up) |
| Vector access-pattern privacy annex | `SECURITY.md` annex |

**Resolved decisions:**
- (a) whole-lab removal vs keep → **removed** (lab + 7 tests deleted; `AGENTS.md` and `README.md` references cleaned up)
- (b) commit Batch 1 now vs continue accumulating → **committed**
## ✅ Completed Batch 2
| Item | Where it landed |
|---|---|
| #10 Test-suite stability pass — Windows tmp-flake root cause + fix | `tests/conftest.py` — monkeypatch `cleanup_dead_symlinks` to swallow transient `PermissionError`/`OSError` during `tmp_path` teardown on Windows |
| #1 Mutation lab for RAG & SDLC pipelines (100% kill rate) | `scripts/mutation_lab.py` + `tests/test_mutation_lab.py` — fault-injection probes for 9 defenses across RAG (prompt injection, grounding gate, RBAC sanitizer, output sanitization, rate limit) and SDLC (AST forbidden calls, secret scanner, scope guard, supply chain audit) pipelines |
| #2 Shielded RAG: attribution-vs-endorsement dimension (`§D-7`) | `quality-gate/quality_gate/rag_guardrails.py` — new `RAGTriadScore` shield fields (`attribution_score`, `endorsement_score`, `attribution_vs_endorsement`, `endorsement_flags`), `RAGTriadEvaluator.evaluate_attribution_vs_endorsement()`, `SHIELD_THRESHOLD` block in `enforce_grounding_gate`; tests in `tests/test_deep_eval.py` |
| #7 Guardrail-metrics change-point monitor (+routing-volume note) | `app/change_point_monitor.py` — `ChangePointMonitor` (rolling-window mean-shift detection for `composite_score`, `faithfulness`, `attribution_vs_endorsement`, `gate_blocked`, `endorsement_flags_count`) and `RoleVolumeMonitor` (per-role query-volume anomaly detection per `SECURITY.md` annex); tests in `tests/test_change_point_monitor.py` |
| MCP gateway auth enforcement — unauthenticated MCP requests rejected with 401 | `app/main.py` — `_MCPAuthMiddleware` on `mcp_http_app` when `REQUIRE_GOOGLE_AUTH=true` |
## ✅ Completed Batch 3
| Item | Where it landed |
|---|---|
| #3 MCP stale-authority gate (`§D-4`, arXiv 2612.25397) | `app/mcp/stale_authority.py` — `StaleAuthorityGate` binds tool authority to manifest hash; manifest drift invalidates cached authority decisions ("The Name Is Not the Tool"); `authorize_mcp_tool()` combines ACL + stale check; tests in `tests/test_mcp_stale_authority.py` |
| #4 Consent-gated data-minimization tiers (`§D-9`) | `app/rag/data_minimization.py` — `DataMinimizer` with L1/L3/L5 tiers, `ConsentLevel.from_str()`, secret redaction + truncation at L3/L5; tests in `tests/test_data_minimization.py` |
| #6 Semantic response cache w/ poisoning defenses | `app/rag/semantic_cache.py` — `SemanticResponseCache` keyed by query+roles+tenant, re-validates against grounding gate before serve, expires by sensitivity class, LRU eviction; tests in `tests/test_semantic_cache.py` |
## ✅ Completed Batch 4
| Item | Where it landed |
|---|---|
| #5 Provenance-grounded action authorization — staged epic (`§D-3`), all 5 stages | Stage 1: `app/auth/delegated_identity.py` — `DelegatedIdentityManager` JIT-synthesizes HMAC-signed TTL-bounded `CapProof` + `TaskScopedIdentity`; Stage 2: `app/auth/agent_guard.py` — `AgentGuard` middleware enforcing `CapProof` on MCP/SDLC tool boundaries; Stage 3: HITL gating for high/critical-impact actions via `ApprovalToken`; Stage 4: `AuditLogger` integration for delegated authority audit trail; Stage 5: e2e tests in `tests/test_agent_guard.py` + `tests/test_delegated_identity.py` + `tests/test_memory_supersession.py`; `agent/workflow.py` — `CapProof` check on `apply_patches`/`finalize` nodes (opt-in); `app/mcp/gateway.py` — `cap_proof` param on delegated MCP tools (opt-in) |
| #8 Multi-agent taint firewall, MASIF-style (`§D-8`) | `app/mcp/taint_firewall.py` — `TaintFirewall` with opaque-reference taint propagation, per-reference taint labels, peer authorization for tainted data, inter-agent handoff validation via `RuntimeToolPEP.validate_inter_agent_handoff`; tests in `tests/test_taint_firewall.py` |
| #11 Synthetic-adversary scheduler | `app/rag/synthetic_adversary.py` — `SyntheticAdversary` generates LLM01–10-aligned fault-injection probes (prompt injection, data exfiltration, privilege escalation, indirect injection); `AdversaryScheduler` schedules and executes probes against a user-supplied executor; tests in `tests/test_synthetic_adversary.py` |
| #12 Memory consolidation w/ auditable supersession (`§D-5`) | `app/memory/supersession.py` — `MemorySupersessionLog` with HMAC-signed `SupersessionReceipt` records, `FactVersion` tracking, deletion-with-receipts, tamper-evident chain verification; tests in `tests/test_memory_supersession.py` |
## ✅ Completed Batch 5
| Item | Where it landed |
|---|---|
| #9 SKILL.md provenance scanner (`§D-6`) | `quality-gate/quality_gate/skill_scanner.py` — `SkillManifestScanner` blocks auto-exec setup scripts (`curl\|bash`, `wget\|bash`, `python -c`), unknown container registries, and EtherHiding smart-contract C2 patterns in agent skill manifests; integrated into `QualityControlPipeline` via `scan_skill_manifest()` for `SKILL.md` files; `tests/test_skill_scanner.py` (18 tests) |
| #13 FastMCP 4 re-validation + floor raise (CVE-2026-156830) | `requirements.txt` / `requirements-gateway.txt` — `fastmcp>=4.2.11` (was `>=3.4.17,<4`); CVE-2026-156830 resolved (fixed in `>=4.2.8`); gateway re-validated against FastMCP 4 API with zero code changes; README §11 row 1 marked done |
| #14 System-prompt-extraction regression suite (`§D-1`) | `tests/test_system_prompt_extraction.py` — hermetic regression probes against `GroundingGuardrail.build_system_prompt()` and `apply_answer_improvement()` verifying system prompt/persona tokens do not leak |
| #15 Statistical model-promotion harness (+ #29 broad-misalignment check) | `app/rag/model_promotion.py` + `tests/test_model_promotion.py` — `ModelPromotionHarness` paired bootstrap resampling (`should_promote()`) with configurable confidence level (default 95%), deterministic seed, and `#29` paired out-of-domain alignment-probe gate (`record_alignment_probe()`, `check_broad_misalignment()`, `require_alignment_check`) |
| #16 Findings-first report mode (TriageGuard pattern) | `app/rag/triage_report.py` + `tests/test_triage_report.py` — `TriageReport` and `Finding` assembling deterministic severity-sorted (`blocking` > `warning` > `info`) findings-first incident/triage reports |
| #17 Values-aware care metrics (DemenCare rubric) | `app/rag/care_metrics.py` + `tests/test_care_metrics.py` — `CareMetricsCalculator` deterministic scoring across faithfulness (0.3), empathy (0.25), clarity (0.2), safety (0.15), and cultural sensitivity (0.1) |
| #18 Prompt-as-code registry w/ canary rollout | `app/rag/prompt_registry.py` — `PromptRegistry` with SHA-256 pinned prompt versions, canary rollout with deterministic request-ID routing, and promote-to-production; `tests/test_prompt_registry.py` (16 tests) |
## 🆕 Pending Intake Dec 29 2026 News and Research
| Item | Source | Repo | Effort | Score |
|---|---|---|---|---|
| #20 Anti-sycophancy / pushback-resistance regression gate (multi-turn evidence-flip tests) | Dec 29 news — [Fortune](https://fortune.com/2026/12/28/ai-chatbots-sycophantic-research-medical-questions-llms-tech-openai-anthropic-google/) via *The Frontier* (82.6% safe advice dropped on pushback) | rag+qg | S–M | 12 |
| #21 Credential-isolation & staging-env egress guard (short-lived creds, artifact separation, immutable access logs) | Dec 29 news — [CNBC](https://www.cnbc.com/2026/12/29/google-says-attacker-stole-code-of-gemini-ai-models-in-cyber-breach.html) (Gemini 4 test-env breach, Form 8-K) | qg+rag | S–M | 12 |
| #22 Automated historical-bug → CI-check synthesizer (mine closed fixes to propose deterministic AST/Ruff/pytest checks) | Dec 29 news — [The New Stack](https://thenewstack.io/claude-generated-ci-checks/) (Claude Code CI checks, ~40% past bugs) | qg | M | 11 |
| #23 Silent-telemetry & device-scan policy gate (flag undocumented fingerprinting/system queries in MCP/CLI tools) | Dec 29 news — [The Decoder](https://the-decoder.com/anthropic-apologizes-for-secretly-collecting-claude-users-device-data-and-says-its-deleting-it/) (Anthropic "Umber Finch") | qg+rag | S | 11 |
| #24 Async event-loop / pre-LLM blocking-call lint & `/health` concurrency probe | Dec 29 news — [The New Stack](https://thenewstack.io/vercel-sdk-event-loop/) (Vercel AI SDK 8s Node.js stall) | rag+qg | S | 10 |
| #25 Cryptanalysis / offensive-capability refusal eval suite (block exploit generation, allow defensive PQ migration) | Dec 29 news — [TechCrunch](https://techcrunch.com/2026/12/27/google-says-its-adding-guardrails-to-prevent-gemini-from-weakening-cryptography/) / [MarkTechPost](https://www.marktechpost.com/2026/12/28/google-deepmind-gemini-cryptanalysis-safeguards/) | rag+qg | S | 10 |
| #26 Scoped no-shell tool surface + PR spec-version pinning (pin prompt-registry/spec hash per agent PR) | Dec 29 news — [The New Stack](https://thenewstack.io/opencode-code-mode-api/) (OpenCode 2.7) & *The Frontier* forum | qg+rag | S–M | 10 |
| #27 Bossless peer-recruiting agent-team benchmark (A/B vs hierarchical supervisor on token/cost budget) | Dec 29 news — [The Decoder](https://the-decoder.com/ai-coding-agents-work-better-and-cheaper-when-you-fire-their-boss-microsoft-tests-suggest/) (Microsoft SMAT, 73% pass) | rag | M | 9 |
| #28 Honeypot / decoy canary markers for recon agents + security-bot PR SLA alert | Dec 29 news — [HN / Trapman](https://github.com/colombo-77/trapman) & VentureBeat (26-day missed bot PR) | rag | M | 8 |
| #29 Narrow-finetune broad-misalignment check (folded into #15 `app/rag/model_promotion.py`) — **done** | Dec 29 research — [arXiv 2612.41736](https://arxiv.org/abs/2612.41736) | rag | M | 8 |
| #30 Dec 31 2026 `quality-gate` additions: `mcp-shell <0.6.0` (`CVE-2026-55581`), MCP schema-codegen validation (`CVE-2026-133995`), `SkillManifestScanner` `git remote add` / `git push --all --tags` flags (Unit 42 `/index.md`), `RuntimeToolPEP` LLM-judge caps (`arXiv:2606.14517`) & post-rollback sweep (`arXiv:2612.31782`), and `AuditLogger` `IEEE Std 2863-2026` / Five Eyes harness cross-ref | Dec 31 review (moved from `quality-gate/README.md` Table 5.1) | qg | M | 11 |
| #31 Kafka Phase 1: Foundation (KRaft `docker-compose.yml` profile, pinned `aiokafka`, Pydantic v2 topic contracts) | Dec 31 R&D investigation (see below) | rag | M | 9 |
| #32 Kafka Phase 2: Async RAG ingestion, RBAC chunk tags, idempotent `asyncpg` writer & DLQ | Dec 31 R&D investigation (see below) | rag | L | 9 |
| #33 Kafka Phase 3: SDLC event bus (`sdlc.*` topics) & `testcontainers` integration tests | Dec 31 R&D investigation (see below) | rag | M | 8 |
| #34 Kafka Phase 4: Pre-deploy AST/policy rules (`acks="all"`, TLS/SASL, DLQ, RBAC chunk schema) | Dec 31 R&D investigation (see below) | qg+rag | S–M | 9 |
| #35 Kafka Phase 5: Kafka Exporter, Prometheus/Grafana SLO dashboards & Alertmanager DR runbooks | Dec 31 R&D investigation (see below) | rag | M | 7 |

*(Note: per-role query-volume routing monitoring from the `SECURITY.md` annex was folded into `#7` `RoleVolumeMonitor`.)*
## 📋 Full Master Queue Ranked E+S+R <=15
| # | Item | Origin | Repo | Effort | Score | Status |
|---|---|---|---|---|---|---|
| 1 | ~~Mutation lab for RAG & SDLC pipelines~~ | research | rag+qg | M | 13 | **done** — Batch 2 |
| 2 | ~~Shielded RAG: attribution-vs-endorsement dimension (`§D-7`)~~ | research | rag | S–M | 12 | **done** — Batch 2 |
| 3 | ~~MCP stale-authority gate (`§D-4`, arXiv 2612.25397)~~ | research | rag+qg | M | 12 | **done** — Batch 3 |
| 4 | ~~Consent-gated data-minimization tiers (`§D-9`)~~ | innovation | rag | M | 12 | **done** — Batch 3 |
| 5 | ~~Provenance-grounded action authorization — staged epic (`§D-3`)~~ | research | qg+rag | L | 12 | **done** — Batch 4 (all 5 stages) |
| 6 | ~~Semantic response cache w/ poisoning defenses~~ | innovation | rag | M | 11 | **done** — Batch 3 |
| 7 | ~~Guardrail-metrics change-point monitor (+routing-volume note)~~ | innovation | rag | M | 11 | **done** — Batch 2 |
| 8 | ~~Multi-agent taint firewall, MASIF-style (`§D-8`)~~ | research | rag | M | 11 | **done** — Batch 4 |
| 9 | ~~SKILL.md provenance scanner (`§D-6`)~~ | new | qg | M | 11 | **done** — Batch 5 |
| 10 | ~~Test-suite stability pass~~ | new | rag | S–M | 11 | **done** — see Batch 2 completed above |
| 11 | ~~Synthetic-adversary scheduler~~ | innovation | rag | M | 10 | **done** — Batch 4 |
| 12 | ~~Memory consolidation w/ auditable supersession (`§D-5`)~~ | innovation | rag | M | 10 | **done** — Batch 4 |
| 13 | ~~FastMCP 4 re-validation + floor raise (CVE-2026-156830)~~ | new | rag | M | 10 | **done** — Batch 5 |
| 14 | ~~System-prompt-extraction regression suite (`§D-1`)~~ | new | rag | S | 10 | **done** — Batch 5 |
| 15 | ~~Statistical model-promotion harness~~ | innovation | rag | S–M | 9 | **done** — Batch 5 (`app/rag/model_promotion.py`) |
| 16 | ~~Findings-first report mode (TriageGuard pattern)~~ | research | qg+rag | M | 9 | **done** — Batch 5 |
| 17 | ~~Values-aware care metrics (DemenCare rubric)~~ | research | rag | M | 9 | **done** — Batch 5 (`app/rag/care_metrics.py`) |
| 18 | ~~Prompt-as-code registry w/ canary rollout~~ | innovation | rag | M | 9 | **done** — Batch 5 |
| 19 | Embedding-space probes (deferred posture, `§D-2`) | new | rag | M | 8 | deferred (managed Neon risk) |
| 20 | Anti-sycophancy / pushback-resistance regression gate | news | rag+qg | S–M | 12 | pending — Batch 6 |
| 21 | Credential-isolation & staging-env egress guard (Gemini 4 breach lesson) | news | qg+rag | S–M | 12 | pending — Batch 6 |
| 22 | Automated historical-bug → CI-check synthesizer | news | qg | M | 11 | pending — Batch 6 |
| 23 | Silent-telemetry & device-scan policy gate ("Umber Finch" safeguard) | news | qg+rag | S | 11 | pending — Batch 6 |
| 24 | Async event-loop / pre-LLM blocking-call lint & `/health` probe | news | rag+qg | S | 10 | pending — opportunistic |
| 25 | Cryptanalysis / offensive-capability refusal eval suite | news | rag+qg | S | 10 | pending — opportunistic |
| 26 | Scoped no-shell tool surface + PR spec-version pinning | news | qg+rag | S–M | 10 | pending — opportunistic |
| 27 | Bossless peer-recruiting agent-team benchmark (Microsoft SMAT pattern) | news | rag | M | 9 | pending — R&D |
| 28 | Honeypot / decoy canary markers + security-bot PR SLA alert | news | rag | M | 8 | pending — R&D |
| 29 | ~~Narrow-finetune broad-misalignment check (arXiv 2612.41736; folded into #15)~~ | research | rag | M | 8 | **done** — folded into `#15` (`app/rag/model_promotion.py`) |
| 30 | Dec 31 `quality-gate` hardening (`CVE-2026-55581`, `CVE-2026-133995`, Unit 42 `/index.md`, `RuntimeToolPEP` caps, `IEEE Std 2863-2026`) | review | qg | M | 11 | pending — Batch 6 |
| 31 | Kafka Phase 1: Foundation (KRaft profile, `aiokafka`, Pydantic v2 contracts) | R&D | rag | M | 9 | pending — R&D (optional track) |
| 32 | Kafka Phase 2: Async RAG ingestion pipeline, RBAC chunk tags & `rag.dlq` | R&D | rag | L | 9 | pending — R&D (optional track) |
| 33 | Kafka Phase 3: SDLC event bus (`sdlc.*`) & `testcontainers` CI tests | R&D | rag | M | 8 | pending — R&D (optional track) |
| 34 | Kafka Phase 4: Pre-deploy Kafka AST/policy gates (`quality-gate` + `.quality-gate.yaml`) | R&D | qg+rag | S–M | 9 | pending — R&D (optional track) |
| 35 | Kafka Phase 5: Runtime observability, SLOs & Alertmanager DR runbooks | R&D | rag | M | 7 | pending — R&D (optional track) |
### Suggested Sequencing Remaining Work
- **Batch 6 (high-signal security/trust wins):** `#20` → `#21` → `#23` → `#30` → `#22`.
- **Opportunistic / fast follow:** `#24`, `#25`, `#26` (pair `#26` with `#18` `prompt_registry.py`).
- **R&D / capacity allows:** `#27`, `#28` (`#29` folded into `#15` `app/rag/model_promotion.py`).
- **R&D / optional infrastructure track (10-week phased Kafka adoption):** `#31` → `#34` (pre-deploy rules can ship early, no broker required) → `#32` → `#33` → `#35`. Live queries remain on single-pass PostgreSQL CTE (pgvector + `tsvector` + RBAC).
- **Deferred:** `#19` (accepted managed-Neon risk; revisit only if self-hosting embedding engines).
### Notes on ranking
- Scores combine Effort + Severity + Risk (E+S+R ≤15); lower effort and higher risk/severity rank higher.
- Historical `§D-1`–`§D-9` tags refer to the removed `docs/OWASP_2026_ALIGNMENT.md` crosswalk (removed in commit `3d463b9`).
## 🔬 R and D Investigation Kafka in RAG SDLC and Quality Gate 2026-12-31
Consolidated from external R&D notes (formerly `C:\Users\Ken Wong\RAG\docs\`) and aligned to the actual Python-first stack (`fastapi==0.170.3`, `asyncpg==0.32.0`, `langgraph==1.3.6`, `crewai==1.15.56`, `fastmcp>=4.2.11`, `opentelemetry-*==1.46.2`, `testcontainers==4.15.0`) and companion `quality-gate` repo. No Kafka client is installed yet.
### 1. RAG Pipeline Integration enterprise-rag-pgvector-rbac
- **Design posture:** Keep live query retrieval on the single-pass PostgreSQL CTE (pgvector + `tsvector` + RBAC) so broker latency never sits on the sync user-query path. Use Kafka strictly for decoupled async ingestion, re-embedding, memory sync, cache invalidation, and audit/feedback streams.
- **Data flow:** `Document Ingestion -> rag.documents.raw -> Chunking Worker -> rag.chunks.ready -> Embedding Worker -> rag.vectors.upsert -> Idempotent asyncpg Writer (PostgreSQL + pgvector RBAC)` (with `rag.dlq` for poisoned payloads and `rag.audit.feedback` feeding `app/rag/care_metrics.py` and `app/rag/evaluator.py`).
- **Client library:** Prefer `aiokafka` (native `asyncio` to match FastAPI + `asyncpg`) or `confluent-kafka` pinned in `requirements.txt` following the atomic dependency hygiene rules enforced by `tests/test_dependency_hygiene_2026.py`.
- **Observability:** Propagate existing OpenTelemetry `traceparent` headers in Kafka message headers so ingestion, chunking, embedding, and `asyncpg` upsert stay linked in `app/observability.py`.

**Table R.1 — Recommended Kafka topic matrix for async RAG pipelines.**
| Topic | Partition Key | Partitions | RF | Cleanup Policy | Retention | `min.insync.replicas` | Purpose |
|---|---|---|---|---|---|---|---|
| `rag.documents.raw` | `doc_id` | 3 | 3 | `compact,delete` | 7d (`604800000` ms) | 2 | Raw uploaded PDFs/DOCX/YouTube sources before chunking |
| `rag.chunks.ready` | `doc_id` | 6 | 3 | `compact,delete` | 3d (`259200000` ms) | 2 | Chunked text carrying RBAC role tags + ACL version |
| `rag.vectors.upsert` | `doc_id` | 3 | 3 | `compact` | 3d (`259200000` ms) | 2 | Pre-embedded vectors for idempotent `asyncpg` upsert |
| `rag.memory.events` | `tenant_id` / `user_id` | 3 | 3 | `compact,delete` | 7d (`604800000` ms) | 2 | Sync events for `app/memory/store.py` & `supersession.py` |
| `rag.retrieval.context` | `session_id` | 4 | 3 | `delete` | 14d (`1209600000` ms) | 2 | Optional async context streaming / multi-turn state |
| `rag.audit.feedback` | `session_id` | 2 | 2 | `delete` | 14d (`1209600000` ms) | 2 | Evaluation, A/B test, and CARE metrics stream |
| `rag.dlq` | `doc_id` | 1–3 | 3 | `delete` | 30d | 2 | Failed/unparseable payloads with error metadata |

- **Consumer groups & patterns:** Embedding workers (`rag.chunks.ready`), idempotent vector-store writers (`rag.vectors.upsert` with manual offset commit after DB write), memory/cache sync workers (`rag.memory.events`), monitoring/audit group (all topics). Enforce `acks="all"`, `retries>=3`, `enable_auto_commit=False`, bounded `max_poll_records`, backpressure tuning, and DLQ routing.
### 2. SDLC Integration agent and sdlc_harness
- **Event-driven workflow transitions:** Emit structured events from `agent/workflow.py` and `sdlc_harness/langgraph_workflow.py` (`sdlc.task.queued`, `sdlc.patch.ready`, `sdlc.gate.result`, `sdlc.pr.opened`) so agents stay decoupled and replayable without introducing mid-workflow HITL pause gates.
- **Local dev & IaC:** Add an optional KRaft single-node `apache/kafka` profile to `docker-compose.yml` (currently only `app` is defined). For staging/prod, provision clusters/topics/ACLs via IaC (Terraform `kafka_cluster`/`kafka_topic`/`kafka_acl`, Pulumi, or Strimzi Operator on Kubernetes).
- **Dependency & contract management:** Pin Kafka client versions and maintain a broker-vs-client compatibility matrix. Define message contracts with Pydantic v2 (`pydantic==2.12.5`) schemas (plus optional Schema Registry Avro/JSON backward/forward compatibility checks).
- **Testing infrastructure:** Reuse already-installed `testcontainers==4.15.0` (`testcontainers.kafka.KafkaContainer`) for pytest integration tests against a real broker; use Pact-style contract tests for message format compatibility; validate consumer group coordination, offset management, and idempotency (retry without duplicate vector rows).
- **CI/CD pipeline checklist:** Kafka service container (`apache/kafka` or `bitnami/kafka:3`) → topic creation & config check → unit/integration pytest (`-k kafka`) → schema compatibility validation → `kafka-producer-perf-test` / `kafka-consumer-perf-test` → failure simulation (broker loss, partition rebalance, network partition) → security audit (TLS, SASL/SCRAM or OAuth2, least-privilege ACLs) → gate decision → deploy.
### 3. Quality Gate Framework quality-gate and .quality-gate.yaml
**Table R.2 — Automated Kafka quality-gate SLO thresholds.**
| Quality Attribute | Metric | Threshold |
|---|---|---|
| Message Delivery | Latency (p95 end-to-end) | `< 100ms` |
| Reliability | Message loss rate | `< 0.001%` |
| Throughput | Messages/second | `> 10,000` cluster / `> 1,000` per partition |
| Availability | Broker cluster uptime | `> 99.9%` |
| Consistency | ISR (In-Sync Replicas) ratio / e2e delay | `> 95%` / `< 5s` |
| Scalability | Partitions per broker | `< 4,000` |
| Schema Compatibility | Backward/forward compatibility | `100%` pass |
| DLQ Hygiene | Dead-letter message count | `0` unexpected |

- **Gate stages:**
  1. **Pre-deploy (no broker required):** AST/policy rules in `quality-gate` (`gate/ai_governance/`) checking `enable_idempotence`/`acks="all"`, TLS/SASL flags, no plaintext prod brokers, DLQ routing, and mandatory RBAC metadata fields on `rag.chunks.*` schemas; topic config & schema compatibility validation; ACL audit. Mirror rule IDs in `.quality-gate.yaml` and `agent/quality_control.py`.
  2. **Post-deploy:** `kafka-topics.sh --describe`, `kafka-consumer-groups.sh --describe`, `kafka-producer-perf-test`, `kafka-consumer-perf-test`, consumer lag check, p95 ingest-to-searchable latency, broker loss / rebalance resilience tests.
  3. **Runtime observability & alerting:** Kafka Exporter (`kafka_consumer_lag`, `topic_error_rate`, `broker_network_latency`) → Prometheus → Grafana → Alertmanager + OpenTelemetry/Jaeger end-to-end tracing. Alert on ISR drops, consumer lag spikes, and deserialization errors.
- **Security controls:** TLS encryption in transit for all client-broker traffic, SASL/SCRAM or OAuth2 authentication, least-privilege ACLs per service identity, Schema Registry subject-level permissions, and encryption at rest.
- **CI wiring:** Extend `.github/workflows/reusable-quality-gate.yml` with an optional Kafka integration/contract job gated by `testcontainers` or a KRaft service container.
### 4. Phased Implementation Roadmap 10 Weeks
| Phase | Weeks | Deliverables |
|---|---|---|
| Phase 1: Foundation | 1–2 | Provision KRaft Kafka (local/Testcontainers → staging → prod), finalize topic matrix & Pydantic/Schema Registry contracts, add pinned `aiokafka`/`confluent-kafka` client |
| Phase 2: RAG Pipeline | 3–4 | Wire async document ingestion producer, chunking worker (carrying RBAC role tags), embedding worker, idempotent `asyncpg` vector writer, and DLQ routing |
| Phase 3: SDLC Integration | 5–6 | Emit `sdlc.*` events from `agent/workflow.py` & `sdlc_harness/langgraph_workflow.py`, add CI Kafka service job, `testcontainers` integration tests, and contract tests |
| Phase 4: Quality Gates | 7–8 | Add AST/config rules in `quality-gate` + `.quality-gate.yaml`, schema compatibility checks, security/ACL audits, and perf baseline thresholds |
| Phase 5: Operations | 9–10 | Kafka Exporter + Prometheus + Grafana dashboards, Alertmanager rules, DR runbooks, and partition/retention capacity planning |
