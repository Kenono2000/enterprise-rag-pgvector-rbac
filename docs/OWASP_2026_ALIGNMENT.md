# OWASP 2026 Alignment Crosswalk

**Scope:** `enterprise-rag-pgvector-rbac` (this repo) + its pinned companion package
`quality-gate` (v0.2.2). **Date:** 2026-12-28.
**Sources:** OWASP GenAI Security Project published lists (titles/structure below; the
downloadable PDFs are the authoritative texts and should be re-diffed when OWASP revises):

- Top 10 for LLM Applications **2026**: <https://genai.owasp.org/top-10-for-llm-applications-2026/>
- Top 10 for Agentic Applications **2026** (official ASI numbering):
  <https://genai.owasp.org/top-10-for-agentic-applications-2026/>
  (PDF: <https://genai.owasp.org/wp-content/uploads/2026/11/OWASP-Top-10-for-Agentic-Applications-2026-12.6-1-1.pdf>)
- GenAI Data Security Best Practices **v2.0** Parts 2–4 (data classification/lifecycle;
  RAG/vector-stores/embeddings/AI memory; agentic systems/tools/plugins/skills):
  <https://genai.owasp.org/resources/>

Maintenance rule: any new control or renamed safeguard updates the matching row here in the same
commit; gaps live only in Section D (no silent drift between docs and code).

---

## A. Top 10 for LLM Applications 2026

| ID | Risk | Where enforced (this repo unless noted) | Pinned by | Status |
|----|------|------------------------------------------|-----------|--------|
| LLM01:2026 | Prompt Injection | `agent/quality_control.py` `PromptInjectionSanitizer` (fences with **per-process randomized closing token**, arXiv 2612.40648 defense); `app/services/governance_guard.py`; `quality_gate.ai_governance.prompt_injection` (pinned pkg); grounding gate refuses ungrounded answers | `tests/test_rag_context_fencing.py`, `tests/test_quality_control.py::test_fence_nonce_randomizes_closing_tag`, `tests/test_safeguards_2026_daily.py`, `tests/test_enterprise_rag_guardrails_2026_v2.py` | ✅ covered |
| LLM02:2026 | Sensitive Information Disclosure | In-DB RBAC pre-filter before ranking (`app/db/manager.py`); canonical `sanitize_roles_for_query`; FORCE RLS + tenant GUCs; ingestion/output DLP (`SecretScanner.redact_secrets`, `[REDACTED:*]`); redirects refused on all credentialed outbound HTTP | `tests/test_role_sanitization_contract.py`, `tests/test_security_rbac.py`, `tests/test_tenant_isolation.py`, `tests/test_multicloud_search.py::test_outbound_http_clients_refuse_redirects`; `SECURITY.md` annex (access-pattern privacy) | ✅ covered |
| LLM03:2026 | Excessive Agency | `PolicyEngine`/`RuntimeToolPEP` pre-call authorization (pinned pkg); MCP `TOOL_REQUIRED_ROLES` ACLs deny roleless tokens; CBAC read-only phases under taint; per-node tool allowlists (ASI03 scoping); HITL `ApprovalToken` (HMAC/TTL/nonce/args-pinned); rate limit + token circuit breakers + kill switch; SDLC high-risk files force human approval | `tests/test_mcp_auth.py`, `tests/test_agentic_ai_2026_updates.py`, `tests/test_token_management.py`, `tests/test_safeguards_2026_daily.py` | ✅ covered · gap: task-scoped delegated identity → §D-3 |
| LLM04:2026 | Supply Chain | `DependencySupplyChainScanner` (+15 Dec-2026 CVE ranges in quality-gate v0.2.2); immutable 40-hex ref doctrine across four surfaces; SHA-256 tool-manifest pinning (anti-rug-pull) + AgBOM; delegated-agent spec validation (digest-pinned skill images, secret_refs admin-only) | `tests/test_dependency_hygiene_2026.py`; quality-gate `tests/test_guardrails_dec2026.py`; `tests/test_mcp_auth.py` (manifest integrity) | ✅ covered · gaps: stale-authority gate (§D-4), SKILL.md provenance scan (§D-6) |
| LLM05:2026 | Data & Model Poisoning | `IngestionSecurityScanner` trust tiers (verified/quarantined/blocked) at every ingest path; quarantine fencing downranked in context assembly; Hermes skill-recall poisoning filter; LangGraph checkpoints HMAC-signed with gadget-rejecting serde | `tests/test_enterprise_rag_guardrails_2026_v2.py`, `tests/test_security_guardrails_2026.py`, `tests/test_ingest.py` | ✅ covered |
| LLM06:2026 | Unbounded Consumption | `SlidingWindowRateLimiter` (60/min/caller); `TokenCircuitBreaker` + DB ledger + managed limits + `is_blocked` kill switch; `AgentLoopGuard` step/repeat caps; workflow recursion limit; `asyncio.wait_for` ladders; async incident intake keeps request threads free | `tests/test_token_management.py`, `tests/test_rag.py`, `tests/test_incident_intake_sdlc.py` | ✅ covered |
| LLM07:2026 | Misinformation | `RAGTriadEvaluator` + `enforce_grounding_gate` (strict default) + citation policy (block default); deterministic `answer_improver` repairs; care-note/distress routing; scripture reference QA watchlist (`qc_scripture_labels.py`); attribution-vs-endorsement shield dimension (`RAGTriadScore.attribution_vs_endorsement`, `SHIELD_THRESHOLD`) | `tests/test_deep_eval.py`, `tests/test_citation_policy.py`, `tests/test_recommended_rag_fixes.py` | ✅ covered (attribution-vs-endorsement shield dimension implemented, §D-7 closed) |
| LLM08:2026 | Hidden Context Exposure | Audience personas travel on separate system/user-tail channels; provenance headers (`X-AI-Generated`, `X-AI-Model`); `auth_token` stripped from telemetry params; signed session cookies; cache-hygiene doctrine (`SECURITY.md`: prefix-cache keys include content identity; deletion ≠ purging) | provenance-header tests; fence/cache doctrine rows above | ◐ partial · gap: no explicit system-prompt-extraction resistance regression → §D-1 |
| LLM09:2026 | Vector & Embedding Weaknesses | `halfvec(1536)` quantization with NaN/Inf sanitization; queries pin `embedding_model` (no cross-space comparison); deterministic mock embeddings offline; tenant+role-scoped index access; shared-index side-channel annex (`SECURITY.md`) | `tests/test_database_schema.py`, `tests/test_hybrid_search.py`, `tests/test_tenant_isolation.py` | ◐ partial · gap: embedding-inversion/membership probes not tested (managed-DB posture accepted) → §D-2 |
| LLM10:2026 | Improper Output Handling | `post_mcp_call_guard`/`sanitize_output` (secret redaction, invisible-char strip, exfil-link neutralization); moderation gates; opt-in fail-closed buffered SSE (`RAG_STREAM_BUFFER_GATE`); documented residual risk: `unsafe_allow_html` render sites (README §11 row 24) | `tests/test_governance_output_scrub.py`, `tests/test_document_endpoints.py` (buffer-mode pair) | ✅ covered |

## B. Top 10 for Agentic Applications 2026 (official numbering)

The codebase already cites several official names (e.g., `PromptInjectionSanitizer` docstring:
"ASI01 (Goal Hijack), ASI04 (Tool Poisoning), ASI06 (Memory/Context Poisoning)"). Full mapping:

| ID | Official risk | Controls in this repo |
|----|---------------|------------------------|
| ASI01 | Agent Goal Hijack | Injection detection/fencing (nonce'd delimiters), grounding gate refusals, SDLC hard-block rollback on secret/protected-path violations |
| ASI02 | Tool Misuse & Exploitation | `pre_tool_call` validation suite (SSRF/path-jail/shell/MCP-stdio/OAuth-pin/webhook), tool ACLs, sampling-request guard |
| ASI03 | Identity & Privilege Abuse | Strict `UserClaims`, JWKS issuer binding, RFC 8707/9728 resource binding, session-principal-bound `Mcp-Session-Id`, normalize-before-authorize canonicalization |
| ASI04 | Agentic Supply Chain | Manifest-hash pinning, AgBOM (self-hashed), digest-pinned skill images, four-surface dependency doctrine |
| ASI05 | Unexpected Code Execution (RCE) | Zero dynamic-execution invariant (AST scanners in both repos), sandbox-root discipline, shell metacharacter/command-substitution blocks, no-redirect openers |
| ASI06 | Memory & Context Poisoning | `store_fact` refuses injection/secret values, message fencing + `injection_detected` metadata, quarantine trust tiers, provenance-preserving supersession pending (§D-5 consolidation) |
| ASI07 | Insecure Inter-Agent Communication | `validate_inter_agent_message` (peer allowlist, invisible-char smuggling, opaque-blob auditability); taint propagation across hops planned → §D-8 |
| ASI08 | Cascading Failures | Stagnation breaker (identical patch digests), rollback-on-secret/protected-path, pre-commit integrity gate, timeouts + circuit breakers, degraded-mode fallbacks made observable |
| ASI09 | Human-Agent Trust Exploitation | HITL approvals HMAC-signed/TTL-bound/single-use/self-approval-banned, approval-fatigue telemetry, patch-SHA256 pinning on resume, expired-card rejection |
| ASI10 | Rogue Agents | Peer allowlists + auditability requirements, hash-chained `AuditLogger` (tamper-evident startup verification), model-fallback transparency (silent fallback raises), emergency kill switches |

## C. GenAI Data Security Best Practices v2.0 alignment

| Part | Focus | This repo's posture |
|------|-------|---------------------|
| Part 2 (Nov 2026) | Data classification, governance, lifecycle | `documents.allowed_roles`/`metadata` JSONB act as the classification surface; RLS enforces it per statement; **next:** field/chunk-level sensitivity tiers with provider-side detail levels (roadmap §D-9, Consent-Gateway pattern arXiv 2612.31188) |
| Part 3 (Nov 2026) | RAG pipelines, vector stores, embeddings, AI memory | Core identity of this repo: ingestion scanning, hybrid retrieval with in-DB RBAC, embedding quantization, hardened checkpointing, memory-store fencing, cache-hygiene doctrine (`SECURITY.md`) |
| Part 4 (Dec 2026) | Agentic systems, multi-agent, tools, plugins, **skills** | MCP gateway controls (ACLs, guards, manifest pinning), AgBOM, inter-agent auditability; the published Part 4 explicitly covers skills/plugins → strengthens the case for the SKILL.md provenance scanner already on the quality-gate backlog (§D-6) |

## D. Gap register (owned; no silent drift)

1. **System-prompt extraction resistance** (LLM08): regression suite probing for persona/
   system-prefix leakage via crafted questions.
   **Done in Batch-5** — `tests/test_system_prompt_extraction.py` probes for
   persona/system-prefix leakage via crafted questions and asserts none of the
   system prompt content leaks into generated answers.
2. **Embedding-space probes** (LLM09): membership/inversion probes against self-hosted engines;
   acceptable risk while on managed Neon - revisit if self-hosting.
3. **Task-scoped delegated identity** (LLM03/ASI03): standing bearer auth separated from per-task
   agent authority with JIT synthesis (AgentGuard/CapProof pattern, arXiv 2612.36688/2612.28569).
   **Stages 1–2 done in Batch-4** — `app/auth/delegated_identity.py` `DelegatedIdentityManager`
   JIT-synthesizes a HMAC-signed, TTL-bounded `CapProof` + `TaskScopedIdentity`; `app/auth/agent_guard.py`
   `AgentGuard` enforces CapProof on MCP/SDLC tool boundaries (fail-closed when a CapProof is
   presented); `app/mcp/gateway.py` accepts `cap_proof` on delegated tools; `agent/workflow.py`
   checks CapProof on `apply_patches`/`finalize`. Opt-in in Stage 2; mandatory from Stage 3.
   Stages 3–5 (HITL gating, audit log, e2e tests) remain as part of the staged epic.
4. **MCP stale-authority gate**: invalidate cached approvals/ratings when a tool's manifest hash
   changes ("The Name Is Not the Tool", arXiv 2612.25397). **Done in Batch-3** —
   `app/mcp/stale_authority.py` `StaleAuthorityGate` binds tool authority to manifest hash;
   manifest drift invalidates cached authority decisions; `authorize_mcp_tool()` combines ACL
   + stale check.
5. **Memory consolidation** with auditable contradiction supersession (deletion-with-receipts).
   **Done in Batch-4** — `app/memory/supersession.py` `MemorySupersessionLog` with HMAC-signed
   `SupersessionReceipt` records, `FactVersion` tracking, deletion-with-receipts,
   tamper-evident chain verification.
6. **SKILL.md provenance scanner** (§D-6, GenAI Data Security v2 Part 4 — skills/plugins
   explicitly in scope).
   **Done in Batch-5** — `quality-gate/quality_gate/skill_scanner.py` `SkillManifestScanner`
   blocks auto-exec setup scripts (curl\|bash, wget\|bash, python -c), unknown/unknown
   container registries, and EtherHiding smart-contract C2 patterns in SKILL.md agent skill
   manifests; integrated into `QualityControlPipeline` via `scan_skill_manifest()` for
   `SKILL.md` files.
7. **Attribution-vs-endorsement shield** (LLM07): new triad dimension + shield directive for
   regulated/pastoral audiences (arXiv 2612.34833). **Done in Batch-2** — `RAGTriadScore`
   now carries `attribution_score`, `endorsement_score`, `attribution_vs_endorsement`,
   `endorsement_flags`; `enforce_grounding_gate` blocks overclaimed answers below
   `SHIELD_THRESHOLD` in strict mode.
8. **Multi-agent taint firewall** (ASI07): MASIF-style opaque references so taint survives
   handoffs (arXiv 2612.37946). **Done in Batch-4** — `app/mcp/taint_firewall.py`
   `TaintFirewall` with opaque-reference taint propagation, per-reference taint labels,
   peer authorization for tainted data, inter-agent handoff validation via
   `RuntimeToolPEP.validate_inter_agent_handoff`.
9. **Data-minimization detail levels** (Part 2/LLM02): consent-gated L1/L3/L5-style tiering.
   **Done in Batch-3** — `app/rag/data_minimization.py` `DataMinimizer` with `ConsentLevel`
   (NONE/L1/L3/L5), secret redaction + truncation at L3/L5; `minimize_for_consent()` applied
   at retrieval time before context assembly.