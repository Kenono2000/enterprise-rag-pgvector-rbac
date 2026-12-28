# SECURITY.md — Threat Model & Responsible Disclosure

## Reporting a vulnerability

Please do **not** open a public issue for vulnerabilities. Report privately to the repository
owner (Kenono2000) via GitHub security advisory draft or direct contact. Include: affected
component, reproduction steps, impact assessment, and any suggested mitigation. We aim to
acknowledge within 72 hours; confirmed fixes follow the dependency-drift doctrine (review →
atomic patch → regression test pinning the CVE identifier).

## Supported versions

Only the default branch (`main`) receives security fixes. Released tags receive backports when
the fix touches shared policy (via the `quality-gate` companion package).

## STRIDE threat model (per subsystem)

Controls below are deterministic and regression-tested; the test identifiers named in each row
are the executable specification of the control.

| STRIDE category | Threat surface | Mitigations (verified controls) | Regression pins |
|---|---|---|---|
| **S**poofing | Forged identity claims; spoofed webhook senders | JWKS RS256 verification with issuer binding (Google/Firebase/custom OIDC); strict `UserClaims`; HMAC-signed PKCE state; fail-closed GitHub webhook signature (rejects when no secret configured); session cookies HMAC+zlib signed | `test_auth.py`, `test_agent.py::test_webhook_signature` |
| **T**ampering | Patch substitution after approval; checkpoint poisoning; audit rewrite | HITL approvals pinned by `args_sha256`/`expected_patch_sha256`; LangGraph checkpoints HMAC-SHA256 signed with gadget-rejecting serde; hash-chained token ledger & provenance logs; tool-manifest SHA-256 pinning (anti-rug-pull) | `test_quality_gate_hardening.py`, `test_security_guardrails_2026.py` (CVE-2026-28277), `test_mcp_auth.py` |
| **R**epudiation | Unattributed retrieval/generation; silent model fallback | `rag_access_audit_log` (caller, roles, query SHA-256, doc ids, backend, triad status); `X-AI-Generated`/`X-AI-Model` provenance headers; OTel spans incl. `mcp_tool_execution`; silent model fallback raises | `test_rag.py`, `test_enterprise_rag_guardrails_2026_v2.py` |
| **I**nformation disclosure | Restricted chunks reaching prompt/RAM; secret leakage; credential replay | In-DB RBAC pre-filter (`allowed_roles ?| $N`) + FORCE RLS + tenant isolation before ranking; empty-role short-circuit on every path; ingestion DLP (`[REDACTED:SECxxx]`); outbound injection/exfil-markdown neutralization; **redirects refused on all credentialed outbound HTTP** (bearer can't ride a 3xx) | `test_architectural_invariants.py`, `test_role_sanitization_contract.py`, `test_multicloud_search.py::test_outbound_http_clients_refuse_redirects` |
| **A**vailability (DoS) | Agent loops; token overspend; connection exhaustion | Sliding-window rate limiter (60/min/caller); token circuit breakers (8K/request, 50K/issue, DB ledger + kill switch); step caps & repeat-tool breaker; hard `asyncio.wait_for` timeouts; async incident intake keeps request threads free | `test_token_management.py`, `test_incident_intake_sdlc.py` |
| **E**levation of privilege | Prompt-injected tool escalation; scope creep; confused deputy | `RuntimeToolPEP`/PolicyEngine pre-call authorization (SSRF/path-jail/shell/MCP-stdio/OAuth-pin checks); normalize-before-authorize canonicalization (CVE-2026-160407 class); per-node tool allowlists (ASI03); CBAC read-only phases under taint; MCP tool ACLs deny roleless tokens; high-risk file prefixes force HITL | `test_safeguards_2026_daily.py`, `test_agentic_ai_2026_updates.py` |

## Fencing & cache-hygiene doctrine

**Randomized provenance delimiters.** Untrusted content is fenced with
`<<<UNTRUSTED_DATA …>>>` whose **closing token carries a per-process secret nonce**
(`PromptInjectionSanitizer.end_tag()`), so an attacker cannot forge a valid fence exit from the
publicly known static string (arXiv 2612.40648, randomized-delimiter defense). Detection and
escape matching remain prefix-based, so forged markers with or without the nonce are flagged
and neutralized (`[ESCAPED_FENCE:…]`). Rotate via `regenerate_fence_nonce()` only as an
operational act — every fence emitted earlier in the process ages with it.

**Deletion ≠ purging (KV suffix-cache ghosts).** Removed or edited poisoned text can survive in
reused GPU key-value caches behind clean-looking text (arXiv 2612.36131). Doctrine enforced in
this repo:

1. Prompt prefix-cache keys include **content identity** (`prefix_hash` over the exact static
   prefix); any change to trusted-prefix material invalidates the cache entry rather than
   reusing a stale one.
2. Security decisions never rely on *trimming* previously fenced/quarantined content out of a
   context that was already served — quarantine at ingestion (`verified`/`quarantined`/`blocked`
   trust tiers) and re-derive instead.
3. Any future semantic/response cache must (a) scope keys by role set and tenant, (b) re-pass
   grounding/citation gates **before** serving a cached answer, and (c) expire entries by
   sensitivity class — otherwise the cache becomes a cross-principal disclosure and poisoning-
   persistence channel.

### Credential-handling rules

- Service-account keys live only outside version control (gitignored, env-referenced); orphaned
  keys are revoked in the cloud IAM console, not just deleted from disk.
- Bearer/JWT material is never committed (`.agents/mcp_config.json` uses env placeholders) and
  never appears in logs or traces (`auth_token` stripped from telemetry params).
- Webhook secrets are required, compared in constant time, and the verifier **fails closed**.

## Annex: vector index access-pattern privacy

Row-level RBAC (`allowed_roles ?| $N`) and FORCE RLS protect chunk **contents**; they do not
protect **access patterns** on shared infrastructure. A co-resident process with read access to
the same ANN index can recover *which partition/department a query routed to* via cache-timing
side channels (Flush+Reload on shared physical pages) — measured at 0.97 top-1 accuracy from a
single retrieval on an enterprise corpus, with scan-order randomization suppressing the temporal
channel at ~2.5% latency overhead while hiding spatial routing entirely costs 14–69x end-to-end
(arXiv 2612.27538).

Implications for this deployment:

- Self-hosted pgvector/HNSW instances shared across tenants or role classes expose query-routing
  metadata to anything co-resident on the DB host. Mitigations, in order of preference: dedicated
  instances per tenant class; host/container isolation for the DB tier; enable IVF-style scan-order
  randomization where the index engine supports it.
- Managed services (e.g., Neon) inherit the provider's sharing model — treat the DB host as inside
  the provider's trust boundary and rely on network isolation + encryption in transit instead.
- Monitoring note: anomalous *routing* patterns (not contents) are the signal here; the guardrail
  metrics pipeline should watch per-role query volume distributions, not just payloads.

## Compliance alignment

SOC-2 (CC6.1/CC6.6/CC7.1/CC8.1), HIPAA Security Rule §164.312(a)/(b)/(c)/(e), NIST AI RMF,
ISO/IEC 42001, EU AI Act (EN 18286:2026), EU CRA, OWASP LLM Top 10 & ASI01–ASI10 — mapped to
deterministic controls in the `quality-gate` companion package and pinned by
`tests/test_soc2_hipaa_controls.py` / `tests/test_nist_iso_eucra_rules.py`. The full crosswalk
against the official OWASP 2026 editions (LLM01–10:2026, ASI01–10:2026, GenAI Data Security
Best Practices v2.0) lives in [`docs/OWASP_2026_ALIGNMENT.md`](docs/OWASP_2026_ALIGNMENT.md).