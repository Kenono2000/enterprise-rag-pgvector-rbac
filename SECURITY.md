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

### Credential-handling rules

- Service-account keys live only outside version control (gitignored, env-referenced); orphaned
  keys are revoked in the cloud IAM console, not just deleted from disk.
- Bearer/JWT material is never committed (`.agents/mcp_config.json` uses env placeholders) and
  never appears in logs or traces (`auth_token` stripped from telemetry params).
- Webhook secrets are required, compared in constant time, and the verifier **fails closed**.

## Compliance alignment

SOC-2 (CC6.1/CC6.6/CC7.1/CC8.1), HIPAA Security Rule §164.312(a)/(b)/(c)/(e), NIST AI RMF,
ISO/IEC 42001, EU AI Act (EN 18286:2026), EU CRA, OWASP LLM Top 10 & ASI01–ASI10 — mapped to
deterministic controls in the `quality-gate` companion package and pinned by
`tests/test_soc2_hipaa_controls.py` / `tests/test_nist_iso_eucra_rules.py`.