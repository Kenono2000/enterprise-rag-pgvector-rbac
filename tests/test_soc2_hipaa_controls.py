"""Tests for SOC-2 / HIPAA control rules in quality_gate.ai_governance.soc2_hipaa."""

from __future__ import annotations

from quality_gate.ai_governance.soc2_hipaa import (
    SOC2_HIPAA_RULE_REGISTRY,
    evaluate_all,
    evaluate_rule,
    rule_audit_log_tamper_evidence,
    rule_external_webhook_target_security,
    rule_fail_closed_access,
    rule_patch_integrity_pin,
    rule_phi_pii_redaction_verified,
    rule_retrieval_provenance_recorded,
    rule_session_idle_timeout,
    rule_tls_enforced_for_external_endpoints,
    rule_unique_user_identification,
)

# ---------------------------------------------------------------------------
# Individual rule tests
# ---------------------------------------------------------------------------

class TestSessionIdleTimeout:
    """SOC-2 CC6.1 / HIPAA 164.312(a)(2)(iii) — Automatic logoff."""

    def test_pass_within_limit(self):
        passed, detail = rule_session_idle_timeout(
            session_idle_seconds=900, max_allowed_seconds=900
        )
        assert passed is True
        assert "900s within limit" in detail

    def test_pass_strictly_below_limit(self):
        passed, detail = rule_session_idle_timeout(
            session_idle_seconds=600, max_allowed_seconds=900
        )
        assert passed is True

    def test_fail_missing(self):
        passed, detail = rule_session_idle_timeout(session_idle_seconds=None)
        assert passed is False
        assert "not configured" in detail

    def test_fail_invalid_type(self):
        passed, detail = rule_session_idle_timeout(session_idle_seconds="900")
        assert passed is False

    def test_fail_exceeds_max(self):
        passed, detail = rule_session_idle_timeout(
            session_idle_seconds=3600, max_allowed_seconds=900
        )
        assert passed is False
        assert "exceeds max" in detail

    def test_fail_zero_or_negative(self):
        passed, detail = rule_session_idle_timeout(session_idle_seconds=0)
        assert passed is False


class TestUniqueUserIdentification:
    """HIPAA 164.312(a)(2)(i) — Unique user identification."""

    def test_pass(self):
        passed, detail = rule_unique_user_identification(caller_id="user-123")
        assert passed is True
        assert "user-123" in detail

    def test_fail_empty_string(self):
        passed, detail = rule_unique_user_identification(caller_id="")
        assert passed is False
        assert "Missing caller ID" in detail

    def test_fail_none(self):
        passed, detail = rule_unique_user_identification(caller_id=None)
        assert passed is False

    def test_fail_non_string(self):
        passed, detail = rule_unique_user_identification(caller_id=123)
        assert passed is False


class TestFailClosedAccess:
    """SOC-2 CC6.1 / HIPAA 164.312(a)(1) — Fail-closed access."""

    def test_pass_empty_roles_short_circuit(self):
        passed, detail = rule_fail_closed_access(user_roles=[], empty_roles_short_circuit=True)
        assert passed is True
        assert "short-circuited" in detail

    def test_pass_roles_present(self):
        passed, detail = rule_fail_closed_access(user_roles=["admin", "engineer"])
        assert passed is True
        assert "Roles resolved" in detail

    def test_fail_none_roles(self):
        passed, detail = rule_fail_closed_access(user_roles=None)
        assert passed is False
        assert "not resolved" in detail


class TestTLSEnforcedEndpoints:
    """SOC-2 CC6.6 / HIPAA 164.312(e)(2)(ii) — Encryption in transit."""

    def test_pass_https(self):
        passed, detail = rule_tls_enforced_for_external_endpoints(endpoint_urls=["https://api.example.com"])
        assert passed is True

    def test_pass_multiple_https(self):
        passed, detail = rule_tls_enforced_for_external_endpoints(
            endpoint_urls=["https://api1.example.com", "https://api2.example.com"]
        )
        assert passed is True

    def test_pass_loopback_exempt(self):
        passed, detail = rule_tls_enforced_for_external_endpoints(endpoint_urls=["http://localhost:8000"])
        assert passed is True

    def test_pass_unix_socket_exempt(self):
        passed, detail = rule_tls_enforced_for_external_endpoints(
            endpoint_urls=["unix:/var/run/postgres.sock"]
        )
        assert passed is True

    def test_fail_http(self):
        passed, detail = rule_tls_enforced_for_external_endpoints(endpoint_urls=["http://api.example.com"])
        assert passed is False
        assert "Non-TLS" in detail

    def test_fail_mixed(self):
        passed, detail = rule_tls_enforced_for_external_endpoints(
            endpoint_urls=["https://good.example.com", "http://bad.example.com"]
        )
        assert passed is False

    def test_pass_empty_list(self):
        passed, detail = rule_tls_enforced_for_external_endpoints(endpoint_urls=[])
        assert passed is True


class TestWebhookTargetSecurity:
    """SOC-2 CC6.6 / HIPAA 164.312(e) — Webhook SSRF/exfiltration screening."""

    def test_pass_https(self):
        passed, detail = rule_external_webhook_target_security(webhook_urls=["https://hooks.example.com"])
        assert passed is True

    def test_fail_http(self):
        passed, detail = rule_external_webhook_target_security(webhook_urls=["http://hooks.example.com"])
        assert passed is False
        assert "not HTTPS" in detail

    def test_fail_metadata_endpoint(self):
        passed, detail = rule_external_webhook_target_security(
            webhook_urls=["https://169.254.169.254/latest/meta-data/"]
        )
        assert passed is False
        assert "metadata target" in detail

    def test_fail_loopback(self):
        passed, detail = rule_external_webhook_target_security(webhook_urls=["https://127.0.0.1:9000"])
        assert passed is False
        assert "loopback" in detail

    def test_pass_empty(self):
        passed, detail = rule_external_webhook_target_security(webhook_urls=[])
        assert passed is True


class TestAuditLogTamperEvidence:
    """SOC-2 CC7.1 / HIPAA 164.312(b) — Audit controls: tamper-evident logging."""

    def test_pass_valid_chain(self):
        events = [
            {
                "event": "rag_access_audit",
                "caller_id": "u1",
                "timestamp": 1.0,
                "query_sha256": "abc",
            },
            {
                "event": "rag_access_audit",
                "caller_id": "u2",
                "timestamp": 2.0,
                "query_sha256": "def",
            },
        ]
        passed, detail = rule_audit_log_tamper_evidence(
            audit_events=events, require_hash_chain=True
        )
        assert passed is True
        assert "tamper-evident chain=True" in detail

    def test_pass_without_chain(self):
        events = [
            {
                "event": "rag_access_audit",
                "caller_id": "u1",
                "timestamp": 1.0,
                "query_sha256": "abc",
            }
        ]
        passed, detail = rule_audit_log_tamper_evidence(
            audit_events=events, require_hash_chain=False
        )
        assert passed is True

    def test_fail_missing_fields(self):
        # missing timestamp, query_sha256
        events = [{"event": "rag_access_audit", "caller_id": "u1"}]
        passed, detail = rule_audit_log_tamper_evidence(
            audit_events=events, require_hash_chain=True
        )
        assert passed is False
        assert "missing fields" in detail

    def test_fail_not_dict(self):
        events = ["not a dict"]
        passed, detail = rule_audit_log_tamper_evidence(audit_events=events)
        assert passed is False

    def test_pass_empty(self):
        passed, detail = rule_audit_log_tamper_evidence(audit_events=[])
        assert passed is True
        assert "No audit events" in detail


class TestRetrievalProvenanceRecorded:
    """SOC-2 CC7.1 — Retrieval provenance monitoring."""

    def test_pass(self):
        events = [
            {
                "caller_id": "u1",
                "roles": [],
                "query_sha256": "abc",
                "document_ids": [],
                "timestamp": 1.0,
            }
        ]
        passed, detail = rule_retrieval_provenance_recorded(provenance_events=events)
        assert passed is True
        assert "recorded for 1 events" in detail

    def test_fail_missing_fields(self):
        events = [{"caller_id": "u1"}]  # missing roles, query_sha256, document_ids, timestamp
        passed, detail = rule_retrieval_provenance_recorded(provenance_events=events)
        assert passed is False
        assert "missing fields" in detail

    def test_fail_empty(self):
        passed, detail = rule_retrieval_provenance_recorded(provenance_events=[])
        assert passed is False
        assert "No retrieval provenance events" in detail


class TestPatchIntegrityPin:
    """SOC-2 CC8.1 / HIPAA 164.312(c)(1) — Patch digest pinning."""

    def test_pass_match(self):
        passed, detail = rule_patch_integrity_pin(expected_sha256="abc123", actual_sha256="abc123")
        assert passed is True
        assert "verified" in detail

    def test_fail_mismatch(self):
        passed, detail = rule_patch_integrity_pin(expected_sha256="abc123", actual_sha256="def456")
        assert passed is False
        assert "mismatch" in detail

    def test_fail_missing_expected(self):
        passed, detail = rule_patch_integrity_pin(expected_sha256=None, actual_sha256="abc123")
        assert passed is False

    def test_fail_missing_actual(self):
        passed, detail = rule_patch_integrity_pin(expected_sha256="abc123", actual_sha256=None)
        assert passed is False


class TestPhiPiiRedactionVerified:
    """HIPAA 164.312(c)(2) — PHI/PII redaction."""

    def test_pass_clean(self):
        passed, detail = rule_phi_pii_redaction_verified(
            text="Clean patient record", require_redacted=True
        )
        assert passed is True
        assert "No unredacted" in detail

    def test_fail_ssn(self):
        passed, detail = rule_phi_pii_redaction_verified(
            text="Patient SSN: 123-45-6789", require_redacted=True
        )
        assert passed is False
        assert "PHI/PII pattern" in detail

    def test_pass_when_not_required(self):
        passed, detail = rule_phi_pii_redaction_verified(
            text="Patient SSN: 123-45-6789", require_redacted=False
        )
        assert passed is True

    def test_fail_non_string(self):
        passed, detail = rule_phi_pii_redaction_verified(text=123, require_redacted=True)
        assert passed is False


# ---------------------------------------------------------------------------
# evaluate_rule / evaluate_all tests
# ---------------------------------------------------------------------------

class TestEvaluateRule:
    """Tests for the evaluate_rule dispatcher."""

    def test_known_rule(self):
        passed, detail = evaluate_rule("soc2.cc61.session_idle_timeout", session_idle_seconds=900)
        assert passed is True

    def test_unknown_rule(self):
        passed, detail = evaluate_rule("unknown.rule")
        assert passed is False
        assert "Unknown" in detail


class TestEvaluateAll:
    """Tests for the composite evaluate_all function."""

    def test_evaluates_all_rules_when_context_complete(self):
        context = {
            "session_idle_seconds": 900,
            "max_allowed_seconds": 900,
            "caller_id": "user-123",
            "require_non_empty": True,
            "user_roles": ["admin"],
            "empty_roles_short_circuit": True,
            "endpoint_urls": ["https://api.example.com"],
            "audit_events": [
                {
                    "event": "rag_access_audit",
                    "caller_id": "u1",
                    "timestamp": 1.0,
                    "query_sha256": "abc",
                },
            ],
            "require_hash_chain": True,
            "provenance_events": [
                {
                    "caller_id": "u1",
                    "roles": [],
                    "query_sha256": "abc",
                    "document_ids": [],
                    "timestamp": 1.0,
                },
            ],
            "expected_sha256": "abc",
            "actual_sha256": "abc",
            "webhook_urls": ["https://hooks.example.com"],
            "text": "Clean text",
            "require_redacted": True,
        }
        results = evaluate_all(context)
        # All 9 rules should be evaluated
        assert len(results) == len(SOC2_HIPAA_RULE_REGISTRY)
        assert all(passed for _, passed, _ in results)

    def test_evaluates_subset_when_context_partial(self):
        context = {
            "session_idle_seconds": 900,
            "max_allowed_seconds": 900,
            "caller_id": "user-123",
            "require_non_empty": True,
        }
        results = evaluate_all(context)
        # Only rules whose required params are satisfied
        rule_ids = {r[0] for r in results}
        assert "soc2.cc61.session_idle_timeout" in rule_ids
        assert "hipaa.164312a.unique_user_identification" in rule_ids
        # These should be skipped (missing required params)
        assert "soc2.cc61.fail_closed_access" not in rule_ids  # needs user_roles
        assert "soc2.cc66.tls_enforced_endpoints" not in rule_ids  # needs endpoint_urls


# ---------------------------------------------------------------------------
# Registry completeness test
# ---------------------------------------------------------------------------

def test_registry_has_all_nine_rules():
    """Ensure the SOC-2/HIPAA registry contains exactly the 9 expected rules."""
    expected = {
        "soc2.cc61.session_idle_timeout",
        "soc2.cc61.fail_closed_access",
        "hipaa.164312a.unique_user_identification",
        "soc2.cc66.tls_enforced_endpoints",
        "soc2.cc66.webhook_target_security",
        "soc2.cc71.audit_log_tamper_evidence",
        "soc2.cc71.retrieval_provenance_recorded",
        "soc2.cc81.patch_integrity_pin",
        "hipaa.164312c.phi_pii_redaction_verified",
    }
    assert set(SOC2_HIPAA_RULE_REGISTRY.keys()) == expected


# ---------------------------------------------------------------------------
# run_governance_gate integration test
# ---------------------------------------------------------------------------

def test_run_governance_gate_includes_soc2_hipaa(tmp_path):
    """Verify run_governance_gate evaluates SOC-2/HIPAA rules when context provided."""
    from quality_gate.ai_governance.pipeline import run_governance_gate

    report = run_governance_gate(
        target_root=tmp_path,
        adapters=[],
        models=[],
        session_idle_seconds=900,
        caller_id="ci-runner",
        user_roles=["engineer"],
        endpoint_urls=["https://api.example.com"],
        webhook_urls=["https://hooks.example.com"],
        text_for_phi_pii_check="Clean text",
    )

    # SOC-2/HIPAA rules should appear in results
    soc2_rules = [r for r in report["results"] if r["target_type"] == "control"]
    assert len(soc2_rules) >= 5  # At least the rules with satisfied params
    assert all(r["passed"] for r in soc2_rules)
    assert all(r["target"] == "soc2_hipaa_control" for r in soc2_rules)
