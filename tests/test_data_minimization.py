"""
tests/test_data_minimization.py
-------------------------------
Tests for consent-gated data-minimization tiers (§D-9).

Covers:
* NONE consent: no content, minimal identity
* L1 minimal: identity + relevance only, no content
* L3 medium: redacted + truncated content
* L5 full: full redacted content
* Secret redaction at L3/L5
* Truncation bounding at L3
* Per-document independence
* Consent level parsing from strings
"""

from __future__ import annotations

from app.rag.data_minimization import (
    L3_MAX_CHARS,
    L3_MAX_SENTENCES,
    ConsentLevel,
    DataMinimizer,
    minimize_for_consent,
    redact_secrets,
)


def _doc(doc_id="doc-1", title="Security Policy", content=None, similarity=0.95):
    if content is None:
        content = (
            "All database access requires zero-trust RBAC role evaluation and "
            "JWT validation. The private key is -----BEGIN RSA PRIVATE KEY----- "
            "and the AWS key is AKIA1234567890ABCDEF. "
            "Employees may work remotely up to two days per week with manager "
            "approval. The API token sk-1234567890abcdefghijklmnop must never "
            "be committed to version control or logged in plaintext. "
            "Database backups are encrypted at rest using AES-256 and stored "
            "in a segregated account. Access logs are retained for 365 days "
            "and reviewed weekly by the security operations team. "
            "Incident response follows the NIST SP 800-61 lifecycle: "
            "preparation, detection, analysis, containment, eradication, "
            "recovery, and post-incident activity. "
        )
    return {
        "document_id": doc_id,
        "title": title,
        "content": content,
        "similarity": similarity,
        "metadata": {"role": "admin", "secret": "sk-1234567890abcdefghijklmnop"},
    }


# ---------------------------------------------------------------------------
# Consent level parsing
# ---------------------------------------------------------------------------


def test_consent_level_from_str_none():
    assert ConsentLevel.from_str(None) is ConsentLevel.NONE
    assert ConsentLevel.from_str("") is ConsentLevel.NONE
    assert ConsentLevel.from_str("0") is ConsentLevel.NONE


def test_consent_level_from_str_l1():
    assert ConsentLevel.from_str("l1") is ConsentLevel.L1
    assert ConsentLevel.from_str("1") is ConsentLevel.L1
    assert ConsentLevel.from_str("minimal") is ConsentLevel.L1
    assert ConsentLevel.from_str("L1") is ConsentLevel.L1


def test_consent_level_from_str_l3():
    assert ConsentLevel.from_str("l3") is ConsentLevel.L3
    assert ConsentLevel.from_str("3") is ConsentLevel.L3
    assert ConsentLevel.from_str("medium") is ConsentLevel.L3


def test_consent_level_from_str_l5():
    assert ConsentLevel.from_str("l5") is ConsentLevel.L5
    assert ConsentLevel.from_str("5") is ConsentLevel.L5
    assert ConsentLevel.from_str("full") is ConsentLevel.L5
    assert ConsentLevel.from_str("complete") is ConsentLevel.L5


def test_consent_level_from_str_unknown_defaults_none():
    assert ConsentLevel.from_str("bogus") is ConsentLevel.NONE


# ---------------------------------------------------------------------------
# NONE consent
# ---------------------------------------------------------------------------


def test_none_consent_no_content_minimal_identity():
    minimizer = DataMinimizer()
    result = minimizer.minimize_document(_doc(), ConsentLevel.NONE)

    assert result.content is None
    assert result.title is None
    assert result.similarity is None
    assert result.document_id == "doc-1"
    assert result.consent_level is ConsentLevel.NONE
    assert result.tier == "NONE"


# ---------------------------------------------------------------------------
# L1 minimal
# ---------------------------------------------------------------------------


def test_l1_minimal_identity_and_relevance_only():
    minimizer = DataMinimizer()
    result = minimizer.minimize_document(_doc(), ConsentLevel.L1)

    assert result.content is None
    assert result.document_id == "doc-1"
    assert result.title == "Security Policy"
    assert result.similarity == 0.95
    assert result.consent_level is ConsentLevel.L1
    assert result.tier == "L1"


# ---------------------------------------------------------------------------
# L3 medium
# ---------------------------------------------------------------------------


def test_l3_redacts_secrets_and_truncates():
    minimizer = DataMinimizer()
    doc = _doc()
    result = minimizer.minimize_document(doc, ConsentLevel.L3)

    assert result.content is not None
    # Secrets redacted
    assert "-----BEGIN RSA PRIVATE KEY-----" not in result.content
    assert "AKIA1234567890ABCDEF" not in result.content
    assert "sk-1234567890abcdefghijklmnop" not in result.content
    assert "[REDACTED:" in result.content
    # Truncated (original is long, L3 bounds it)
    assert result.content_truncated is True
    assert result.content_redacted is True
    assert len(result.content) <= L3_MAX_CHARS
    assert result.consent_level is ConsentLevel.L3
    assert result.tier == "L3"


def test_l3_sentence_bounding():
    minimizer = DataMinimizer()
    doc = _doc()
    result = minimizer.minimize_document(doc, ConsentLevel.L3)
    # At most L3_MAX_SENTENCES worth of content
    sentence_count = len([s for s in result.content.split(". ") if s])
    assert sentence_count <= L3_MAX_SENTENCES + 1  # +1 for sliver fallback


# ---------------------------------------------------------------------------
# L5 full
# ---------------------------------------------------------------------------


def test_l5_full_redacted_content():
    minimizer = DataMinimizer()
    doc = _doc()
    result = minimizer.minimize_document(doc, ConsentLevel.L5)

    assert result.content is not None
    # L5 is full content (not truncated); compare against L3 truncation
    l3_result = minimizer.minimize_document(doc, ConsentLevel.L3)
    assert len(result.content) >= len(l3_result.content)
    # Secrets still redacted
    assert "-----BEGIN RSA PRIVATE KEY-----" not in result.content
    assert "AKIA1234567890ABCDEF" not in result.content
    assert result.content_truncated is False
    assert result.content_redacted is True
    assert result.consent_level is ConsentLevel.L5
    assert result.tier == "L5"


# ---------------------------------------------------------------------------
# redact_secrets helper
# ---------------------------------------------------------------------------


def test_redact_secrets_masks_patterns():
    text = 'password = "sk-1234567890abcdefghijklmnop" and AKIA1234567890ABCDEF'
    out = redact_secrets(text)
    assert "sk-1234567890abcdefghijklmnop" not in out
    assert "AKIA1234567890ABCDEF" not in out
    assert "[REDACTED:" in out


def test_redact_secrets_empty():
    assert redact_secrets("") == ""
    assert redact_secrets("no secrets here") == "no secrets here"


# ---------------------------------------------------------------------------
# minimize_rows / convenience wrapper
# ---------------------------------------------------------------------------


def test_minimize_rows_applies_per_document():
    minimizer = DataMinimizer()
    rows = [_doc(doc_id="doc-1", title="A"), _doc(doc_id="doc-2", title="B")]
    results = minimizer.minimize_rows(rows, ConsentLevel.L3)
    assert len(results) == 2
    assert results[0].document_id == "doc-1"
    assert results[1].document_id == "doc-2"
    assert all(r.content is not None for r in results)


def test_minimize_for_consent_wrapper():
    rows = [_doc()]
    results = minimize_for_consent(rows, ConsentLevel.L5)
    assert len(results) == 1
    assert results[0].consent_level is ConsentLevel.L5
    assert results[0].content is not None


def test_higher_consent_reveals_more():
    """Data minimization is monotonic: L5 reveals >= L3 >= L1 >= NONE."""
    minimizer = DataMinimizer()
    doc = _doc()
    none_r = minimizer.minimize_document(doc, ConsentLevel.NONE)
    l1_r = minimizer.minimize_document(doc, ConsentLevel.L1)
    l3_r = minimizer.minimize_document(doc, ConsentLevel.L3)
    l5_r = minimizer.minimize_document(doc, ConsentLevel.L5)

    # Content length monotonic
    lens = {
        ConsentLevel.NONE: len(none_r.content or ""),
        ConsentLevel.L1: len(l1_r.content or ""),
        ConsentLevel.L3: len(l3_r.content or ""),
        ConsentLevel.L5: len(l5_r.content or ""),
    }
    assert lens[ConsentLevel.NONE] == 0
    assert lens[ConsentLevel.L1] == 0
    assert lens[ConsentLevel.L3] > 0
    assert lens[ConsentLevel.L5] >= lens[ConsentLevel.L3]

    # Metadata detail monotonic
    assert none_r.title is None
    assert l1_r.title is not None
    assert l3_r.title is not None
    assert l5_r.title is not None
