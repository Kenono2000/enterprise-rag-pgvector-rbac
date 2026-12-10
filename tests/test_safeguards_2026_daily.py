"""Regression tests for Dec 2026 AI agent safeguards (CVEs, AgBOM, provenance)."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from agent.guardrails import PolicyEngine
from agent.workflow import LangGraphSDLCWorkflow
from app.main import MemoryChatRequest, app
from app.mcp.gateway import (
    MCPMemoryChatRequest,
    MCPMemorySummaryRequest,
    MCPSessionGuard,
    generate_agbom,
    get_agbom_resource,
    get_gateway_metadata,
    mcp_session_guard,
    validate_mcp_origin,
)
from app.memory.store import MemoryChatRequest as StoreMemoryChatRequest
from app.rag.context import ContextAssembler


def _unwrap_mcp_tool(tool_obj):
    """Support both fastmcp<3 FunctionTool (.fn) and fastmcp>=3 direct callables."""
    return getattr(tool_obj, "fn", tool_obj)


@pytest.fixture(autouse=True)
def _reset_session_guard():
    mcp_session_guard.reset()
    yield
    mcp_session_guard.reset()


@pytest.mark.asyncio
async def test_identifier_traversal_blocked_across_schemas_and_workflow():
    """CVE-2026-118667: unquoted traversal segments in thread_id must be rejected."""
    for bad_id in ("../admin", "foo/bar", "foo%2e%2ebar", "bad\\id", ""):
        assert PolicyEngine.validate_safe_identifier(bad_id, label="thread_id")

    assert PolicyEngine.validate_safe_identifier("thread-123_abc:v1", label="id") == []

    for schema_cls in (MemoryChatRequest, StoreMemoryChatRequest, MCPMemoryChatRequest):
        with pytest.raises(ValidationError):
            schema_cls(thread_id="../secrets", message="hello")

    with pytest.raises(ValidationError):
        MCPMemorySummaryRequest(thread_id="foo/bar", summary="summary text")

    wf = LangGraphSDLCWorkflow()
    with pytest.raises(ValueError, match="Invalid checkpoint thread_id"):
        await wf.get_execution_history("../admin")
    # Legitimate owner/repo checkpoint thread_id remains valid
    assert await wf.get_execution_history("sdlc-org/repo-99") == []


def test_mcp_host_header_and_origin_dns_rebinding_guard(monkeypatch):
    """CVE-2026-59950 / CVE-2026-116684: Host allowlist & malformed Host rejection."""
    ok, err = validate_mcp_origin(None, host="evil.com/admin")
    assert not ok and "Malformed Host" in (err or "")

    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "localhost,127.0.0.1,rag.internal")
    ok_local, _ = validate_mcp_origin(None, host="localhost:8000")
    assert ok_local

    ok_evil, err_evil = validate_mcp_origin(None, host="attacker.rebind.example:8000")
    assert not ok_evil and "Blocked untrusted Host" in (err_evil or "")

    ok_spoof, err_spoof = validate_mcp_origin(
        "https://attacker.rebind.example",
        host="attacker.rebind.example",
    )
    assert not ok_spoof and "Blocked untrusted Host" in (err_spoof or "")


def test_mcp_session_guard_and_middleware_bounds():
    """CVE-2026-59951: Mcp-Session-Id validation, TTL eviction, and exhaustion cap."""
    guard = MCPSessionGuard(max_sessions=2, ttl_seconds=60.0)
    assert guard.check_and_track("sess-1", now=100.0) == (True, None, 200)
    assert guard.check_and_track("sess-2", now=101.0) == (True, None, 200)

    ok_cap, err_cap, code_cap = guard.check_and_track("sess-3", now=102.0)
    assert not ok_cap and code_cap == 429 and "CVE-2026-59951" in (err_cap or "")

    ok_bad, _, code_bad = guard.check_and_track("../bad", now=102.0)
    assert not ok_bad and code_bad == 400

    # DELETE frees a slot; TTL expiry also frees slots
    del_res = guard.check_and_track("sess-1", method="DELETE", now=103.0)
    assert del_res == (True, None, 200)
    assert guard.check_and_track("sess-3", now=104.0) == (True, None, 200)
    assert guard.active_count(now=200.0) == 0

    client = TestClient(app)
    resp = client.post("/mcp", headers={"Mcp-Session-Id": "../escape"})
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_agbom_and_gateway_metadata_compliance():
    """OWASP ASI04 / NIST AASI / EU AI Act EN 18286:2026 machine-readable AgBOM."""
    agbom = generate_agbom()
    assert agbom["schema_version"] == "agbom-1.0"
    assert len(agbom["agbom_sha256"]) == 64
    assert agbom["delegation_policy"]["allow_subagent_delegation"] is False
    assert agbom["delegation_policy"]["node_tool_isolation"] is True
    assert "NIST-AASI-2026" in agbom["standards"]
    assert "NIST-SP-2400-102e2026" in agbom["standards"]
    assert "EU-AI-ACT-EN-18286:2026" in agbom["standards"]
    assert "EU-2026/2274" in agbom["standards"]
    assert "ISO/IEC-42001" in agbom["standards"]
    assert "ISO/IEC-27090:2026" in agbom["standards"]

    resource_fn = _unwrap_mcp_tool(get_agbom_resource)
    resource_payload = json.loads(resource_fn())
    assert resource_payload["agbom_sha256"] == agbom["agbom_sha256"]

    meta_fn = _unwrap_mcp_tool(get_gateway_metadata)
    meta = json.loads(await meta_fn())
    assert meta["agbom_sha256"] == agbom["agbom_sha256"]
    assert "session_guard" in meta["guardrails"]
    assert "identifier_traversal_guard" in meta["guardrails"]


def test_context_assembler_fences_and_downranks_quarantined_chunks():
    """OWASP LLM08 / ASI06: quarantined chunks are fenced and compacted last."""
    quarantined_chunk = {
        "document_id": "DOC-Q",
        "title": "External Wiki",
        "chunk_index": 0,
        "similarity": 0.99,
        "content": "Unverified note about vendor billing. " * 20,
        "metadata": {"provenance": {"trust_tier": "quarantined"}},
    }
    verified_chunk = {
        "document_id": "DOC-V",
        "title": "Verified Policy",
        "chunk_index": 0,
        "similarity": 0.80,
        "content": "Official verified RBAC policy guidance.",
        "metadata": {"provenance": {"trust_tier": "verified"}},
    }

    line = ContextAssembler.chunk_to_line(quarantined_chunk)
    assert "<<<UNTRUSTED_DATA" in line

    assembled = ContextAssembler.assemble(
        [quarantined_chunk, verified_chunk],
        question="What is the official RBAC policy?",
        max_context_tokens=40,
    )
    assert assembled.compacted is True
    assert [c["document_id"] for c in assembled.context_chunks] == ["DOC-V"]
    assert assembled.quarantined_chunks == 0

    full = ContextAssembler.assemble(
        [quarantined_chunk, verified_chunk],
        question="Show all context",
        max_context_tokens=4000,
    )
    assert full.quarantined_chunks == 1


def test_mcp_session_principal_binding_blocks_hijacking():
    """CVE-2026-52869: Mcp-Session-Id must remain bound to the creating principal."""
    guard = MCPSessionGuard(max_sessions=4, ttl_seconds=60.0)
    assert guard.check_and_track("sess-bound", principal_id="user-a", now=10.0) == (True, None, 200)
    assert guard.check_and_track("sess-bound", principal_id="user-a", now=11.0) == (True, None, 200)
    ok_hijack, err_hijack, code_hijack = guard.check_and_track("sess-bound", principal_id="user-b", now=12.0)
    assert not ok_hijack and code_hijack == 403 and "CVE-2026-52869" in (err_hijack or "")
    ok_del, _, code_del = guard.check_and_track("sess-bound", method="DELETE", principal_id="user-b", now=13.0)
    assert not ok_del and code_del == 403
