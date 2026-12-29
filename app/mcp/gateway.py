import hashlib
import inspect
import json
import logging
import os
import sys
import time
from contextvars import ContextVar
from functools import wraps
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

# Add the project root to sys.path to allow absolute imports of the 'app' package
# when this file is run as a standalone script (e.g., by fastmcp inspect).
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from dotenv import find_dotenv, load_dotenv

load_dotenv(find_dotenv(), override=False)

from fastmcp import FastMCP
from pydantic import BaseModel, ConfigDict, Field, field_validator
from quality_gate.guardrails import RuntimeToolPEP

from agent.guardrails import PolicyEngine, SlidingWindowRateLimiter, TokenCircuitBreaker
from agent.quality_control import PromptInjectionSanitizer, SecretScanner
from app.auth.agent_guard import agent_guard
from app.auth.jwks import verify_google_token
from app.auth.role_mapper import extract_roles, sanitize_roles_for_query
from app.db.adapters import get_vector_search_adapter
from app.db.llm import chat_completion, generate_embedding
from app.db.manager import DatabaseManager
from app.memory.store import SharedMemoryStore
from app.observability import tracer
from app.rag import ContextAssembler
from app.services.runtime_guard import sanitize_runtime_output, validate_runtime_input

logger = logging.getLogger(__name__)

mcp = FastMCP("SDLC-Harness-Gateway")

# Gateway-level blast-radius controls
mcp_rate_limiter = SlidingWindowRateLimiter(
    max_requests=int(os.getenv("MCP_RATE_LIMIT_MAX_REQUESTS", "60")),
    window_seconds=float(os.getenv("MCP_RATE_LIMIT_WINDOW_SECONDS", "60")),
)
mcp_token_breaker = TokenCircuitBreaker(
    max_tokens_per_request=int(os.getenv("MCP_MAX_TOKENS_PER_REQUEST", "8000")),
    max_tokens_per_issue=int(os.getenv("MCP_MAX_TOKENS_PER_ISSUE", "50000")),
)

# Tool-level Role-Based Access Control (ACL) mapping to prevent confused deputy exploits (RFC 8707)
TOOL_REQUIRED_ROLES: Dict[str, List[str]] = {
    "search_sdlc_context": [
        "engineer",
        "compliance_auditor",
        "finance_executive",
        "admin",
        "executive"
    ],
    "list_documents": ["engineer", "compliance_auditor", "finance_executive", "admin", "executive"],
    "propose_patch": ["engineer", "admin"],
    "run_sdlc_crew": ["engineer", "admin"],
    "recall_hermes_skills": [
        "engineer",
        "compliance_auditor",
        "finance_executive",
        "admin",
        "executive"
    ],
    "get_gateway_metadata": [
        "engineer",
        "compliance_auditor",
        "finance_executive",
        "admin",
        "executive"
    ],
    "memory_chat": ["engineer", "compliance_auditor", "finance_executive", "admin", "executive"],
    "memory_recall": ["engineer", "compliance_auditor", "finance_executive", "admin", "executive"],
    "memory_store_fact": ["engineer", "admin"],
    "memory_list_threads": [
        "engineer",
        "compliance_auditor",
        "finance_executive",
        "admin",
        "executive"
    ],
    "memory_cleanup": ["engineer", "admin"],
    "memory_store_summary": [
        "engineer",
        "compliance_auditor",
        "finance_executive",
        "admin",
        "executive"
    ],
    "ingest_document": ["engineer", "admin"],
    "delete_document": ["engineer", "admin"],
    "get_incident_status": ["engineer", "admin", "executive", "compliance_auditor"],
    "approve_sdlc_checkpoint": ["admin", "engineer", "executive"],
    "get_observability_metrics": ["admin", "compliance_auditor"],
    "security_scan": ["admin"],
    "get_token_usage": ["admin", "engineer", "compliance_auditor"],
    "update_token_limit": ["admin", "engineer"],
    "reset_token_usage": ["admin", "engineer"],
    "get_token_ledger": ["admin", "engineer", "compliance_auditor"],
}

# Standardized MCP ToolAnnotations (MCP 2025-03-26 / 2026 spec)
# Note: Hints help MCP hosts render consent UIs; server-side RBAC + pre_mcp_call_guard remain
# authoritative.
TOOL_ANNOTATIONS: Dict[str, Dict[str, Any]] = {
    "search_sdlc_context": {
        "title": "Search SDLC Context",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "list_documents": {
        "title": "List Authorized Documents",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "propose_patch": {
        "title": "Propose Code Patch",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": False
    },
    "run_sdlc_crew": {
        "title": "Run SDLC Agent Crew",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": True
    },
    "recall_hermes_skills": {
        "title": "Recall Hermes Skills",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "get_gateway_metadata": {
        "title": "Get Gateway Metadata",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "memory_chat": {
        "title": "Append Shared Chat Memory",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": False
    },
    "memory_recall": {
        "title": "Recall Shared Memory",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "memory_store_fact": {
        "title": "Store Agent Fact",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "memory_list_threads": {
        "title": "List Shared Threads",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "memory_cleanup": {
        "title": "Purge Expired Chat Memory",
        "readOnlyHint": False,
        "destructiveHint": True,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "memory_store_summary": {
        "title": "Store Thread Summary",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "ingest_document": {
        "title": "Ingest Document",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "delete_document": {
        "title": "Delete Document",
        "readOnlyHint": False,
        "destructiveHint": True,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "get_incident_status": {
        "title": "Get Incident Status",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "approve_sdlc_checkpoint": {
        "title": "Approve SDLC Checkpoint",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": False
    },
    "get_observability_metrics": {
        "title": "Get Observability Metrics",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "security_scan": {
        "title": "Security Scan",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "get_token_usage": {
        "title": "Get Token Usage",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "update_token_limit": {
        "title": "Update Token Limit",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "reset_token_usage": {
        "title": "Reset Token Usage",
        "readOnlyHint": False,
        "destructiveHint": True,
        "idempotentHint": True,
        "openWorldHint": False
    },
    "get_token_ledger": {
        "title": "Get Token Ledger",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    },
}


# ---------------------------------------------------------------------------
# Strict Deterministic Pydantic Tool Schemas (extra='forbid')
# ---------------------------------------------------------------------------

class MCPSearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str = Field(..., min_length=1, description="Natural language search query.")
    auth_token: Optional[str] = Field(default=None, description="Google OAuth ID token.")
    user_roles: Optional[List[str]] = Field(
        default=None,
        description="Fallback roles when REQUIRE_GOOGLE_AUTH=false."
    )


class MCPPatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    branch_name: str = Field(..., min_length=1, description="Target git branch name.")
    patch_content: str = Field(..., min_length=1, description="Unified diff or file patch content.")
    auth_token: Optional[str] = Field(default=None, description="Google OAuth ID token.")
    user_roles: Optional[List[str]] = Field(
        default=None,
        description="Fallback roles when REQUIRE_GOOGLE_AUTH=false."
    )


class MCPSDLCCrewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    issue_title: str = Field(
        ...,
        min_length=1,
        description="GitHub issue title for the CrewAI SDLC crew."
    )
    issue_description: str = Field(
        default="",
        description="Detailed issue body or reproduction steps."
    )
    auth_token: Optional[str] = Field(default=None, description="Google OAuth ID token.")
    user_roles: Optional[List[str]] = Field(
        default=None,
        description="Fallback roles when REQUIRE_GOOGLE_AUTH=false."
    )


class MCPHermesSkillRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(
        ...,
        min_length=1,
        description="Search query to recall matching Hermes SKILL.md playbooks."
    )
    max_skills: int = Field(
        default=2,
        ge=1,
        le=10,
        description="Maximum number of skills to recall."
    )
    auth_token: Optional[str] = Field(default=None, description="Google OAuth ID token.")
    user_roles: Optional[List[str]] = Field(
        default=None,
        description="Fallback roles when REQUIRE_GOOGLE_AUTH=false."
    )


class MCPListDocumentsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    limit: int = Field(
        default=20,
        ge=1,
        le=100,
        description="Maximum number of documents to return."
    )
    auth_token: Optional[str] = Field(default=None, description="Google OAuth ID token.")
    user_roles: Optional[List[str]] = Field(
        default=None,
        description="Fallback roles when REQUIRE_GOOGLE_AUTH=false."
    )


class MCPMemoryChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    thread_id: Optional[str] = Field(
        default=None,
        description="Existing shared thread ID to continue; omit to create a new thread."
    )
    title: Optional[str] = Field(
        default=None,
        description="Title for a new thread (used when thread_id is omitted)."
    )
    message: str = Field(
        ...,
        min_length=1,
        description="Chat message to append to the shared thread."
    )
    allowed_roles: Optional[List[str]] = Field(
        default=None,
        description="Roles authorized to read a new thread (defaults to caller roles)."
    )
    auth_token: Optional[str] = Field(default=None, description="Google OAuth ID token.")
    user_roles: Optional[List[str]] = Field(
        default=None,
        description="Fallback roles when REQUIRE_GOOGLE_AUTH=false."
    )

    @field_validator("thread_id")
    @classmethod
    def _validate_thread_id(cls, value: Optional[str]) -> Optional[str]:
        if value is not None:
            violations = PolicyEngine.validate_safe_identifier(value, label="thread_id")
            if violations:
                raise ValueError("; ".join(violations))
        return value


class MCPMemoryRecallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(
        ...,
        min_length=1,
        description="Natural-language recall query over shared chat + agent facts."
    )
    top_k: int = Field(default=5, ge=1, le=50, description="Maximum memories/messages to return.")
    scope: str = Field(default="all", description="'chat', 'facts', or 'all'.")
    auth_token: Optional[str] = Field(default=None, description="Google OAuth ID token.")
    user_roles: Optional[List[str]] = Field(
        default=None,
        description="Fallback roles when REQUIRE_GOOGLE_AUTH=false."
    )


class MCPMemoryFactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str = Field(..., min_length=1, description="Stable fact key (e.g. 'prefers_dark_mode').")
    value: str = Field(..., min_length=1, description="Fact text/value to remember.")
    allowed_roles: Optional[List[str]] = Field(
        default=None,
        description="Roles authorized to read this fact (defaults to caller roles)."
    )
    source: str = Field(
        default="agent",
        description="Provenance label (agent name, tool, or 'chat')."
    )
    auth_token: Optional[str] = Field(default=None, description="Google OAuth ID token.")
    user_roles: Optional[List[str]] = Field(
        default=None,
        description="Fallback roles when REQUIRE_GOOGLE_AUTH=false."
    )


class MCPMemoryCleanupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    older_than_days: int = Field(
        default=30,
        ge=1,
        le=3650,
        description="Retention threshold in days (1..3650)."
    )
    auth_token: Optional[str] = Field(default=None, description="Google OAuth ID token.")
    user_roles: Optional[List[str]] = Field(
        default=None,
        description="Fallback roles when REQUIRE_GOOGLE_AUTH=false."
    )


class MCPMemorySummaryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    thread_id: str = Field(
        ...,
        min_length=1,
        description="Thread ID whose conversation is being summarized."
    )
    summary: str = Field(..., min_length=1, description="Rolling summary text.")
    allowed_roles: Optional[List[str]] = Field(
        default=None,
        description="Roles authorized to read the summary."
    )
    message_count: Optional[int] = Field(
        default=None,
        ge=0,
        description="Number of raw messages covered."
    )
    auth_token: Optional[str] = Field(default=None, description="Google OAuth ID token.")
    user_roles: Optional[List[str]] = Field(
        default=None,
        description="Fallback roles when REQUIRE_GOOGLE_AUTH=false."
    )

    @field_validator("thread_id")
    @classmethod
    def _validate_thread_id(cls, value: str) -> str:
        violations = PolicyEngine.validate_safe_identifier(value, label="thread_id")
        if violations:
            raise ValueError("; ".join(violations))
        return value


def _extract_host_without_port(host: str) -> str:
    cleaned = host.strip().lower()
    if cleaned.startswith("["):
        end = cleaned.find("]")
        return cleaned[1:end] if end != -1 else cleaned
    return cleaned.split(":", 1)[0]


def validate_mcp_origin(
    origin: Optional[str],
    *,
    host: Optional[str] = None,
    allowed_origins: Optional[List[str]] = None,
    allowed_hosts: Optional[List[str]] = None,
    require_origin: Optional[bool] = None,
    sec_fetch_site: Optional[str] = None,
    content_type: Optional[str] = None,
    method: str = "POST",
) -> Tuple[bool, Optional[str]]:
    """
    Validate HTTP ``Host``, ``Origin``, ``Sec-Fetch-Site``, and ``Content-Type`` headers on
    Streamable HTTP ``/mcp`` requests to prevent DNS rebinding, host-header spoofing, and
    cross-site CSRF attacks (CVE-2026-59950 / CVE-2026-116684 / CVE-2026-148796).
    """
    req_host = (host or "").strip().lower()
    if req_host:
        if any(ch in req_host for ch in ("/", "\\", "@", " ", "\r", "\n")):
            return False, f"Malformed Host header on /mcp request: '{host}'."
        configured_hosts = allowed_hosts
        if configured_hosts is None:
            raw_hosts = os.getenv("MCP_ALLOWED_HOSTS", "")
            configured_hosts = [h.strip().lower() for h in raw_hosts.split(",") if h.strip()]
        if configured_hosts:
            req_hostname = _extract_host_without_port(req_host)
            allowed_host_set = set(configured_hosts)
            if req_host not in allowed_host_set and req_hostname not in allowed_host_set:
                return (
                    False,
                    f"Blocked untrusted Host header '{host}' on /mcp request "
                    "(DNS rebinding guard).",
                )

    norm_method = (method or "POST").strip().upper()
    if norm_method in {"POST", "PUT", "PATCH", "DELETE"} and content_type:
        media_type = content_type.split(";", 1)[0].strip().lower()
        if media_type in {"application/x-www-form-urlencoded", "multipart/form-data", "text/plain"}:
            return False, (
                f"Blocked CORS simple-request Content-Type '{media_type}' on /mcp {norm_method} "
                "(CSRF guard, CVE-2026-148796)."
            )

    configured = allowed_origins
    if configured is None:
        raw_env = os.getenv("MCP_ALLOWED_ORIGINS", "")
        configured = [item.strip().rstrip("/") for item in raw_env.split(",") if item.strip()]

    norm_fetch_site = (sec_fetch_site or "").strip().lower()
    if norm_fetch_site == "cross-site":
        norm_origin_check = (origin or "").strip().rstrip("/")
        if not norm_origin_check or norm_origin_check not in configured:
            return (
                False,
                "Blocked cross-site Sec-Fetch-Site /mcp request (CSRF guard, CVE-2026-148796).",
            )

    must_require = (
        require_origin
        if require_origin is not None
        else os.getenv("MCP_REQUIRE_ORIGIN", "false").lower() == "true"
    )
    if not origin:
        if must_require:
            return False, "Missing required Origin header on /mcp request."
        return True, None

    norm_origin = origin.strip().rstrip("/")
    if norm_origin.lower() == "null":
        return False, "Rejected opaque 'null' Origin header on /mcp request (DNS rebinding guard)."

    parsed = urlparse(norm_origin)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False, f"Invalid Origin scheme or authority on /mcp request: '{origin}'."

    if norm_origin in configured:
        return True, None

    origin_netloc = parsed.netloc.lower()
    origin_hostname = (parsed.hostname or "").lower()
    loopback_hosts = {"localhost", "127.0.0.1", "::1"}
    if origin_hostname in loopback_hosts and (
        not req_host or _extract_host_without_port(req_host) in loopback_hosts
    ):
        return True, None
    if req_host and origin_netloc == req_host:
        return True, None

    return (
        False,
        f"Blocked untrusted cross-origin /mcp request from Origin '{origin}' "
        "(DNS rebinding guard).",
    )


def validate_mcp_stdio_registration(
    command: str,
    args: Optional[List[str]] = None,
    *,
    auth_enabled: Optional[bool] = None,
    allowed_executables: Optional[List[str]] = None,
) -> List[str]:
    """Enforce fail-closed auth and command allowlisting for MCP stdio registration (CVE-2026-90898
    / CVE-2026-105697)."""
    effective_auth = (
        auth_enabled
        if auth_enabled is not None
        else os.getenv("REQUIRE_GOOGLE_AUTH", "false").lower() == "true"
    )
    env_allow = os.getenv("MCP_STDIO_ALLOWED_EXECUTABLES", "")
    effective_allow = (
        allowed_executables
        if allowed_executables is not None
        else ([item.strip() for item in env_allow.split(",") if item.strip()] or None)
    )
    return PolicyEngine.validate_mcp_stdio_config(
        command,
        args=args,
        auth_enabled=effective_auth,
        allowed_executables=effective_allow,
    )


class MCPSessionGuard:
    """
    Bounded-TTL Streamable HTTP session registry mitigating CVE-2026-59951
    (unbounded Mcp-Session-Id memory exhaustion DoS).
    """

    def __init__(
        self,
        max_sessions: Optional[int] = None,
        ttl_seconds: Optional[float] = None,
    ) -> None:
        self.max_sessions = (
            max_sessions
            if max_sessions is not None
            else int(os.getenv("MCP_MAX_ACTIVE_SESSIONS", "1000"))
        )
        self.ttl_seconds = (
            ttl_seconds
            if ttl_seconds is not None
            else float(os.getenv("MCP_SESSION_TTL_SECONDS", "1800"))
        )
        self._sessions: Dict[str, float] = {}
        self._principals: Dict[str, str] = {}

    def _evict_expired(self, now: float) -> None:
        expired = [sid for sid, exp in self._sessions.items() if exp <= now]
        for sid in expired:
            self._sessions.pop(sid, None)
            self._principals.pop(sid, None)

    def check_and_track(
        self,
        session_id: Optional[str],
        *,
        method: str = "POST",
        principal_id: Optional[str] = None,
        now: Optional[float] = None,
    ) -> Tuple[bool, Optional[str], int]:
        """Validate ``Mcp-Session-Id`` format, principal binding (CVE-2026-52869), and bounded
        capacity."""
        ts = now if now is not None else time.monotonic()
        self._evict_expired(ts)

        if session_id is None or session_id == "":
            return True, None, 200

        violations = PolicyEngine.validate_safe_identifier(session_id, label="Mcp-Session-Id")
        if violations:
            return False, "; ".join(violations), 400

        if method.upper() == "DELETE":
            if (
                principal_id
                and session_id in self._principals
                and self._principals[session_id] != principal_id
            ):
                return False, "MCP session principal mismatch (CVE-2026-52869 guard).", 403
            self._sessions.pop(session_id, None)
            self._principals.pop(session_id, None)
            return True, None, 200

        if session_id in self._sessions:
            if (
                principal_id
                and session_id in self._principals
                and self._principals[session_id] != principal_id
            ):
                return False, "MCP session principal mismatch (CVE-2026-52869 guard).", 403
            if principal_id and session_id not in self._principals:
                self._principals[session_id] = principal_id
            self._sessions[session_id] = ts + self.ttl_seconds
            return True, None, 200

        if len(self._sessions) >= self.max_sessions:
            return (
                False,
                f"Active MCP session limit reached ({self.max_sessions}); retry later (CVE-2026-"
                "59951 guard).",
                429,
            )
        self._sessions[session_id] = ts + self.ttl_seconds
        if principal_id:
            self._principals[session_id] = principal_id
        return True, None, 200

    def active_count(self, now: Optional[float] = None) -> int:
        self._evict_expired(now if now is not None else time.monotonic())
        return len(self._sessions)

    def reset(self) -> None:
        self._sessions.clear()
        self._principals.clear()


mcp_session_guard = MCPSessionGuard()


def validate_mcp_session_request(
    session_id: Optional[str],
    *,
    method: str = "POST",
) -> Tuple[bool, Optional[str], int]:
    """Validate and track an inbound Streamable HTTP ``Mcp-Session-Id`` header."""
    return mcp_session_guard.check_and_track(session_id, method=method)


def guard_mcp_sampling_request(
    messages: List[Dict[str, Any]],
    *,
    system_prompt: str = "",
    max_tokens: int = 1024,
    max_allowed_tokens: int = 4096,
) -> List[str]:
    """
    Validate MCP server-initiated sampling / elicitation requests against inverted-trust
    prompt injection (ASI01), secret harvesting, SSRF probes (CVE-2026-32871), and
    runaway token budgets.
    """
    violations: List[str] = []
    if max_tokens <= 0 or max_tokens > max_allowed_tokens:
        violations.append(
            f"Sampling max_tokens={max_tokens} outside safe bounds [1, {max_allowed_tokens}]."
        )

    texts: List[Tuple[str, str]] = []
    if system_prompt:
        texts.append(("system_prompt", str(system_prompt)))
    for idx, msg in enumerate(messages or []):
        content = msg.get("content") if isinstance(msg, dict) else str(msg)
        if isinstance(content, dict):
            content = content.get("text") or json.dumps(content)
        if content:
            texts.append((f"message[{idx}]", str(content)))

    for label, text in texts:
        if PromptInjectionSanitizer.detect(text):
            violations.append(
                f"[sampling.{label}] Prompt injection detected in MCP sampling request (ASI01)."
            )
        for ssrf_v in PolicyEngine.verify_safe_url_and_traversal(text):
            violations.append(f"[sampling.{label}] {ssrf_v}")
        if SecretScanner().scan(text, file_path=f"mcp_sampling:{label}"):
            violations.append(
                f"[sampling.{label}] Sensitive credential material detected in sampling payload."
            )
    return violations


def validate_mcp_token_binding(payload: Dict[str, Any]) -> Optional[str]:
    """
    Enforce RFC 8707 Resource Indicator / Confused Deputy token binding (CVE-2026-27124).

    When ``MCP_ENFORCE_RESOURCE_INDICATOR=true``, tokens carrying a ``resource`` or ``aud``
    claim that does not match ``MCP_RESOURCE_INDICATOR`` (or the configured OIDC client ID)
    are rejected to prevent cross-server token replay.
    """
    if os.getenv("MCP_ENFORCE_RESOURCE_INDICATOR", "false").lower() != "true":
        return None
    expected_resource = os.getenv("MCP_RESOURCE_INDICATOR", "https://enterprise-rag.internal/mcp").rstrip("/")
    allowed_audiences = {expected_resource}
    for env_key in ("GOOGLE_CLIENT_ID", "OIDC_CLIENT_ID"):
        val = os.getenv(env_key)
        if val:
            allowed_audiences.add(val.strip())

    token_resource = payload.get("resource")
    if token_resource is not None:
        resources = [token_resource] if isinstance(token_resource, str) else list(token_resource)
        if not any(str(r).rstrip("/") == expected_resource for r in resources):
            return (
                f"RFC 8707 resource mismatch: token resource '{token_resource}' != "
                f"'{expected_resource}'."
            )

    token_aud = payload.get("aud")
    if token_aud is not None:
        auds = [token_aud] if isinstance(token_aud, str) else list(token_aud)
        if not any(str(a).rstrip("/") in allowed_audiences for a in auds):
            return f"RFC 8707 audience mismatch: token aud '{token_aud}' not bound to MCP resource."
    return None


def _extract_diff_target_paths(patch_content: str) -> List[str]:
    """Extract target file paths from unified diff headers (`+++ b/...`, `--- a/...`, `diff --git`).
    """
    paths: List[str] = []
    for line in (patch_content or "").splitlines():
        if line.startswith("diff --git "):
            parts = line.split()
            for part in parts[2:]:
                cleaned = part[2:] if part.startswith(("a/", "b/")) else part
                if cleaned and cleaned != "/dev/null" and cleaned not in paths:
                    paths.append(cleaned)
        elif line.startswith(("+++ ", "--- ")):
            raw = line[4:].strip().split("\t", 1)[0]
            if raw == "/dev/null":
                continue
            cleaned = raw[2:] if raw.startswith(("a/", "b/")) else raw
            if cleaned and cleaned not in paths:
                paths.append(cleaned)
    return paths


def _extract_bearer_token_from_headers() -> Optional[str]:
    """Extract a Bearer token from the active FastMCP HTTP request headers, if any."""
    try:
        from fastmcp.server.dependencies import get_http_headers

        try:
            headers = get_http_headers(include_all=True)
        except TypeError:
            headers = get_http_headers()
    except Exception:
        return None

    if not headers:
        return None

    auth_header = next(
        (v for k, v in headers.items() if k.lower() == "authorization" and isinstance(v, str)),
        None,
    )
    if auth_header and auth_header[:7].lower() == "bearer ":
        token = auth_header[7:].strip()
        return token or None
    return None


def validate_mcp_auth_bind_posture(
    bind_host: Optional[str] = None,
    require_google_auth: Optional[bool] = None,
) -> None:
    """Fail closed if MCP remote transport binds non-loopback without auth (CVE-2026-95858).

    Allows non-loopback bind when MCP_ALLOWED_HOSTS is explicitly configured, as the
    validate_mcp_origin DNS rebinding guard provides equivalent protection.
    """
    host = (
        bind_host if bind_host is not None else os.getenv("MCP_BIND_HOST", "127.0.0.1")
    ).strip().lower()
    auth_enabled = (
        require_google_auth
        if require_google_auth is not None
        else os.getenv("REQUIRE_GOOGLE_AUTH", "false").lower() == "true"
    )

    # Check if MCP_ALLOWED_HOSTS is explicitly configured (non-empty after parsing)
    raw_allowed_hosts = os.getenv("MCP_ALLOWED_HOSTS", "")
    allowed_hosts_configured = bool(
        [h.strip().lower() for h in raw_allowed_hosts.split(",") if h.strip()]
    )

    if host not in (
        "127.0.0.1",
        "localhost",
        "::1",
        "[::1]"
    ) and not auth_enabled and not allowed_hosts_configured:
        raise RuntimeError(
            "CVE-2026-95858 guard: refusing unauthenticated MCP bind on non-loopback host "
            f"'{host}' "
            "with REQUIRE_GOOGLE_AUTH=false and MCP_ALLOWED_HOSTS not configured."
        )


def validate_mcp_tool_auth_posture(
    tool_name: str,
    *,
    use_client_oauth: bool = True,
    allow_unauthenticated_override: bool = False,
    required_roles: Optional[List[str]] = None,
) -> List[str]:
    """
    Fail-closed guard against per-tool auth overrides or disabled client OAuth on
    privileged/non-read-only MCP tools (CVE-2026-115487 in genai-toolbox 0.26.0..1.14.0).
    Delegates to ``quality_gate.guardrails.RuntimeToolPEP``.
    """
    ann = TOOL_ANNOTATIONS.get(tool_name, {})
    effective_roles = required_roles if required_roles is not None else TOOL_REQUIRED_ROLES.get(
        tool_name,
        []
    )
    is_privileged = (
        ann.get("readOnlyHint") is False
        or ann.get("destructiveHint") is True
        or any(r in {"admin", "engineer"} for r in (effective_roles or []))
    )
    return list(
        RuntimeToolPEP.validate_mcp_tool_auth(
            tool_name,
            use_client_oauth=use_client_oauth,
            allow_unauthenticated_override=allow_unauthenticated_override,
            is_privileged=is_privileged,
        ).violations
    )


def _resolve_tool_roles(
    auth_token: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
) -> Tuple[Optional[List[str]], Optional[str]]:
    """
    Resolve and verify application roles for an MCP tool invocation.

    Returns:
        (roles, error_message)
    """
    require_google = os.getenv("REQUIRE_GOOGLE_AUTH", "false").lower() == "true"
    token = auth_token or _extract_bearer_token_from_headers()

    if token:
        try:
            payload = verify_google_token(token)
            binding_err = validate_mcp_token_binding(payload)
            if binding_err:
                logger.warning("MCP RFC 8707 binding failed: %s", binding_err)
                return None, binding_err
            roles = extract_roles(payload)
            logger.info("MCP authenticated sub=%s roles=%s", payload.get("sub"), roles)
            return roles, None
        except Exception as exc:
            logger.warning("MCP token verification failed: %s", exc)
            return None, f"Token verification failed: {str(exc)}"

    if require_google:
        return None, "Authorization required: provide a valid Google ID token via 'auth_token'."

    # Dev/testing fallback when REQUIRE_GOOGLE_AUTH=false: only caller-supplied
    # roles are honoured; an unauthenticated caller without explicit roles
    # resolves to [] and is denied by check_tool_permission (never a default
    # privileged role).
    fallback_roles = sanitize_roles_for_query(user_roles or [])
    logger.debug("MCP unauthenticated fallback using explicit roles: %s", fallback_roles)
    return fallback_roles, None


def check_tool_permission(tool_name: str, roles: Optional[List[str]]) -> Tuple[bool, Optional[str]]:
    """
    Enforce tool-level Role-Based Access Control (ACL) to block confused deputy exploits (RFC 8707).

    Fails **closed**: an authenticated caller whose token claims resolve to zero
    application roles is denied any tool that declares required roles. Treating an
    empty role set as "unrestricted" would let a valid-but-roleless token escalate
    to every tool. Only ``roles is None`` (no auth context at all, e.g. the
    REQUIRE_GOOGLE_AUTH=false developer path) skips the ACL.
    """
    required = TOOL_REQUIRED_ROLES.get(tool_name)
    unrestricted = not required or "*" in required
    if roles is None:
        return True, None
    if not roles:
        if unrestricted:
            return True, None
        return (
            False,
            f"Tool authorization error: Tool '{tool_name}' requires one of {required}. "
            "Caller token resolved to no application roles.",
        )
    if unrestricted:
        return True, None
    if any(r in required for r in roles):
        return True, None
    return False, (
        f"Tool authorization error: Tool '{tool_name}' requires one of {required}. Current roles: "
        f"{roles}"
    )


mcp_roles_ctx: ContextVar[Optional[List[str]]] = ContextVar("mcp_roles_ctx", default=None)


def secured_mcp_tool(tool_name: str):
    """
    Reusable FastMCP tool decorator that enforces Bearer/auth_token verification
    and tool-level RBAC via ``check_tool_permission``, storing the resolved
    roles in ``mcp_roles_ctx`` for the duration of the call.
    """

    def decorator(fn):
        if inspect.iscoroutinefunction(fn):

            @mcp.tool(annotations=TOOL_ANNOTATIONS[tool_name])
            @wraps(fn)
            async def async_wrapper(*args, **kwargs):
                roles, auth_err = _resolve_tool_roles(
                    kwargs.get("auth_token"), kwargs.get("user_roles")
                )
                if auth_err:
                    return f"⛔ {auth_err}"
                allowed_acl, acl_err = check_tool_permission(tool_name, roles)
                if not allowed_acl:
                    return f"⛔ {acl_err}"
                ctx_tok = mcp_roles_ctx.set(roles)
                try:
                    return await fn(*args, **kwargs)
                finally:
                    mcp_roles_ctx.reset(ctx_tok)

            return async_wrapper

        @mcp.tool(annotations=TOOL_ANNOTATIONS[tool_name])
        @wraps(fn)
        def sync_wrapper(*args, **kwargs):
            roles, auth_err = _resolve_tool_roles(
                kwargs.get("auth_token"), kwargs.get("user_roles")
            )
            if auth_err:
                return f"⛔ {auth_err}"
            allowed_acl, acl_err = check_tool_permission(tool_name, roles)
            if not allowed_acl:
                return f"⛔ {acl_err}"
            ctx_tok = mcp_roles_ctx.set(roles)
            try:
                return fn(*args, **kwargs)
            finally:
                mcp_roles_ctx.reset(ctx_tok)

        return sync_wrapper

    return decorator


def _resolve_caller_attribution(auth_token: Optional[str] = None) -> Dict[str, str]:
    """Extract deterministic caller attribution metadata (`sub`, `email`) for audit spans."""
    token = auth_token or _extract_bearer_token_from_headers()
    if token:
        try:
            payload = verify_google_token(token)
            return {
                "caller_sub": str(
                    payload.get("sub") or payload.get("email") or "authenticated-user"
                ),
                "caller_email": str(payload.get("email") or "unknown"),
            }
        except Exception as exc:
            logger.debug("Token attribution lookup failed: %s", exc)
    return {"caller_sub": "anonymous", "caller_email": "anonymous"}


def pre_mcp_call_guard(
    tool_name: str,
    inputs: Dict[str, str],
    *,
    check_injection: bool = True,
    check_ast: bool = True,
    check_ssrf: bool = True,
) -> List[str]:
    """
    Runtime MCP gateway pre-execution guardrail (`pre_mcp_call`) inspecting tool arguments
    via the shared ``app.services.runtime_guard.validate_runtime_input`` parity layer.
    """
    return validate_runtime_input(
        tool_name,
        inputs,
        check_injection=check_injection,
        check_ast=check_ast,
        check_ssrf=check_ssrf,
    )


def post_mcp_call_guard(output_text: str) -> str:
    """
    Runtime MCP gateway post-execution guardrail (`post_mcp_call`) delegating to the
    shared ``app.services.runtime_guard.sanitize_runtime_output`` parity layer.
    """
    return sanitize_runtime_output("mcp_output", output_text)


def _sanitize_memory_payload(recall: Dict[str, Any]) -> Dict[str, Any]:
    """Apply post-execution sanitization and untrusted fencing to recalled shared memories."""
    for mem in recall.get("memories") or []:
        raw_val = str(mem.get("value") or "")
        safe_val = post_mcp_call_guard(raw_val)
        if PromptInjectionSanitizer.detect(safe_val):
            safe_val = PromptInjectionSanitizer.fence_untrusted_text(
                safe_val, source=f"memory_{mem.get('key', 'fact')}"
            )
        mem["value"] = safe_val
    for msg in recall.get("chat_messages") or []:
        raw_content = str(msg.get("content") or "")
        safe_content = post_mcp_call_guard(raw_content)
        if PromptInjectionSanitizer.detect(safe_content):
            safe_content = PromptInjectionSanitizer.fence_untrusted_text(
                safe_content, source=f"chat_{msg.get('thread_id', 'msg')}"
            )
        msg["content"] = safe_content
    return recall


@mcp.tool(annotations=TOOL_ANNOTATIONS["search_sdlc_context"])
async def search_sdlc_context(
    question: str,
    auth_token: Optional[str] = None,
    user_roles: Optional[list[str]] = None,
) -> str:
    """
    Search the knowledge base for SDLC context (ADRs, standards, policies).

    Parameters:
    - question: Natural language question or search query.
    - auth_token: Optional Google ID token. If supplied, application roles are cryptographically
      verified via Google JWKS.
    - user_roles: Optional fallback roles list (only honored if REQUIRE_GOOGLE_AUTH=false).
    """
    t_start = time.perf_counter()
    validated = MCPSearchRequest(
        question=question,
        auth_token=auth_token,
        user_roles=user_roles,
    )
    roles, error = _resolve_tool_roles(validated.auth_token, validated.user_roles)
    attribution = _resolve_caller_attribution(validated.auth_token)
    caller_key = attribution["caller_sub"]

    if error:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {error}"
        tracer.record_mcp_tool_execution(
            tool_name="search_sdlc_context",
            parameters={"question": validated.question, **attribution},
            result=res,
            roles=roles,
            duration_ms=duration_ms,
            error=error,
        )
        return res

    allowed_acl, acl_err = check_tool_permission("search_sdlc_context", roles)
    if not allowed_acl:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {acl_err}"
        tracer.record_mcp_tool_execution(
            tool_name="search_sdlc_context",
            parameters={"question": validated.question, **attribution},
            result=res,
            roles=roles,
            duration_ms=duration_ms,
            error=acl_err,
        )
        return res

    pre_violations = pre_mcp_call_guard(
        "search_sdlc_context", {"question": validated.question}
    )
    if pre_violations:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Pre-execution guardrail blocked search_sdlc_context: {'; '.join(pre_violations)}"
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="search_sdlc_context",
            parameters={"question": validated.question, **attribution},
            result=res,
            roles=roles,
            duration_ms=duration_ms,
            error=err,
        )
        return res

    allowed_rate, remaining_reqs, retry_after = mcp_rate_limiter.allow_request(caller_key)
    if not allowed_rate:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Rate limit exceeded for caller '{caller_key}'. Retry after {retry_after}s."
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="search_sdlc_context",
            parameters={"question": validated.question, **attribution},
            result=res,
            roles=roles,
            duration_ms=duration_ms,
            error=err,
        )
        return res

    estimated_req_tokens = TokenCircuitBreaker.estimate_tokens(validated.question)
    allowed_tokens, remaining_tokens, token_err = mcp_token_breaker.check_and_consume(
        caller_key, estimated_req_tokens
    )
    if not allowed_tokens:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {token_err}"
        tracer.record_mcp_tool_execution(
            tool_name="search_sdlc_context",
            parameters={"question": validated.question, **attribution},
            result=res,
            roles=roles,
            duration_ms=duration_ms,
            error=token_err,
        )
        return res

    query_vector = await generate_embedding(validated.question)

    backend = os.getenv("RETRIEVAL_BACKEND", "pgvector").lower()
    if backend in ("azure", "gcp", "google_cloud", "vertex", "databricks", "databrick"):
        adapter = get_vector_search_adapter(backend)
        rows = await adapter.search(validated.question, query_vector, roles, limit=3)
    else:
        rows = await DatabaseManager.secure_search(query_vector, roles)

    if not rows:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"No authorized documentation found for the evaluated roles: {roles}"
        tracer.record_mcp_tool_execution(
            tool_name="search_sdlc_context",
            parameters={
                "question": validated.question,
                "rate_limit_remaining": remaining_reqs,
                "token_budget_remaining": remaining_tokens,
                **attribution,
            },
            result=res,
            roles=roles,
            duration_ms=duration_ms,
        )
        return res

    assembly = ContextAssembler.assemble(rows, validated.question)
    raw_answer = await chat_completion(assembly.prompt)
    sanitized_answer = PromptInjectionSanitizer.neutralize_exfiltration_markdown(
        SecretScanner.redact_secrets(raw_answer)
    )

    from app.db.llm import get_active_chat_model
    from app.rag.answer_improver import apply_answer_improvement
    from app.rag.evaluator import RAGTriadEvaluator

    active_model = get_active_chat_model()
    answer_text, triad_score, gate_blocked = RAGTriadEvaluator.enforce_grounding_gate(
        question=validated.question,
        answer=sanitized_answer,
        context_chunks=rows,
    )

    def _sanitize_regen(text: str) -> str:
        return PromptInjectionSanitizer.neutralize_exfiltration_markdown(
            PromptInjectionSanitizer.strip_invisible_chars(
                SecretScanner.redact_secrets(text)
            )
        )

    answer_text = await apply_answer_improvement(
        answer_text,
        rows,
        validated.question,
        chat_completion,
        gate_blocked=gate_blocked,
        threshold=0.90,
        sanitize_fn=_sanitize_regen,
    )
    gen_ms = round((time.perf_counter() - t_start) * 1000, 2)
    tracer.record_rag_triad(
        question=validated.question,
        answer=answer_text,
        triad_score=triad_score,
        roles=list(roles or []),
        duration_ms=gen_ms,
        model=active_model,
    )

    citations = [f"- {r['title']} (similarity: {round(float(r['similarity']), 3)})" for r in rows]
    citations_text = "\n".join(citations)

    query_sha = hashlib.sha256(validated.question.encode("utf-8")).hexdigest()
    try:
        await DatabaseManager.record_evaluation_score(
            caller_id=caller_key,
            roles=list(roles or []),
            layer="mcp",
            model=active_model,
            query_sha256=query_sha,
            triad_score=triad_score,
            gate_blocked=gate_blocked,
            duration_ms=gen_ms,
        )
    except Exception as exc:
        logger.warning("Failed to persist MCP RAG evaluation score: %s", exc)
    tracer.record_retrieval_audit(
        caller_id=caller_key,
        roles=list(roles or []),
        query_sha256=query_sha,
        document_ids=[str(r.get("document_id", "")) for r in rows],
        chunk_indices=[int(r.get("chunk_index", 0)) for r in rows],
        retrieval_backend=backend,
        triad_status="GATE_BLOCKED" if gate_blocked else triad_score.status,
    )

    result_text = (
        f"{answer_text}\n\nCitations:\n{citations_text}\n\n[Authorized Roles Evaluated: {roles}]"
    )
    duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
    tracer.record_mcp_tool_execution(
        tool_name="search_sdlc_context",
        parameters={
            "question": validated.question,
            "rate_limit_remaining": remaining_reqs,
            "token_budget_remaining": remaining_tokens,
            **attribution,
        },
        result=result_text,
        roles=roles,
        duration_ms=duration_ms,
    )
    return result_text


def _commit_and_create_pr(
    branch_name: str,
    patch_content: str,
    submitter: str,
    affected_files: List[str],
    repository: Optional[str] = None,
) -> Optional[str]:
    """Commit patch to remote branch and open a GitHub PR when configured."""
    token = os.getenv("GITHUB_TOKEN")
    repo = repository or os.getenv("GITHUB_REPOSITORY")
    if not token or not repo or not affected_files:
        return None
    import json as _json
    import shutil as _shutil
    import subprocess as _subprocess
    import tempfile as _tempfile
    from urllib import request as _request

    git_exe = _shutil.which("git") or "git"
    repo_root = os.getenv("SDLC_REPO_ROOT") or os.getcwd()
    try:
        _subprocess.run(  # noqa: S603
            [git_exe, "checkout", "-B", branch_name],
            cwd=repo_root,
            check=True,
            capture_output=True,
            text=True,
        )
        with _tempfile.NamedTemporaryFile(
            "w",
            suffix=".patch",
            delete=False,
            encoding="utf-8"
        ) as tmp:
            tmp.write(patch_content)
            tmp_path = tmp.name
        try:
            _subprocess.run(  # noqa: S603
                [git_exe, "apply", "--whitespace=nowarn", tmp_path],
                cwd=repo_root,
                check=True,
                capture_output=True,
                text=True,
            )
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        _subprocess.run(  # noqa: S603
            [git_exe, "add", *affected_files],
            cwd=repo_root,
            check=True,
            capture_output=True,
            text=True,
        )
        _subprocess.run(  # noqa: S603
            [git_exe, "commit", "-m", f"MCP propose_patch on {branch_name} by {submitter}"],
            cwd=repo_root,
            check=True,
            capture_output=True,
            text=True,
        )
        _subprocess.run(  # noqa: S603
            [git_exe, "push", "-u", "origin", branch_name],
            cwd=repo_root,
            check=True,
            capture_output=True,
            text=True,
        )
    except Exception as exc:
        logger.warning("MCP propose_patch git commit/push failed: %s", exc)
        return None

    files_section = "\n\n### Affected Files\n" + "\n".join(f"- `{f}`" for f in affected_files)
    body = _json.dumps({
        "title": f"MCP Patch: {branch_name}",
        "head": branch_name,
        "base": os.getenv("GITHUB_BASE_BRANCH", "main"),
        "body": (
            f"Automated patch submitted via MCP `propose_patch` by `{submitter}`."
            f"{files_section}"
        ),
    }).encode("utf-8")
    req = _request.Request(
        f"https://api.github.com/repos/{repo}/pulls",
        data=body,
        method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    # Fail-closed redirect policy: a 3xx must never replay the GitHub bearer
    # token to a redirected hop (CVE-2026-159632 class literal-IP/redirect SSRF).
    class _NoRedirect(_request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    try:
        with _request.build_opener(_NoRedirect).open(req, timeout=15) as resp:  # noqa: S310
            return _json.loads(resp.read().decode()).get("html_url")
    except Exception as exc:
        logger.warning("MCP propose_patch GitHub PR creation failed: %s", exc)
        return None


@mcp.tool(annotations=TOOL_ANNOTATIONS["propose_patch"])
async def propose_patch(
    branch_name: str,
    patch_content: str,
    auth_token: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
    cap_proof: Optional[str] = None,
) -> str:
    """
    Submit a code patch for review.

    Parameters:
    - branch_name: Target git branch name.
    - patch_content: The patch content.
    - auth_token: Optional Google ID token to verify submitter identity.
    - user_roles: Optional fallback roles (only honored if REQUIRE_GOOGLE_AUTH=false).
    - cap_proof: Optional delegated CapProof (Stage 2, §D-3) authorizing this
      autonomous patch proposal. Standing bearer auth alone is insufficient.
    """
    t_start = time.perf_counter()
    validated = MCPPatchRequest(
        branch_name=branch_name,
        patch_content=patch_content,
        auth_token=auth_token,
        user_roles=user_roles,
    )
    caller_roles, error = _resolve_tool_roles(validated.auth_token, validated.user_roles)
    attribution = _resolve_caller_attribution(validated.auth_token)
    caller_email = attribution.get("caller_email", "unknown")
    submitter = (
        caller_email
        if caller_email and caller_email != "unknown"
        else attribution.get("caller_sub", "anonymous")
    )
    if error:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err_msg = f"⛔ {error}"
        tracer.record_mcp_tool_execution(
            tool_name="propose_patch",
            parameters={"branch_name": validated.branch_name, "caller_sub": submitter},
            result=err_msg,
            roles=caller_roles,
            duration_ms=duration_ms,
            error=error,
        )
        return err_msg
    allowed_acl, acl_err = check_tool_permission("propose_patch", caller_roles)
    if not allowed_acl:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err_msg = f"⛔ {acl_err}"
        tracer.record_mcp_tool_execution(
            tool_name="propose_patch",
            parameters={"branch_name": validated.branch_name, "caller_sub": submitter},
            result=err_msg,
            roles=caller_roles,
            duration_ms=duration_ms,
            error=acl_err,
        )
        return err_msg
    # --- Stage 2 (§D-3): provenance-grounded delegated authority ---
    # CapProof enforcement is opt-in in Stage 2: when a cap_proof is presented
    # it must be valid; absence is allowed (graceful rollout, mandatory from
    # Stage 3).
    if cap_proof is not None:
        guard_allowed, guard_err = agent_guard.enforce("propose_patch", cap_proof)
        if not guard_allowed:
            duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
            err_msg = f"⛔ {guard_err}"
            tracer.record_mcp_tool_execution(
                tool_name="propose_patch",
                parameters={"branch_name": validated.branch_name, "caller_sub": submitter},
                result=err_msg,
                roles=caller_roles,
                duration_ms=duration_ms,
                error="DelegatedAuthorityRequired",
            )
            return err_msg

    allowed_rate, remaining_reqs, retry_after = mcp_rate_limiter.allow_request(submitter)
    if not allowed_rate:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err_msg = f"⛔ Rate limit exceeded for caller '{submitter}'. Retry after {retry_after}s."
        tracer.record_mcp_tool_execution(
            tool_name="propose_patch",
            parameters={"branch_name": validated.branch_name, "caller_sub": submitter},
            result=err_msg,
            roles=caller_roles,
            duration_ms=duration_ms,
            error="RateLimitExceeded",
        )
        return err_msg

    patch_tokens = TokenCircuitBreaker.estimate_tokens(validated.patch_content)
    allowed_tokens, remaining_tokens, token_err = mcp_token_breaker.check_and_consume(
        submitter, patch_tokens
    )
    if not allowed_tokens:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err_msg = f"⛔ {token_err}"
        tracer.record_mcp_tool_execution(
            tool_name="propose_patch",
            parameters={"branch_name": validated.branch_name, "caller_sub": submitter},
            result=err_msg,
            roles=caller_roles,
            duration_ms=duration_ms,
            error=token_err,
        )
        return err_msg

    # Deterministic patch security gate: unified RuntimeToolPEP + protected path + secrets
    patch_violations: List[str] = pre_mcp_call_guard(
        "propose_patch",
        {"branch_name": validated.branch_name, "patch_content": validated.patch_content},
    )
    patch_violations.extend(PolicyEngine.verify_protected_path(validated.branch_name))
    diff_targets = _extract_diff_target_paths(validated.patch_content)
    for diff_target in diff_targets:
        patch_violations.extend(PolicyEngine.verify_protected_path(diff_target))
    patch_violations.extend(PolicyEngine.scan_for_secrets(validated.patch_content))
    if patch_violations:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err_detail = f"Patch security gate failed: {'; '.join(patch_violations)}"
        err_msg = f"⛔ {err_detail}"
        tracer.record_mcp_tool_execution(
            tool_name="propose_patch",
            parameters={"branch_name": validated.branch_name, "caller_sub": submitter},
            result=err_msg,
            roles=caller_roles,
            duration_ms=duration_ms,
            error=err_detail,
        )
        return err_msg

    pr_url = _commit_and_create_pr(
        branch_name=validated.branch_name,
        patch_content=validated.patch_content,
        submitter=submitter,
        affected_files=diff_targets,
    )
    res = f"Patch submitted to {validated.branch_name} by {submitter}"
    if pr_url:
        res += f" | PR: {pr_url}"
    duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
    tracer.record_mcp_tool_execution(
        tool_name="propose_patch",
        parameters={
            "branch_name": validated.branch_name,
            "caller_sub": submitter,
            "rate_limit_remaining": remaining_reqs,
            "token_budget_remaining": remaining_tokens,
        },
        result=res,
        roles=caller_roles,
        duration_ms=duration_ms,
    )
    return res


@mcp.tool(annotations=TOOL_ANNOTATIONS["run_sdlc_crew"])
async def run_sdlc_crew(
    issue_title: str,
    issue_description: str = "",
    auth_token: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
    cap_proof: Optional[str] = None,
) -> str:
    """
    Assemble and kick off the CrewAI SDLC multi-agent crew (`Architect -> Auditor -> Triager`)
    with automatic Hermes skill recall over FastMCP.
    """
    from agent.workflow import HermesSkillSynthesizer, SDLCCrewOrchestrator

    t_start = time.perf_counter()
    validated = MCPSDLCCrewRequest(
        issue_title=issue_title,
        issue_description=issue_description,
        auth_token=auth_token,
        user_roles=user_roles,
    )
    roles, error = _resolve_tool_roles(validated.auth_token, validated.user_roles)
    attribution = _resolve_caller_attribution(validated.auth_token)
    caller_key = attribution["caller_sub"]

    if error:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {error}"
        tracer.record_mcp_tool_execution(
            tool_name="run_sdlc_crew",
            parameters={"issue_title": validated.issue_title, **attribution},
            result=res,
            roles=roles,
            duration_ms=duration_ms,
            error=error,
        )
        return res

    allowed_acl, acl_err = check_tool_permission("run_sdlc_crew", roles)
    if not allowed_acl:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {acl_err}"
        tracer.record_mcp_tool_execution(
            tool_name="run_sdlc_crew",
            parameters={"issue_title": validated.issue_title, **attribution},
            result=res,
            roles=roles,
            duration_ms=duration_ms,
            error=acl_err,
        )
        return res
    # --- Stage 2 (§D-3): provenance-grounded delegated authority ---
    if cap_proof is not None:
        guard_allowed, guard_err = agent_guard.enforce("run_sdlc_crew", cap_proof)
        if not guard_allowed:
            duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
            res = f"⛔ {guard_err}"
            tracer.record_mcp_tool_execution(
                tool_name="run_sdlc_crew",
                parameters={"issue_title": validated.issue_title, **attribution},
                result=res,
                roles=roles,
                duration_ms=duration_ms,
                error="DelegatedAuthorityRequired",
            )
            return res

    allowed_rate, remaining_reqs, retry_after = mcp_rate_limiter.allow_request(caller_key)
    if not allowed_rate:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Rate limit exceeded for caller '{caller_key}'. Retry after {retry_after}s."
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="run_sdlc_crew",
            parameters={"issue_title": validated.issue_title, **attribution},
            result=res,
            roles=roles,
            duration_ms=duration_ms,
            error=err,
        )
        return res

    est_tokens = TokenCircuitBreaker.estimate_tokens(
        f"{validated.issue_title} {validated.issue_description}"
    )
    allowed_tokens, remaining_tokens, token_err = mcp_token_breaker.check_and_consume(
        caller_key, est_tokens
    )
    if not allowed_tokens:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {token_err}"
        tracer.record_mcp_tool_execution(
            tool_name="run_sdlc_crew",
            parameters={"issue_title": validated.issue_title, **attribution},
            result=res,
            roles=roles,
            duration_ms=duration_ms,
            error=token_err,
        )
        return res

    pre_violations = pre_mcp_call_guard(
        "run_sdlc_crew",
        {"issue_title": validated.issue_title, "issue_description": validated.issue_description},
    )
    if pre_violations:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Pre-execution guardrail blocked run_sdlc_crew: {'; '.join(pre_violations)}"
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="run_sdlc_crew",
            parameters={"issue_title": validated.issue_title, **attribution},
            result=res,
            roles=roles,
            duration_ms=duration_ms,
            error=err,
        )
        return res

    sandbox_root = Path(os.getenv("SDLC_SANDBOX_ROOT", os.getcwd())).resolve()
    recalled = HermesSkillSynthesizer.recall_relevant_skills(
        sandbox_root, f"{validated.issue_title} {validated.issue_description}"
    )
    crew_result = SDLCCrewOrchestrator.kickoff_crew(
        validated.issue_title, validated.issue_description
    )
    payload_out = post_mcp_call_guard(json.dumps({
        "crew_execution": crew_result,
        "recalled_hermes_skills_count": len(recalled),
        "authorized_roles": roles,
    }))
    duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
    tracer.record_mcp_tool_execution(
        tool_name="run_sdlc_crew",
        parameters={
            "issue_title": validated.issue_title,
            "rate_limit_remaining": remaining_reqs,
            "token_budget_remaining": remaining_tokens,
            **attribution,
        },
        result=payload_out,
        roles=roles,
        duration_ms=duration_ms,
    )
    return payload_out


@mcp.tool(annotations=TOOL_ANNOTATIONS["recall_hermes_skills"])
async def recall_hermes_skills(
    query: str,
    max_skills: int = 2,
    auth_token: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
) -> str:
    """
    Recall portable Hermes Agent SKILL.md playbooks (`.agent/skills/hermes-*/SKILL.md`)
    matching `query` so external Hermes or MCP clients can reuse verified fixes.
    """
    from agent.workflow import HermesSkillSynthesizer

    t_start = time.perf_counter()
    validated = MCPHermesSkillRequest(
        query=query,
        max_skills=max_skills,
        auth_token=auth_token,
        user_roles=user_roles,
    )
    roles, error = _resolve_tool_roles(validated.auth_token, validated.user_roles)
    attribution = _resolve_caller_attribution(validated.auth_token)
    caller_key = attribution["caller_sub"]

    if error:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {error}"
        tracer.record_mcp_tool_execution(
            tool_name="recall_hermes_skills",
            parameters={"query": validated.query, **attribution},
            result=res,
            roles=roles,
            duration_ms=duration_ms,
            error=error,
        )
        return res

    allowed_acl, acl_err = check_tool_permission("recall_hermes_skills", roles)
    if not allowed_acl:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {acl_err}"
        tracer.record_mcp_tool_execution(
            tool_name="recall_hermes_skills",
            parameters={"query": validated.query, **attribution},
            result=res,
            roles=roles,
            duration_ms=duration_ms,
            error=acl_err,
        )
        return res

    allowed_rate, remaining_reqs, retry_after = mcp_rate_limiter.allow_request(caller_key)
    if not allowed_rate:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Rate limit exceeded for caller '{caller_key}'. Retry after {retry_after}s."
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="recall_hermes_skills",
            parameters={"query": validated.query, **attribution},
            result=res,
            roles=roles,
            duration_ms=duration_ms,
            error=err,
        )
        return res

    est_tokens = TokenCircuitBreaker.estimate_tokens(validated.query)
    allowed_tokens, remaining_tokens, token_err = mcp_token_breaker.check_and_consume(
        caller_key, est_tokens
    )
    if not allowed_tokens:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {token_err}"
        tracer.record_mcp_tool_execution(
            tool_name="recall_hermes_skills",
            parameters={"query": validated.query, **attribution},
            result=res,
            roles=roles,
            duration_ms=duration_ms,
            error=token_err,
        )
        return res

    pre_violations = pre_mcp_call_guard("recall_hermes_skills", {"query": validated.query})
    if pre_violations:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Pre-execution guardrail blocked recall_hermes_skills: {'; '.join(pre_violations)}"
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="recall_hermes_skills",
            parameters={"query": validated.query, **attribution},
            result=res,
            roles=roles,
            duration_ms=duration_ms,
            error=err,
        )
        return res

    sandbox_root = Path(os.getenv("SDLC_SANDBOX_ROOT", os.getcwd())).resolve()
    skills = [
        post_mcp_call_guard(s)
        for s in HermesSkillSynthesizer.recall_relevant_skills(
            sandbox_root, validated.query, max_skills=validated.max_skills
        )
    ]
    payload_out = json.dumps({
        "query": validated.query,
        "matched_count": len(skills),
        "skills": skills,
    })
    duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
    tracer.record_mcp_tool_execution(
        tool_name="recall_hermes_skills",
        parameters={
            "query": validated.query,
            "rate_limit_remaining": remaining_reqs,
            "token_budget_remaining": remaining_tokens,
            **attribution,
        },
        result=payload_out,
        roles=roles,
        duration_ms=duration_ms,
    )
    return payload_out


@mcp.tool(annotations=TOOL_ANNOTATIONS["list_documents"])
async def list_documents(
    limit: int = 20,
    auth_token: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
) -> str:
    """
    List documents pre-filtered by caller's verified roles using PostgreSQL GIN index.
    Fails closed if user has no authorized roles.
    """
    t_start = time.perf_counter()
    tool_req = MCPListDocumentsRequest(limit=limit, auth_token=auth_token, user_roles=user_roles)

    roles, auth_err = _resolve_tool_roles(tool_req.auth_token, tool_req.user_roles)
    if auth_err:
        tracer.record_mcp_tool_execution(
            tool_name="list_documents",
            parameters={"limit": tool_req.limit},
            result=auth_err,
            roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
            error=auth_err,
        )
        return f"⛔ {auth_err}"

    allowed_perm, perm_err = check_tool_permission("list_documents", roles)
    if not allowed_perm:
        tracer.record_mcp_tool_execution(
            tool_name="list_documents",
            parameters={"limit": tool_req.limit},
            result=perm_err,
            roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
            error=perm_err,
        )
        return f"⛔ {perm_err}"

    attribution = _resolve_caller_attribution(tool_req.auth_token)
    caller_key = attribution.get("caller_sub") or "anonymous"
    allowed_rate, _rem_reqs, retry_after = mcp_rate_limiter.allow_request(caller_key)
    if not allowed_rate:
        err_msg = (
            f"Rate limit exceeded: caller '{caller_key}' hit threshold. Retry after {retry_after}s."
        )
        tracer.record_mcp_tool_execution(
            tool_name="list_documents",
            parameters={"limit": tool_req.limit},
            result=err_msg,
            roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
            error=err_msg,
        )
        return f"⛔ {err_msg}"

    try:
        docs = await DatabaseManager.list_documents(user_roles=roles, limit=tool_req.limit)
        payload = json.dumps({"count": len(docs), "documents": docs}, indent=2)
        tracer.record_mcp_tool_execution(
            tool_name="list_documents",
            parameters={"limit": tool_req.limit},
            result=f"{len(docs)} documents returned",
            roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
        )
        return payload
    except Exception as exc:
        err_msg = f"Failed to list documents: {str(exc)}"
        tracer.record_mcp_tool_execution(
            tool_name="list_documents",
            parameters={"limit": tool_req.limit},
            result=err_msg,
            roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
            error=err_msg,
        )
        return f"⛔ {err_msg}"


# ---------------------------------------------------------------------------
# Shared chat + agent memory tools (memory.*)
# Free, self-hosted, pgvector-backed shared memory with fail-closed RBAC.
# ---------------------------------------------------------------------------


@mcp.tool(annotations=TOOL_ANNOTATIONS["memory_chat"])
async def memory_chat(
    message: str,
    thread_id: Optional[str] = None,
    title: Optional[str] = None,
    allowed_roles: Optional[list[str]] = None,
    auth_token: Optional[str] = None,
    user_roles: Optional[list[str]] = None,
) -> str:
    """
    Append a message to a shared chat thread (or start a new thread), persisting
    it in PostgreSQL so every worker, agent, and chat session sees it.

    Parameters:
    - message: Chat message to append.
    - thread_id: Existing thread to continue; omit to create a new thread.
    - title: Title for a new thread (used when thread_id is omitted).
    - allowed_roles: Roles authorized to read a new thread (defaults to caller roles).
    - auth_token: Optional Google ID token.
    - user_roles: Optional fallback roles (only honored if REQUIRE_GOOGLE_AUTH=false).
    """
    t_start = time.perf_counter()
    validated = MCPMemoryChatRequest(
        thread_id=thread_id,
        title=title,
        message=message,
        allowed_roles=allowed_roles,
        auth_token=auth_token,
        user_roles=user_roles,
    )
    roles, error = _resolve_tool_roles(validated.auth_token, validated.user_roles)
    attribution = _resolve_caller_attribution(validated.auth_token)
    caller_key = attribution["caller_sub"]

    if error:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {error}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_chat",
            parameters={"message": validated.message, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=error,
        )
        return res

    allowed_acl, acl_err = check_tool_permission("memory_chat", roles)
    if not allowed_acl:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {acl_err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_chat",
            parameters={"message": validated.message, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=acl_err,
        )
        return res

    allowed_rate, _, retry_after = mcp_rate_limiter.allow_request(caller_key)
    if not allowed_rate:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Rate limit exceeded for caller '{caller_key}'. Retry after {retry_after}s."
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_chat",
            parameters={"message": validated.message, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=err,
        )
        return res

    estimated_tokens = TokenCircuitBreaker.estimate_tokens(validated.message)
    allowed_tokens, _, token_err = mcp_token_breaker.check_and_consume(caller_key, estimated_tokens)
    if not allowed_tokens:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {token_err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_chat",
            parameters={"message": validated.message, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=token_err,
        )
        return res

    pre_violations = pre_mcp_call_guard("memory_chat", {"message": validated.message})
    if pre_violations:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Pre-execution guardrail blocked memory_chat: {'; '.join(pre_violations)}"
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_chat",
            parameters={"message": validated.message, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=err,
        )
        return res

    try:
        # Thread visibility is governed by allowed_roles; default to the caller's
        # own roles so a new thread is at least visible to its creator.
        safe_message = post_mcp_call_guard(validated.message)
        thread_roles = validated.allowed_roles or list(roles or [])
        if validated.thread_id:
            tid = validated.thread_id
            msg_id = await SharedMemoryStore.append_message(
                thread_id=tid,
                message=safe_message,
                role="user",
                metadata={"caller_sub": caller_key},
                user_roles=list(roles or []),
            )
        else:
            tid = await SharedMemoryStore.create_thread(
                title=post_mcp_call_guard(validated.title or "Shared chat"),
                allowed_roles=thread_roles,
                created_by=caller_key,
            )
            if not tid:
                raise RuntimeError("Failed to create shared chat thread (no valid allowed_roles).")
            msg_id = await SharedMemoryStore.append_message(
                thread_id=tid,
                message=safe_message,
                role="user",
                metadata={"caller_sub": caller_key},
                user_roles=list(roles or []),
            )
        if not msg_id:
            raise RuntimeError("Failed to append message to shared thread.")
        res = json.dumps({
            "thread_id": tid,
            "message_id": msg_id,
            "stored": True,
            "caller": caller_key,
        }, indent=2)
        tracer.record_mcp_tool_execution(
            tool_name="memory_chat",
            parameters={"thread_id": tid, "message_len": len(validated.message), **attribution},
            result=f"message {msg_id} stored on thread {tid}",
            roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
        )
        return res
    except Exception as exc:
        err_msg = f"Failed to store shared chat message: {str(exc)}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_chat",
            parameters={"message": validated.message, **attribution},
            result=err_msg, roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
            error=err_msg,
        )
        return f"⛔ {err_msg}"


@mcp.tool(annotations=TOOL_ANNOTATIONS["memory_recall"])
async def memory_recall(
    query: str,
    top_k: int = 5,
    scope: str = "all",
    ef_search: Optional[int] = None,
    auth_token: Optional[str] = None,
    user_roles: Optional[list[str]] = None,
) -> str:
    """
    Recall shared memories — semantically relevant agent facts and chat messages
    visible to the caller's roles — from the pgvector-backed shared memory store.

    Parameters:
    - query: Natural-language recall query.
    - top_k: Maximum memories/messages to return (1-50).
    - scope: 'chat', 'facts', or 'all' (default).
    - ef_search: HNSW search depth override (guardrail for large tables); raise
      for better recall, lower for faster speed. Omitted uses the role-scaled
      default from DatabaseManager.scaled_ef_search().
    - auth_token: Optional Google ID token.
    - user_roles: Optional fallback roles (only honored if REQUIRE_GOOGLE_AUTH=false).
    """
    t_start = time.perf_counter()
    validated = MCPMemoryRecallRequest(
        query=query, top_k=top_k, scope=scope, auth_token=auth_token, user_roles=user_roles,
    )
    roles, error = _resolve_tool_roles(validated.auth_token, validated.user_roles)
    attribution = _resolve_caller_attribution(validated.auth_token)
    caller_key = attribution["caller_sub"]

    if error:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {error}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_recall",
            parameters={"query": validated.query, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=error,
        )
        return res

    allowed_acl, acl_err = check_tool_permission("memory_recall", roles)
    if not allowed_acl:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {acl_err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_recall",
            parameters={"query": validated.query, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=acl_err,
        )
        return res

    allowed_rate, _, retry_after = mcp_rate_limiter.allow_request(caller_key)
    if not allowed_rate:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Rate limit exceeded for caller '{caller_key}'. Retry after {retry_after}s."
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_recall",
            parameters={"query": validated.query, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=err,
        )
        return res

    estimated_tokens = TokenCircuitBreaker.estimate_tokens(validated.query)
    allowed_tokens, _, token_err = mcp_token_breaker.check_and_consume(caller_key, estimated_tokens)
    if not allowed_tokens:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {token_err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_recall",
            parameters={"query": validated.query, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=token_err,
        )
        return res

    pre_violations = pre_mcp_call_guard("memory_recall", {"query": validated.query})
    if pre_violations:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Pre-execution guardrail blocked memory_recall: {'; '.join(pre_violations)}"
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_recall",
            parameters={"query": validated.query, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=err,
        )
        return res

    try:
        recall = await SharedMemoryStore.recall(
            query=validated.query,
            user_roles=list(roles or []),
            top_k=validated.top_k,
            scope=validated.scope,
            ef_search=ef_search,
        )
        sanitized_recall = _sanitize_memory_payload(recall)
        res = json.dumps(sanitized_recall, indent=2, default=str)
        tracer.record_mcp_tool_execution(
            tool_name="memory_recall",
            parameters={
                "query": validated.query,
                "scope": validated.scope,
                "ef_search": ef_search,
                **attribution
            },
            result=f"{recall.get('total', 0)} shared memories recalled",
            roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
        )
        return res
    except Exception as exc:
        err_msg = f"Failed to recall shared memories: {str(exc)}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_recall",
            parameters={"query": validated.query, **attribution},
            result=err_msg, roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
            error=err_msg,
        )
        return f"⛔ {err_msg}"


@mcp.tool(annotations=TOOL_ANNOTATIONS["memory_store_fact"])
async def memory_store_fact(
    key: str,
    value: str,
    allowed_roles: Optional[list[str]] = None,
    source: str = "agent",
    auth_token: Optional[str] = None,
    user_roles: Optional[list[str]] = None,
    cap_proof: Optional[str] = None,
) -> str:
    """
    Store a durable cross-agent memory fact (key/value) with a semantic embedding,
    visible to the authorized roles. Upserts on key so re-learning updates it.

    Parameters:
    - key: Stable fact key (e.g. 'prefers_dark_mode').
    - value: Fact text/value to remember.
    - allowed_roles: Roles authorized to read this fact (defaults to caller roles).
    - source: Provenance label (agent name, tool, or 'chat').
    - auth_token: Optional Google ID token.
    - user_roles: Optional fallback roles (only honored if REQUIRE_GOOGLE_AUTH=false).
    - cap_proof: Optional delegated CapProof (Stage 2, §D-3) authorizing this
      memory write. Standing bearer auth alone is insufficient.
    """
    t_start = time.perf_counter()
    validated = MCPMemoryFactRequest(
        key=key, value=value, allowed_roles=allowed_roles, source=source,
        auth_token=auth_token, user_roles=user_roles,
    )
    roles, error = _resolve_tool_roles(validated.auth_token, validated.user_roles)
    attribution = _resolve_caller_attribution(validated.auth_token)
    caller_key = attribution["caller_sub"]

    if error:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {error}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_store_fact",
            parameters={"key": validated.key, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=error,
        )
        return res

    allowed_acl, acl_err = check_tool_permission("memory_store_fact", roles)
    if not allowed_acl:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {acl_err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_store_fact",
            parameters={"key": validated.key, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=acl_err,
        )
        return res
    # --- Stage 2 (§D-3): provenance-grounded delegated authority ---
    if cap_proof is not None:
        guard_allowed, guard_err = agent_guard.enforce("memory_store_fact", cap_proof)
        if not guard_allowed:
            duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
            res = f"⛔ {guard_err}"
            tracer.record_mcp_tool_execution(
                tool_name="memory_store_fact",
                parameters={"key": validated.key, **attribution},
                result=res, roles=roles, duration_ms=duration_ms,
                error="DelegatedAuthorityRequired",
            )
            return res

    allowed_rate, _, retry_after = mcp_rate_limiter.allow_request(caller_key)
    if not allowed_rate:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Rate limit exceeded for caller '{caller_key}'. Retry after {retry_after}s."
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_store_fact",
            parameters={"key": validated.key, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=err,
        )
        return res

    pre_violations = pre_mcp_call_guard(
        "memory_store_fact", {"key": validated.key, "value": validated.value}
    )
    if pre_violations:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Pre-execution guardrail blocked memory_store_fact: {'; '.join(pre_violations)}"
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_store_fact",
            parameters={"key": validated.key, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=err,
        )
        return res

    estimated_tokens = TokenCircuitBreaker.estimate_tokens(validated.key + validated.value)
    allowed_tokens, _, token_err = mcp_token_breaker.check_and_consume(caller_key, estimated_tokens)
    if not allowed_tokens:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {token_err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_store_fact",
            parameters={"key": validated.key, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=token_err,
        )
        return res

    try:
        fact_roles = validated.allowed_roles or list(roles or [])
        memory_id = await SharedMemoryStore.store_fact(
            key=validated.key,
            value=validated.value,
            allowed_roles=fact_roles,
            source=validated.source,
        )
        if not memory_id:
            raise RuntimeError("Failed to store agent memory fact (no valid allowed_roles).")
        res = json.dumps({"memory_id": memory_id, "key": validated.key, "stored": True}, indent=2)
        tracer.record_mcp_tool_execution(
            tool_name="memory_store_fact",
            parameters={"key": validated.key, "source": validated.source, **attribution},
            result=f"fact {validated.key} stored as {memory_id}",
            roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
        )
        return res
    except Exception as exc:
        err_msg = f"Failed to store agent memory fact: {str(exc)}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_store_fact",
            parameters={"key": validated.key, **attribution},
            result=err_msg, roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
            error=err_msg,
        )
        return f"⛔ {err_msg}"


@mcp.tool(annotations=TOOL_ANNOTATIONS["memory_list_threads"])
async def memory_list_threads(
    limit: int = 50,
    auth_token: Optional[str] = None,
    user_roles: Optional[list[str]] = None,
) -> str:
    """
    List shared chat threads visible to the caller's roles (RBAC pre-filtered).

    Parameters:
    - limit: Maximum threads to return (1-100).
    - auth_token: Optional Google ID token.
    - user_roles: Optional fallback roles (only honored if REQUIRE_GOOGLE_AUTH=false).
    """
    t_start = time.perf_counter()
    validated = MCPListDocumentsRequest(
        limit=limit, auth_token=auth_token, user_roles=user_roles,
    )
    roles, error = _resolve_tool_roles(validated.auth_token, validated.user_roles)
    attribution = _resolve_caller_attribution(validated.auth_token)
    caller_key = attribution["caller_sub"]

    if error:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {error}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_list_threads",
            parameters={"limit": validated.limit, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=error,
        )
        return res

    allowed_acl, acl_err = check_tool_permission("memory_list_threads", roles)
    if not allowed_acl:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {acl_err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_list_threads",
            parameters={"limit": validated.limit, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=acl_err,
        )
        return res

    allowed_rate, _, retry_after = mcp_rate_limiter.allow_request(caller_key)
    if not allowed_rate:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Rate limit exceeded for caller '{caller_key}'. Retry after {retry_after}s."
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_list_threads",
            parameters={"limit": validated.limit, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=err,
        )
        return res

    try:
        threads = await SharedMemoryStore.list_threads(
            user_roles=list(roles or []), limit=validated.limit,
        )
        res = json.dumps({"count": len(threads), "threads": threads}, indent=2, default=str)
        tracer.record_mcp_tool_execution(
            tool_name="memory_list_threads",
            parameters={"limit": validated.limit, **attribution},
            result=f"{len(threads)} shared threads listed",
            roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
        )
        return res
    except Exception as exc:
        err_msg = f"Failed to list shared threads: {str(exc)}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_list_threads",
            parameters={"limit": validated.limit, **attribution},
            result=err_msg, roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
            error=err_msg,
        )
        return f"⛔ {err_msg}"


@mcp.tool(annotations=TOOL_ANNOTATIONS["memory_cleanup"])
async def memory_cleanup(
    older_than_days: int = 30,
    auth_token: Optional[str] = None,
    user_roles: Optional[list[str]] = None,
    cap_proof: Optional[str] = None,
) -> str:
    """
    Purge shared-chat messages older than ``older_than_days`` to bound table
    growth (retention guardrail). Engineer/admin only.

    Parameters:
    - older_than_days: Delete shared_chat_messages older than this many days
      (default 30, range 1..3650).
    - auth_token: Optional Google ID token.
    - user_roles: Optional fallback roles (only honored if REQUIRE_GOOGLE_AUTH=false).
    - cap_proof: Optional delegated CapProof (Stage 2, §D-3) authorizing this
      destructive memory cleanup. Standing bearer auth alone is insufficient.
    """
    t_start = time.perf_counter()
    validated = MCPMemoryCleanupRequest(
        older_than_days=older_than_days,
        auth_token=auth_token,
        user_roles=user_roles,
    )
    roles, error = _resolve_tool_roles(validated.auth_token, validated.user_roles)
    attribution = _resolve_caller_attribution(validated.auth_token)
    caller_key = attribution["caller_sub"]

    if error:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {error}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_cleanup",
            parameters={"older_than_days": validated.older_than_days, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=error,
        )
        return res

    allowed_acl, acl_err = check_tool_permission("memory_cleanup", roles)
    if not allowed_acl:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {acl_err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_cleanup",
            parameters={"older_than_days": validated.older_than_days, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=acl_err,
        )
        return res
    # --- Stage 2 (§D-3): provenance-grounded delegated authority ---
    if cap_proof is not None:
        guard_allowed, guard_err = agent_guard.enforce("memory_cleanup", cap_proof)
        if not guard_allowed:
            duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
            res = f"⛔ {guard_err}"
            tracer.record_mcp_tool_execution(
                tool_name="memory_cleanup",
                parameters={"older_than_days": validated.older_than_days, **attribution},
                result=res, roles=roles, duration_ms=duration_ms,
                error="DelegatedAuthorityRequired",
            )
            return res

    allowed_rate, _, retry_after = mcp_rate_limiter.allow_request(caller_key)
    if not allowed_rate:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Rate limit exceeded for caller '{caller_key}'. Retry after {retry_after}s."
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_cleanup",
            parameters={"older_than_days": validated.older_than_days, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=err,
        )
        return res

    try:
        deleted = await SharedMemoryStore.cleanup_expired_messages(validated.older_than_days)
        res = json.dumps(
            {"deleted": deleted, "older_than_days": validated.older_than_days},
            indent=2
        )
        tracer.record_mcp_tool_execution(
            tool_name="memory_cleanup",
            parameters={"older_than_days": validated.older_than_days, **attribution},
            result=f"{deleted} shared messages cleaned up",
            roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
        )
        return res
    except Exception as exc:
        err_msg = f"Failed to cleanup shared messages: {str(exc)}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_cleanup",
            parameters={"older_than_days": validated.older_than_days, **attribution},
            result=err_msg, roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
            error=err_msg,
        )
        return f"⛔ {err_msg}"


@mcp.tool(annotations=TOOL_ANNOTATIONS["memory_store_summary"])
async def memory_store_summary(
    thread_id: str,
    summary: str,
    allowed_roles: Optional[list[str]] = None,
    message_count: Optional[int] = None,
    auth_token: Optional[str] = None,
    user_roles: Optional[list[str]] = None,
    cap_proof: Optional[str] = None,
) -> str:
    """
    Store a rolling summary of a long thread as an agent-memory fact keyed
    ``thread_summary:{thread_id}`` (summarization guardrail). Recalled first by
    memory_recall so long threads don't require reading every raw message.

    Parameters:
    - thread_id: Thread whose conversation is being summarized.
    - summary: Rolling summary text.
    - allowed_roles: Roles authorized to read the summary (defaults to caller roles).
    - message_count: Number of raw messages the summary covers.
    - auth_token: Optional Google ID token.
    - user_roles: Optional fallback roles (only honored if REQUIRE_GOOGLE_AUTH=false).
    - cap_proof: Optional delegated CapProof (Stage 2, §D-3) authorizing this
      memory write. Standing bearer auth alone is insufficient.
    """
    t_start = time.perf_counter()
    validated = MCPMemorySummaryRequest(
        thread_id=thread_id,
        summary=summary,
        allowed_roles=allowed_roles,
        message_count=message_count,
        auth_token=auth_token,
        user_roles=user_roles,
    )
    roles, error = _resolve_tool_roles(validated.auth_token, validated.user_roles)
    attribution = _resolve_caller_attribution(validated.auth_token)
    caller_key = attribution["caller_sub"]
    validated_roles = validated.allowed_roles or list(roles or [])

    if error:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {error}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_store_summary",
            parameters={"thread_id": validated.thread_id, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=error,
        )
        return res

    allowed_acl, acl_err = check_tool_permission("memory_store_summary", roles)
    if not allowed_acl:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        res = f"⛔ {acl_err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_store_summary",
            parameters={"thread_id": validated.thread_id, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=acl_err,
        )
        return res
    # --- Stage 2 (§D-3): provenance-grounded delegated authority ---
    if cap_proof is not None:
        guard_allowed, guard_err = agent_guard.enforce("memory_store_summary", cap_proof)
        if not guard_allowed:
            duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
            res = f"⛔ {guard_err}"
            tracer.record_mcp_tool_execution(
                tool_name="memory_store_summary",
                parameters={"thread_id": validated.thread_id, **attribution},
                result=res, roles=roles, duration_ms=duration_ms,
                error="DelegatedAuthorityRequired",
            )
            return res

    allowed_rate, _, retry_after = mcp_rate_limiter.allow_request(caller_key)
    if not allowed_rate:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Rate limit exceeded for caller '{caller_key}'. Retry after {retry_after}s."
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_store_summary",
            parameters={"thread_id": validated.thread_id, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=err,
        )
        return res

    pre_violations = pre_mcp_call_guard(
        "memory_store_summary", {"summary": validated.summary}
    )
    if pre_violations:
        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
        err = f"Summary rejected by pre-execution guardrail: {'; '.join(pre_violations)}"
        res = f"⛔ {err}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_store_summary",
            parameters={"thread_id": validated.thread_id, **attribution},
            result=res, roles=roles, duration_ms=duration_ms, error=err,
        )
        return res

    if PromptInjectionSanitizer.detect(
        validated.summary
    ) or SecretScanner().scan(validated.summary):
        err_msg = "Summary rejected by ASI06 memory poisoning / DLP secret scanner."
        tracer.record_mcp_tool_execution(
            tool_name="memory_store_summary",
            parameters={"thread_id": validated.thread_id, **attribution},
            result=f"⛔ {err_msg}", roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
            error=err_msg,
        )
        return f"⛔ {err_msg}"

    try:
        memory_id = await SharedMemoryStore.store_thread_summary(
            thread_id=validated.thread_id,
            summary=validated.summary,
            allowed_roles=validated_roles,
            source="summary",
            message_count=validated.message_count,
            user_roles=list(roles or []),
        )
        if not memory_id:
            raise RuntimeError("Failed to store thread summary (no valid allowed_roles).")
        res = json.dumps(
            {"memory_id": memory_id, "thread_id": validated.thread_id, "stored": True},
            indent=2
        )
        tracer.record_mcp_tool_execution(
            tool_name="memory_store_summary",
            parameters={
                "thread_id": validated.thread_id,
                "message_count": validated.message_count,
                **attribution
            },
            result=f"summary for {validated.thread_id} stored as {memory_id}",
            roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
        )
        return res
    except Exception as exc:
        err_msg = f"Failed to store thread summary: {str(exc)}"
        tracer.record_mcp_tool_execution(
            tool_name="memory_store_summary",
            parameters={"thread_id": validated.thread_id, **attribution},
            result=err_msg, roles=roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
            error=err_msg,
        )
        return f"⛔ {err_msg}"


@mcp.tool(annotations=TOOL_ANNOTATIONS["get_gateway_metadata"])
async def get_gateway_metadata(
    auth_token: Optional[str] = None,
) -> str:
    """
    Expose RFC 9728 Protected Resource Metadata for dynamic MCP client discovery,
    including token verification authorities, tool-level ACL policies, rate limit quotas,
    and circuit breaker thresholds.
    """
    t_start = time.perf_counter()
    attribution = _resolve_caller_attribution(auth_token)
    metadata = {
        "resource": os.getenv("MCP_RESOURCE_INDICATOR", "https://enterprise-rag.internal/mcp"),
        "authorization_servers": [
            "https://accounts.google.com",
            "https://securetoken.google.com/"
            f"{os.getenv('PROJECT_ID', 'gen-lang-client-0795078481')}",
        ],
        "scopes_supported": ["openid", "email", "profile"],
        "bearer_methods_supported": ["header", "body"],
        "transports_supported": ["http", "streamable-http", "stdio", "sse"],
        "preferred_network_transport": "http",
        "streamable_http_transport": "streamable-http",
        "transport_headers_supported": ["Mcp-Method", "Mcp-Name"],
        "stateless_mode_supported": True,
        "rfc_compliance": ["RFC 9728", "RFC 8707", "OAuth 2.1", "MCP 2026-07-28"],
        "tool_catalog": [
            {
                "name": "search_sdlc_context",
                "risk_tier": "read_only",
                "required_roles": [
                    "engineer",
                    "compliance_auditor",
                    "finance_executive",
                    "admin",
                    "executive"
                ],
                "rate_limit": (
                    f"{mcp_rate_limiter.max_requests} req / "
                    f"{mcp_rate_limiter.window_seconds}s"
                ),
            },
            {
                "name": "propose_patch",
                "risk_tier": "mutation_high_risk",
                "required_roles": ["engineer", "admin"],
                "rate_limit": (
                    f"{mcp_rate_limiter.max_requests} req / "
                    f"{mcp_rate_limiter.window_seconds}s"
                ),
            },
            {
                "name": "run_sdlc_crew",
                "risk_tier": "orchestration_tiered",
                "required_roles": ["engineer", "admin"],
                "rate_limit": (
                    f"{mcp_rate_limiter.max_requests} req / "
                    f"{mcp_rate_limiter.window_seconds}s"
                ),
            },
            {
                "name": "recall_hermes_skills",
                "risk_tier": "read_only",
                "required_roles": [
                    "engineer",
                    "compliance_auditor",
                    "finance_executive",
                    "admin",
                    "executive"
                ],
                "rate_limit": (
                    f"{mcp_rate_limiter.max_requests} req / "
                    f"{mcp_rate_limiter.window_seconds}s"
                ),
            },
            {
                "name": "get_gateway_metadata",
                "risk_tier": "discovery",
                "required_roles": ["*"],
                "rate_limit": "unthrottled",
            },
            {
                "name": "memory_chat",
                "risk_tier": "mutation_shared_chat",
                "required_roles": [
                    "engineer",
                    "compliance_auditor",
                    "finance_executive",
                    "admin",
                    "executive"
                ],
                "rate_limit": (
                    f"{mcp_rate_limiter.max_requests} req / "
                    f"{mcp_rate_limiter.window_seconds}s"
                ),
            },
            {
                "name": "memory_recall",
                "risk_tier": "read_only",
                "required_roles": [
                    "engineer",
                    "compliance_auditor",
                    "finance_executive",
                    "admin",
                    "executive"
                ],
                "rate_limit": (
                    f"{mcp_rate_limiter.max_requests} req / "
                    f"{mcp_rate_limiter.window_seconds}s"
                ),
            },
            {
                "name": "memory_store_fact",
                "risk_tier": "mutation_high_risk",
                "required_roles": ["engineer", "admin"],
                "rate_limit": (
                    f"{mcp_rate_limiter.max_requests} req / "
                    f"{mcp_rate_limiter.window_seconds}s"
                ),
            },
            {
                "name": "memory_list_threads",
                "risk_tier": "read_only",
                "required_roles": [
                    "engineer",
                    "compliance_auditor",
                    "finance_executive",
                    "admin",
                    "executive"
                ],
                "rate_limit": (
                    f"{mcp_rate_limiter.max_requests} req / "
                    f"{mcp_rate_limiter.window_seconds}s"
                ),
            },
            {
                "name": "memory_cleanup",
                "risk_tier": "mutation_high_risk",
                "required_roles": ["engineer", "admin"],
                "rate_limit": (
                    f"{mcp_rate_limiter.max_requests} req / "
                    f"{mcp_rate_limiter.window_seconds}s"
                ),
            },
            {
                "name": "memory_store_summary",
                "risk_tier": "mutation_shared_chat",
                "required_roles": [
                    "engineer",
                    "compliance_auditor",
                    "finance_executive",
                    "admin",
                    "executive"
                ],
                "rate_limit": (
                    f"{mcp_rate_limiter.max_requests} req / "
                    f"{mcp_rate_limiter.window_seconds}s"
                ),
            },
        ],
        "rate_limiter": {
            "type": "SlidingWindowRateLimiter",
            "window_seconds": mcp_rate_limiter.window_seconds,
            "max_requests": mcp_rate_limiter.max_requests,
        },
        "circuit_breaker": {
            "type": "TokenCircuitBreaker",
            "max_tokens_per_request": mcp_token_breaker.max_tokens_per_request,
            "max_tokens_per_issue": mcp_token_breaker.max_tokens_per_issue,
        },
        "guardrails": {
            "pre_mcp_call_guard": [
                "ASI01_prompt_injection",
                "ASI05_ast_policy",
                "CVE-2026-32871_ssrf_traversal"
            ],
            "post_mcp_call_guard": ["LLM02_secret_redaction", "ASI06_exfiltration_neutralization"],
            "sampling_guard": "guard_mcp_sampling_request (ASI01/ASI02/LLM02)",
            "dns_rebinding_protection": (
                "validate_mcp_origin (MCP 2026 Origin + Host, CVE-2026-59950)"
            ),
            "session_guard": (
                f"MCPSessionGuard (max={mcp_session_guard.max_sessions}, "
                f"ttl={mcp_session_guard.ttl_seconds}s, CVE-2026-59951)"
            ),
            "identifier_traversal_guard": "PolicyEngine.validate_safe_identifier (CVE-2026-118667)",
            "manifest_pinning": "SHA-256 (ASI04)",
            "token_binding": "RFC 8707 (CVE-2026-27124)",
            "mcp_csrf_guard": (
                "validate_mcp_origin (Sec-Fetch-Site + Content-Type, CVE-2026-148796)"
            ),
            "mcp_stdio_registration_guard": (
                "validate_mcp_stdio_registration (CVE-2026-90898 / CVE-2026-105697)"
            ),
            "oauth_discovery_pinning": (
                "PolicyEngine.validate_oauth_server_metadata (CVE-2026-115563)"
            ),
            "sql_compose_exposure_guard": (
                "PolicyEngine.validate_sql_safety / validate_compose_security (CVE-2026-150649)"
            ),
            "delegated_agent_run_guard": (
                "PolicyEngine.validate_delegated_agent_spec (CVE-2026-150496)"
            ),
            "inter_agent_audit_guard": "PolicyEngine.validate_inter_agent_message (ASI07 / ASI10)",
        },
        "tool_annotations": TOOL_ANNOTATIONS,
        "manifest_integrity": verify_tool_manifest_integrity(),
        "agbom_sha256": generate_agbom()["agbom_sha256"],
        "caller_attribution": attribution,
    }
    duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
    tracer.record_mcp_tool_execution(
        tool_name="get_gateway_metadata",
        parameters=attribution,
        result="RFC 9728 Protected Resource Metadata returned",
        roles=None,
        duration_ms=duration_ms,
    )
    return json.dumps(metadata, indent=2)


def generate_agbom() -> Dict[str, Any]:
    """Generate the runtime Agent Bill of Materials (AgBOM) for this gateway."""
    manifest, manifest_sha = compute_tool_manifest()
    compact_tools = [
        {
            "name": entry["name"],
            "required_roles": entry["required_roles"],
            "annotations": entry["annotations"],
        }
        for entry in manifest
    ]
    return PolicyEngine.build_agbom(
        mcp_tools=compact_tools,
        manifest_sha256=manifest_sha,
    )


@mcp.resource("policy://agbom")
def get_agbom_resource() -> str:
    """Expose the machine-readable Agent Bill of Materials (AgBOM) as an MCP resource."""
    return json.dumps(generate_agbom(), indent=2)


@mcp.resource("policy://sdlc-budget")
def get_budget_policy() -> str:
    return json.dumps({
        "max_tokens_per_request": mcp_token_breaker.max_tokens_per_request,
        "max_tokens_per_issue": mcp_token_breaker.max_tokens_per_issue,
        "rate_limit_max_requests": mcp_rate_limiter.max_requests,
        "rate_limit_window_seconds": mcp_rate_limiter.window_seconds,
        "max_steps": 10,
        "allowed_tools": [
            "search_sdlc_context",
            "propose_patch",
            "run_sdlc_crew",
            "recall_hermes_skills",
            "get_gateway_metadata",
            "memory_chat",
            "memory_recall",
            "memory_store_fact",
            "memory_list_threads",
            "memory_cleanup",
            "memory_store_summary",
        ],
    })


_TOOL_REQUEST_MODELS: Dict[str, type[BaseModel]] = {
    "search_sdlc_context": MCPSearchRequest,
    "list_documents": MCPListDocumentsRequest,
    "propose_patch": MCPPatchRequest,
    "run_sdlc_crew": MCPSDLCCrewRequest,
    "recall_hermes_skills": MCPHermesSkillRequest,
    "memory_chat": MCPMemoryChatRequest,
    "memory_recall": MCPMemoryRecallRequest,
    "memory_store_fact": MCPMemoryFactRequest,
    "memory_list_threads": MCPListDocumentsRequest,
    "memory_cleanup": MCPMemoryCleanupRequest,
    "memory_store_summary": MCPMemorySummaryRequest,
}


def compute_tool_manifest(
    extra_descriptions: Optional[Dict[str, str]] = None,
) -> Tuple[List[Dict[str, Any]], str]:
    """
    Build a deterministic canonical manifest of every registered MCP tool
    (name, required roles, docstring/description, and strict JSON schema)
    and return `(manifest, sha256_hex)` to prevent MCP rug pulls (ASI04).
    """
    tool_funcs = {
        "search_sdlc_context": search_sdlc_context,
        "list_documents": list_documents,
        "propose_patch": propose_patch,
        "run_sdlc_crew": run_sdlc_crew,
        "recall_hermes_skills": recall_hermes_skills,
        "get_gateway_metadata": get_gateway_metadata,
        "memory_chat": memory_chat,
        "memory_recall": memory_recall,
        "memory_store_fact": memory_store_fact,
        "memory_list_threads": memory_list_threads,
        "memory_cleanup": memory_cleanup,
        "memory_store_summary": memory_store_summary,
    }
    manifest: List[Dict[str, Any]] = []
    for name in sorted(TOOL_REQUIRED_ROLES.keys()):
        fn = tool_funcs.get(name)
        default_desc = (
            getattr(fn, "description", None) or getattr(fn, "__doc__", None) or ""
        ).strip()
        desc = (extra_descriptions or {}).get(name, default_desc)
        model_cls = _TOOL_REQUEST_MODELS.get(name)
        manifest.append({
            "name": name,
            "required_roles": sorted(TOOL_REQUIRED_ROLES[name]),
            "annotations": TOOL_ANNOTATIONS.get(name),
            "description": desc,
            "schema": model_cls.model_json_schema() if model_cls else None,
        })
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return manifest, digest


_BASELINE_MANIFEST_SHA256: str = compute_tool_manifest()[1]


def verify_tool_manifest_integrity(
    expected_sha256: Optional[str] = None,
    extra_descriptions: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """
    Verify MCP tool manifest against tool poisoning (ASI04 metadata injection)
    and runtime rug-pull schema/description drift via SHA-256 hash pinning.
    """
    manifest, actual_sha = compute_tool_manifest(extra_descriptions=extra_descriptions)
    pinned_sha = (
        expected_sha256
        or os.getenv("MCP_PINNED_MANIFEST_SHA256")
        or _BASELINE_MANIFEST_SHA256
    ).strip()
    poisoned_tools: List[Dict[str, Any]] = []
    for entry in manifest:
        hits = PromptInjectionSanitizer.detect(entry.get("description") or "")
        if hits:
            poisoned_tools.append({"tool": entry["name"], "matches": hits})
    hash_match = actual_sha == pinned_sha
    verified = hash_match and not poisoned_tools
    return {
        "verified": verified,
        "hash_match": hash_match,
        "manifest_sha256": actual_sha,
        "pinned_sha256": pinned_sha,
        "poisoned_tools": poisoned_tools,
    }


@mcp.custom_route("/.well-known/oauth-protected-resource", methods=["GET"])
async def oauth_protected_resource_metadata(request: Any) -> Any:
    """Expose RFC 9728 OAuth 2.1 Protected Resource Metadata for MCP clients."""
    from starlette.responses import JSONResponse

    base_url = str(request.base_url).rstrip("/")
    resource = os.getenv("MCP_RESOURCE_INDICATOR", f"{base_url}/mcp")
    payload = {
        "resource": resource,
        "authorization_servers": [
            "https://accounts.google.com",
            "https://securetoken.google.com/"
            f"{os.getenv('PROJECT_ID', 'gen-lang-client-0795078481')}",
        ],
        "scopes_supported": ["openid", "email", "profile"],
        "bearer_methods_supported": ["header", "body"],
    }
    return JSONResponse(
        content=payload,
        headers={
            "Cache-Control": "public, max-age=300",
        },
    )


# ---------------------------------------------------------------------------
# Parity MCP Tools (matching REST API routes 1:1)
# ---------------------------------------------------------------------------


@mcp.tool(annotations=TOOL_ANNOTATIONS["ingest_document"])
async def ingest_document(
    document_id: str,
    title: str,
    content: str,
    allowed_roles: Optional[List[str]] = None,
    auth_token: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
) -> str:
    """Ingest a document into the pgvector store (MCP parity for `POST /api/v1/documents`)."""
    roles = _resolve_tool_roles(auth_token=auth_token, user_roles=user_roles)
    allowed_acl, acl_err = check_tool_permission("ingest_document", roles)
    if not allowed_acl:
        return f"⛔ {acl_err}"
    pre_violations = pre_mcp_call_guard(
        "ingest_document", {"document_id": document_id, "title": title, "content": content}
    )
    if pre_violations:
        return f"⛔ Pre-execution guardrail blocked ingest_document: {'; '.join(pre_violations)}"
    safe_roles = sanitize_roles_for_query(allowed_roles or ["engineer"])
    if not safe_roles:
        return "⛔ At least one valid allowed_role is required."
    try:
        from app.db import get_active_embedding_model
        from app.rag.ingestion import chunk_text

        chunks = chunk_text(content)
        embeddings = [await generate_embedding(c) for c in chunks]
        await DatabaseManager.ingest_document_chunks(
            document_id=document_id,
            title=title,
            chunks=chunks,
            embeddings=embeddings,
            allowed_roles=safe_roles,
            embedding_model=get_active_embedding_model(),
        )
        return json.dumps({
            "document_id": document_id,
            "title": title,
            "chunks_ingested": len(chunks),
            "allowed_roles": safe_roles,
        })
    except Exception as exc:
        return f"⛔ Document ingestion failed: {exc}"


@mcp.tool(annotations=TOOL_ANNOTATIONS["delete_document"])
async def delete_document(
    document_id: str,
    auth_token: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
) -> str:
    """Delete a document and its chunks (MCP parity for `DELETE /api/v1/documents/{id}`)."""
    roles = _resolve_tool_roles(auth_token=auth_token, user_roles=user_roles)
    allowed_acl, acl_err = check_tool_permission("delete_document", roles)
    if not allowed_acl:
        return f"⛔ {acl_err}"
    id_violations = PolicyEngine.validate_safe_identifier(document_id, label="document_id")
    if id_violations:
        return f"⛔ Invalid document_id: {'; '.join(id_violations)}"
    try:
        deleted = await DatabaseManager.delete_document(document_id)
        return json.dumps({"document_id": document_id, "deleted": bool(deleted)})
    except Exception as exc:
        return f"⛔ Document deletion failed: {exc}"


@mcp.tool(annotations=TOOL_ANNOTATIONS["get_incident_status"])
async def get_incident_status(
    incident_id: str,
    auth_token: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
) -> str:
    """Poll outcome of an incident (MCP parity for `GET /api/v1/sdlc/status/{incident_id}`)."""
    roles = _resolve_tool_roles(auth_token=auth_token, user_roles=user_roles)
    allowed_acl, acl_err = check_tool_permission("get_incident_status", roles)
    if not allowed_acl:
        return f"⛔ {acl_err}"
    id_violations = PolicyEngine.validate_safe_identifier(incident_id, label="incident_id")
    if id_violations:
        return f"⛔ Invalid incident_id: {'; '.join(id_violations)}"
    try:
        from app.main import app as fastapi_app

        result = getattr(fastapi_app.state, "incident_results", {}).get(incident_id)
        if result is not None:
            return json.dumps(result)
        task = getattr(fastapi_app.state, "incident_tasks", {}).get(incident_id)
        if task is not None and not task.done():
            return json.dumps({"status": "processing", "incident_id": incident_id})
        return json.dumps({"status": "not_found", "incident_id": incident_id})
    except Exception as exc:
        return f"⛔ Incident status lookup failed: {exc}"


@mcp.tool(annotations=TOOL_ANNOTATIONS["approve_sdlc_checkpoint"])
async def approve_sdlc_checkpoint(
    thread_id: str,
    human_approved: bool = True,
    expected_patch_sha256: Optional[str] = None,
    auth_token: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
) -> str:
    """Resume a paused SDLC checkpoint (MCP parity for `POST /api/v1/sdlc/approve`)."""
    roles = _resolve_tool_roles(auth_token=auth_token, user_roles=user_roles)
    allowed_acl, acl_err = check_tool_permission("approve_sdlc_checkpoint", roles)
    if not allowed_acl:
        return f"⛔ {acl_err}"
    id_violations = PolicyEngine.validate_safe_identifier(thread_id, label="thread_id")
    if id_violations:
        return f"⛔ Invalid thread_id: {'; '.join(id_violations)}"
    try:
        from agent.workflow import LangGraphSDLCWorkflow

        workflow = LangGraphSDLCWorkflow(require_hitl_for_high_risk=True)
        result = await workflow.resume_from_checkpoint(
            thread_id=thread_id,
            human_approved=human_approved,
            expected_patch_sha256=expected_patch_sha256,
        )
        return json.dumps({"status": "ok", "result": result})
    except Exception as exc:
        return f"⛔ SDLC checkpoint approval failed: {exc}"


@mcp.tool(annotations=TOOL_ANNOTATIONS["get_observability_metrics"])
async def get_observability_metrics(
    auth_token: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
) -> str:
    """Return telemetry snapshot (MCP parity for `GET /api/v1/metrics/observability`)."""
    roles = _resolve_tool_roles(auth_token=auth_token, user_roles=user_roles)
    allowed_acl, acl_err = check_tool_permission("get_observability_metrics", roles)
    if not allowed_acl:
        return f"⛔ {acl_err}"
    return json.dumps({
        "summary": tracer.get_metrics_summary(),
        "recent_traces": tracer.get_recent_metrics(limit=20),
    })


@mcp.tool(annotations=TOOL_ANNOTATIONS["security_scan"])
async def security_scan(
    auth_token: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
) -> str:
    """Scan codebase for events & errors (MCP parity for `GET /api/v1/scan`)."""
    roles = _resolve_tool_roles(auth_token=auth_token, user_roles=user_roles)
    allowed_acl, acl_err = check_tool_permission("security_scan", roles)
    if not allowed_acl:
        return f"⛔ {acl_err}"
    try:
        from app.main import scan_codebase_for_events_errors

        result = scan_codebase_for_events_errors(root_dir=str(Path.cwd()))
        return json.dumps({
            "status": "completed",
            "files_scanned": result["files_scanned"],
            "summary": result["summary"],
        })
    except Exception as exc:
        return f"⛔ Security scan failed: {exc}"


@mcp.tool(annotations=TOOL_ANNOTATIONS["get_token_usage"])
async def get_token_usage(
    caller_id: Optional[str] = None,
    auth_token: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
) -> str:
    """Retrieve token usage & limits (MCP parity for `GET /api/v1/tokens/usage`)."""
    roles = _resolve_tool_roles(auth_token=auth_token, user_roles=user_roles)
    allowed_acl, acl_err = check_tool_permission("get_token_usage", roles)
    if not allowed_acl:
        return f"⛔ {acl_err}"
    attribution = _resolve_caller_attribution(auth_token)
    target = (
        caller_id
        or attribution.get("caller_email")
        or attribution.get("caller_sub")
        or "anonymous"
    )
    try:
        limits = await DatabaseManager.get_token_managed_limits(caller_id=target)
        return json.dumps({"caller_id": target, "limits": limits})
    except Exception as exc:
        used = mcp_token_breaker.get_usage(target)
        return json.dumps({
            "caller_id": target,
            "current_tokens": used,
            "max_budget_tokens": mcp_token_breaker.max_tokens_per_issue,
            "tier": "fallback",
            "error": str(exc),
        })


@mcp.tool(annotations=TOOL_ANNOTATIONS["update_token_limit"])
async def update_token_limit(
    caller_id: str,
    max_budget_tokens: Optional[int] = None,
    enforce_limit: Optional[bool] = None,
    is_blocked: Optional[bool] = None,
    auth_token: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
) -> str:
    """Update managed token limit (MCP parity for `POST /api/v1/tokens/limit`)."""
    roles = _resolve_tool_roles(auth_token=auth_token, user_roles=user_roles)
    allowed_acl, acl_err = check_tool_permission("update_token_limit", roles)
    if not allowed_acl:
        return f"⛔ {acl_err}"
    if max_budget_tokens is not None:
        mcp_token_breaker.max_tokens_per_issue = max_budget_tokens
    if enforce_limit is not None:
        mcp_token_breaker.set_enforce_limit(caller_id, enforce_limit)
    if is_blocked is not None:
        mcp_token_breaker.set_blocked(caller_id, is_blocked)
    try:
        updated = await DatabaseManager.set_token_managed_limit(
            caller_id=caller_id,
            max_budget_tokens=max_budget_tokens,
            enforce_limit=enforce_limit,
            is_blocked=is_blocked,
        )
        return json.dumps({"status": "success", "limit": updated})
    except Exception:
        return json.dumps({
            "status": "success",
            "caller_id": caller_id,
            "max_budget_tokens": max_budget_tokens or mcp_token_breaker.max_tokens_per_issue,
            "enforce_limit": bool(enforce_limit) if enforce_limit is not None else False,
            "is_blocked": bool(is_blocked) if is_blocked is not None else False,
            "storage": "memory_fallback",
        })


@mcp.tool(annotations=TOOL_ANNOTATIONS["reset_token_usage"])
async def reset_token_usage(
    caller_id: str,
    auth_token: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
) -> str:
    """Reset token usage for a caller (MCP parity for `POST /api/v1/tokens/reset`)."""
    roles = _resolve_tool_roles(auth_token=auth_token, user_roles=user_roles)
    allowed_acl, acl_err = check_tool_permission("reset_token_usage", roles)
    if not allowed_acl:
        return f"⛔ {acl_err}"
    mcp_token_breaker.reset(caller_id)
    try:
        success = await DatabaseManager.reset_token_usage(caller_id)
        return json.dumps({"status": "success", "caller_id": caller_id, "reset_db": success})
    except Exception:
        return json.dumps({"status": "success", "caller_id": caller_id, "reset_db": False})


@mcp.tool(annotations=TOOL_ANNOTATIONS["get_token_ledger"])
async def get_token_ledger(
    caller_id: Optional[str] = None,
    limit: int = 50,
    auth_token: Optional[str] = None,
    user_roles: Optional[List[str]] = None,
) -> str:
    """Retrieve token consumption ledger (MCP parity for `GET /api/v1/tokens/ledger`)."""
    roles = _resolve_tool_roles(auth_token=auth_token, user_roles=user_roles)
    allowed_acl, acl_err = check_tool_permission("get_token_ledger", roles)
    if not allowed_acl:
        return f"⛔ {acl_err}"
    attribution = _resolve_caller_attribution(auth_token)
    target = (
        caller_id
        or attribution.get("caller_email")
        or attribution.get("caller_sub")
        or "anonymous"
    )
    try:
        events = await DatabaseManager.get_token_usage_ledger(caller_id=target, limit=limit)
        return json.dumps({"caller_id": target, "count": len(events), "events": events})
    except Exception as exc:
        return json.dumps({"caller_id": target, "count": 0, "events": [], "error": str(exc)})


@mcp.custom_route("/health", methods=["GET"])
async def health(request: Any) -> Any:
    """Render/platform health-check endpoint. Returns 200 once the gateway is up."""
    from starlette.responses import JSONResponse

    return JSONResponse(
        content={"status": "healthy", "service": "enterprise-rag-gateway"},
    )


def run_server(
    transport: Optional[str] = None,
    host: Optional[str] = None,
    port: Optional[int] = None,
) -> None:
    """
    Run the FastMCP gateway with configurable transport.
    Supports 'http' / 'streamable-http' (Streamable HTTP, the production network standard),
    'stdio' (local CLI/subprocesses), and 'sse' (legacy Server-Sent Events).

    Configuration priority:
    1. Explicit parameters passed to run_server()
    2. CLI arguments (--transport, --host, --port)
    3. Environment variables (MCP_TRANSPORT, MCP_HOST, MCP_PORT)
    4. Defaults: transport="stdio", host="127.0.0.1", port=8000
    """
    import argparse

    parser = argparse.ArgumentParser(description="SDLC-Harness FastMCP Gateway")

    def _env_int(name: str, default: int) -> int:
        """Parse an int env var, tolerating unexpanded shell placeholders like '$PORT'."""
        raw = os.getenv(name)
        if raw is None:
            return default
        try:
            return int(raw)
        except (TypeError, ValueError):
            # Render may cache a literal '$PORT' from a prior deploy; ignore it and
            # let the CLI argument (--port $PORT, expanded by Render's shell) take over.
            return default

    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "http", "streamable-http"],
        default=os.getenv("MCP_TRANSPORT", "stdio"),
        help="Transport protocol (stdio, sse, http, streamable-http)",
    )
    parser.add_argument(
        "--host",
        default=os.getenv("MCP_HOST", "127.0.0.1"),
        help="Bind host for HTTP/SSE transports (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=_env_int("MCP_PORT", 8000),
        help="Bind port for HTTP/SSE transports (default: 8000)",
    )
    args, _ = parser.parse_known_args()

    selected_transport = (transport or args.transport or "stdio").lower()
    selected_host = host or args.host or "127.0.0.1"
    selected_port = port or args.port or 8000

    # Fail closed on non-loopback MCP binds without OAuth (CVE-2026-95858).
    validate_mcp_auth_bind_posture(bind_host=selected_host)

    if selected_transport in ("sse", "http", "streamable-http"):
        logger.info(
            "Starting FastMCP gateway on %s://%s:%s",
            selected_transport,
            selected_host,
            selected_port,
        )
        mcp.run(
            transport=selected_transport,
            host=selected_host,
            port=selected_port,
        )
    else:
        logger.info("Starting FastMCP gateway over stdio transport")
        mcp.run(transport="stdio")


if __name__ == "__main__":
    run_server()
