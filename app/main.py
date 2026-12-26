"""
app/main.py
-----------
Primary FastAPI application entry point for Zero-Trust Enterprise RAG.

Endpoints:
- POST /api/v1/query       : Zero-trust vector retrieval with in-database RBAC,
                             strict extra='forbid' schemas, sliding-window rate
                             limiting, and request-level token circuit breakers.
- GET  /health             : Service health and database connectivity check.
- POST /api/v1/incidents   : Single intake for bug, feature, or incident reports;
                             automatically triggers the LangGraph SDLC patch pipeline.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Literal, Optional

from fastapi import (
    APIRouter,
    Depends,
    FastAPI,
    HTTPException,
    Request,
    Response,
    status,
)
from fastapi.responses import StreamingResponse
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator

from agent.guardrails import GroundingGuardrail, PolicyEngine, TokenCircuitBreaker
from agent.quality_control import PromptInjectionSanitizer, SecretScanner
from app.auth.dependencies import (
    UserIdentity,  # noqa: F401
    bearer_scheme,  # noqa: F401
    current_user_ctx,
    get_current_user,  # noqa: F401
    require_auth,
    require_roles,  # noqa: F401
)
from app.auth.role_mapper import sanitize_roles_for_query
from app.db import (
    DatabaseManager,
    chat_completion,
    chat_completion_stream,
    generate_embedding,
    get_active_chat_model,
    get_active_embedding_model,
    get_vector_search_adapter,
)
from app.memory.store import SharedMemoryStore
from app.observability import tracer
from app.rag import ContextAssembler, RAGTriadEvaluator, build_faith_scripture_tail
from app.rag.answer_improver import improve_answer_to_threshold, regeneration_prompt
from app.rag.runtime import api_rate_limiter, api_token_breaker
from app.services.governance_guard import (
    enforce_citation_policy,
    evaluate_rag_response,
    provenance_headers,
)


def get_db() -> DatabaseManager:
    """FastAPI dependency that provides a DatabaseManager instance."""
    return DatabaseManager

_LOG_FORMAT = "%(levelname)s:     %(name)s - %(message)s"
logging.basicConfig(
    level=logging.INFO,
    format=_LOG_FORMAT,
)
# app.observability is imported above and attaches its Jaeger error handler to
# the root logger during import, which makes logging.basicConfig() a no-op (the
# root logger already has a handler and is still at WARNING). Explicitly ensure
# a console StreamHandler and INFO level exist so application logs (e.g.
# HTTPException details for 401/403/500) actually reach the console.
_root_logger = logging.getLogger()
_root_logger.setLevel(logging.INFO)
if not any(type(h) is logging.StreamHandler for h in _root_logger.handlers):
    _console_handler = logging.StreamHandler()
    _console_handler.setFormatter(logging.Formatter(_LOG_FORMAT))
    _root_logger.addHandler(_console_handler)
logger = logging.getLogger("enterprise_rag")

# Uvicorn log config with ANSI color codes disabled so console output stays
# plain text (no ESC color sequences) regardless of whether stdout is a TTY.
LOGGING_CONFIG = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "default": {
            "()": "uvicorn.logging.DefaultFormatter",
            "fmt": "%(levelprefix)s %(message)s",
            "use_colors": False,
        },
        "access": {
            "()": "uvicorn.logging.AccessFormatter",
            "fmt": '%(levelprefix)s %(client_addr)s - "%(request_line)s" %(status_code)s',
            "use_colors": False,
        },
    },
    "handlers": {
        "default": {
            "formatter": "default",
            "class": "logging.StreamHandler",
            "stream": "ext://sys.stderr",
        },
        "access": {
            "formatter": "access",
            "class": "logging.StreamHandler",
            "stream": "ext://sys.stdout",
        },
    },
    "loggers": {
        "uvicorn": {"handlers": ["default"], "level": "INFO", "propagate": False},
        "uvicorn.error": {"level": "INFO"},
        "uvicorn.access": {"handlers": ["access"], "level": "INFO", "propagate": False},
    },
}

# When the server is launched via `python -m uvicorn app.main:app` (e.g. the
# start-sdlc-demo.ps1 script) the uvicorn CLI has already installed its own
# colored formatters before this module is imported. Disable colors on those
# existing handlers too so the console stays plain text in every launch mode.
for _uvicorn_logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
    for _handler in logging.getLogger(_uvicorn_logger_name).handlers:
        if hasattr(_handler.formatter, "use_colors"):
            _handler.formatter.use_colors = False


# ---------------------------------------------------------------------------
# Codebase event & error scanner — prints all detected events and errors
# to the running service console on startup and on demand via GET /api/v1/scan
# ---------------------------------------------------------------------------

_SCAN_SKIP_DIRS = {
    ".venv", "__pycache__", ".git", ".dsh-project-memory", "node_modules",
    ".agent", ".agents", "build", "dist", ".mypy_cache", ".pytest_cache",
    ".pytest_tmp", ".ruff_cache",
}

_SCAN_SOURCE_EXTENSIONS = {".py", ".ts", ".tsx", ".js", ".jsx"}

_SCAN_EVENT_PATTERNS = [
    ("observability.record_retrieval", re.compile(r"\.record_retrieval\(", re.IGNORECASE)),
    ("observability.record_generation", re.compile(r"\.record_generation\(", re.IGNORECASE)),
    (
        "observability.record_chat_interaction",
        re.compile(r"\.record_chat_interaction\(", re.IGNORECASE)
    ),
    (
        "observability.record_mcp_tool_execution",
        re.compile(r"\.record_mcp_tool_execution\(", re.IGNORECASE)
    ),
    ("observability.record_rag_triad", re.compile(r"\.record_rag_triad\(", re.IGNORECASE)),
    (
        "observability.record_retrieval_audit",
        re.compile(r"\.record_retrieval_audit\(", re.IGNORECASE)
    ),
    ("logger.info", re.compile(r"\blogger\.info\(", re.IGNORECASE)),
    ("logger.warning", re.compile(r"\blogger\.warning\(", re.IGNORECASE)),
    ("logger.debug", re.compile(r"\blogger\.debug\(", re.IGNORECASE)),
    ("logger.error", re.compile(r"\blogger\.error\(", re.IGNORECASE)),
    ("sdlc.event", re.compile(r"\bSDLCEvent\b|\bparse_github_webhook\b", re.IGNORECASE)),
    (
        "security.finding",
        re.compile(
            r"security\.finding\s*=\s*true|SEC\d{3}|secret_scanner|prompt_injection|ASI\d{2}",
            re.IGNORECASE
        )
    ),
    ("mcp.tool.event", re.compile(r"mcp_tool_execution|MCP TOOL EXECUTION", re.IGNORECASE)),
    ("rag.triad.event", re.compile(r"rag_triad_evaluation|RAG TRIAD EVALUATION", re.IGNORECASE)),
    ("audit.event", re.compile(r"rag_access_audit|RAG ACCESS AUDIT", re.IGNORECASE)),
    ("console.event", re.compile(r"\bconsole\.(log|warn|info)\(", re.IGNORECASE)),
]

_SCAN_ERROR_PATTERNS = [
    ("logger.error", re.compile(r"\blogger\.error\(", re.IGNORECASE)),
    ("print.error", re.compile(r"\bprint\s*\(\s*\[?ERROR", re.IGNORECASE)),
    ("console.error", re.compile(r"\bconsole\.error\(", re.IGNORECASE)),
    ("st.error", re.compile(r"\bst\.error\(", re.IGNORECASE)),
    ("raise.exception", re.compile(r"\braise\s+\w+[\w.]*\(", re.IGNORECASE)),
    (
        "tool.error",
        re.compile(r"\[TOOL ERROR|Tool authorization error|tool.*error|error.*tool", re.IGNORECASE)
    ),
    ("http.error", re.compile(r"\b(40[0-9]|50[0-9])\b", re.IGNORECASE)),
    (
        "security.violation",
        re.compile((
            r"security\.finding\s*=\s*true|scan_for_secrets|verify_ast|Severity\.BLOCKING|blocking_"
            r"count"
        ), re.IGNORECASE)
    ),
    (
        "failed.failure",
        re.compile(
            r'status\s*=\s*["\']failed["\']|returncode\s*!=\s*0|returncode\s*==\s*1',
            re.IGNORECASE
        )
    ),
    ("except.block", re.compile(r"\bexcept\s", re.IGNORECASE)),
]


def _collect_scan_files(root: Path) -> List[Path]:
    """Recursively collect source files, pruning non-source directories in-place."""
    files: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SCAN_SKIP_DIRS)
        base = Path(dirpath)
        for name in filenames:
            path = base / name
            if path.suffix.lower() in _SCAN_SOURCE_EXTENSIONS:
                files.append(path)
    return sorted(files)


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("/*")


def scan_codebase_for_events_errors(root_dir: str | None = None) -> dict:
    """
    Scan all project source code for structured events and errors, logging
    each one to the running service console via the standard logger.

    Returns a dict with event/error counts and details.
    """
    root = Path(root_dir or Path.cwd()).resolve()
    files = _collect_scan_files(root)

    all_events: list[dict] = []
    all_errors: list[dict] = []

    logger.info("[SCAN] Scanning %d source files under %s ...", len(files), root)
    logger.info("=" * 80)

    for file_path in files:
        rel_path = file_path.relative_to(root).as_posix()
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            logger.warning("[SCAN] Could not read %s: %s", rel_path, exc)
            continue

        for line_no, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or _is_comment_line(line):
                continue

            # Match events
            for category, pattern in _SCAN_EVENT_PATTERNS:
                if pattern.search(line):
                    entry = {
                        "file": rel_path,
                        "line": line_no,
                        "category": category,
                        "text": stripped
                    }
                    all_events.append(entry)
                    logger.info("  %s:%d  [%s]  %s", rel_path, line_no, category, stripped)
                    break

            # Match errors
            for category, pattern in _SCAN_ERROR_PATTERNS:
                if pattern.search(line):
                    entry = {
                        "file": rel_path,
                        "line": line_no,
                        "category": category,
                        "text": stripped
                    }
                    all_errors.append(entry)
                    logger.info(
                        "  [SCAN ERROR] %s:%d  [%s]  %s", rel_path, line_no, category, stripped
                    )
                    break

    logger.info("  Total events: %d", len(all_events))
    logger.info("  Total errors: %d", len(all_errors))
    logger.info("=" * 80)
    logger.info(
        "[SCAN SUMMARY] Files scanned: %d | Events: %d | Errors: %d",
        len(files), len(all_events), len(all_errors),
    )

    return {
        "root": str(root),
        "files_scanned": len(files),
        "events": all_events,
        "errors": all_errors,
        "summary": {"total_events": len(all_events), "total_errors": len(all_errors)},
    }


def _apply_output_governance(
    question: str,
    answer_text: str,
    gate_blocked: bool
) -> tuple[str, bool]:
    """Apply moderation, PII redaction, and domain disclaimers to a final answer."""
    gov = evaluate_rag_response(
        prompt=question,
        draft_answer=answer_text,
        authorized_chunks=[],
        domain=os.getenv("GOVERNANCE_DOMAIN") or None,
        check_groundedness=False,
    )
    if gov.blocked:
        return (
            gov.blocked_message
            or "Your request or response was blocked by the active governance policy.",
            True,
        )
    return gov.sanitized_text, gate_blocked


def _build_generation_prompt(
    rows: List[dict],
    question: str,
    context_max_tokens: int,
) -> str:
    """Assemble the grounded generation prompt with persona + faith-tail wiring.

    Audience resolution mirrors ``GroundingGuardrail.build_system_prompt``
    (explicit arg wins, then ``RAG_AUDIENCE_TYPE`` env, else ``"default"``) so the
    API path honours the same persona as the Streamlit UI selector. Faith
    audiences additionally receive the deterministic scripture mandatory-quote
    directive, injected adjacent to the question; selection failures fail open to
    the soft audience-prompt rule rather than breaking generation.
    """
    audience = GroundingGuardrail.resolve_audience()
    scripture_block = build_faith_scripture_tail(rows, question, audience)
    assembly = ContextAssembler.assemble(
        rows,
        question,
        max_context_tokens=context_max_tokens,
        audience_type=audience,
        tail_directive=scripture_block,
    )
    return assembly.prompt


async def _apply_answer_improvement(
    answer_text: str,
    rows: List[dict],
    question: str,
    gate_blocked: bool = False,
) -> str:
    """Apply deterministic answer improvement; regenerate with targeted prompt if below threshold.

    Returns the improved answer. If the score remains below threshold after
    deterministic fixes, calls the chat model once more with a regeneration
    prompt that lists the exact defects, then applies improvement a second time.

    If ``gate_blocked`` is True, the answer was already replaced by the
    grounding gate's safe refusal and is returned unchanged.
    """
    if gate_blocked:
        return answer_text

    result = improve_answer_to_threshold(answer_text, rows, question, threshold=0.90)
    if not result.needs_regeneration:
        return result.improved

    regen_prompt = regeneration_prompt(result, question, rows)
    try:
        regen_answer = await chat_completion(regen_prompt)
        regen_sanitized = PromptInjectionSanitizer.neutralize_exfiltration_markdown(
            PromptInjectionSanitizer.strip_invisible_chars(
                SecretScanner.redact_secrets(regen_answer)
            )
        )
        result2 = improve_answer_to_threshold(
            regen_sanitized, rows, question, threshold=0.90
        )
        if result2.score_after > result.score_after:
            return result2.improved
    except Exception as exc:  # pragma: no cover - regeneration failure should not break the request
        logger.warning("Answer regeneration failed: %s", exc)
    return result.improved


# ---------------------------------------------------------------------------
# Strict Deterministic Pydantic Models (extra='forbid')
# ---------------------------------------------------------------------------

class Citation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document_id: str
    title: str
    similarity_score: float
    chunk_index: Optional[int] = 0


class RAGQueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    question: str = Field(
        ...,
        min_length=1,
        max_length=4000,
        json_schema_extra={"example": "What is my life purpose in God's eyes?"}
    )
    mode: str = Field(
        default="hybrid",
        validation_alias=AliasChoices("mode", "search_mode"),
        description=(
            "Retrieval mode: 'hybrid' (vector + full-text RRF) or 'dense' (alias: 'vector')"
        ),
    )
    thinking_budget: Optional[int] = Field(
        default=0,
        ge=0,
        le=128000,
        description=(
            "Extended reasoning token budget (0=fast mode, >0=enables deeper reasoning for complex "
            "queries)"
        ),
    )

    @field_validator("mode")
    @classmethod
    def _validate_mode(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized == "vector":
            normalized = "dense"
        if normalized not in {"hybrid", "dense"}:
            raise ValueError("mode must be 'hybrid' or 'dense'")
        return normalized


class RAGResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    answer: str
    citations: List[Citation]
    confidence_score: float
    authorized_roles_evaluated: List[str]


class TokenLimitUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    caller_id: str = Field(..., min_length=1, description="Target caller ID, email, or 'global'")
    max_budget_tokens: Optional[int] = Field(default=None, ge=1, description="Managed token limit")
    enforce_limit: Optional[bool] = Field(
        default=None,
        description="Option to turn on/off limit enforcement"
    )
    is_blocked: Optional[bool] = Field(
        default=None,
        description="Option to turn on/off token consumption immediately"
    )


class TokenResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    caller_id: str = Field(..., min_length=1, description="Caller ID to reset")


class TokenManagedLimitResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    caller_id: str
    max_budget_tokens: int
    current_tokens: int
    enforce_limit: bool
    is_blocked: bool
    tier: Optional[str] = "standard"
    remaining_tokens: int


class DocumentMetadataResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    document_id: str
    title: str
    file_hash: Optional[str] = None
    allowed_roles: List[str]
    chunk_count: int
    created_at: Optional[str] = None


class DocumentIngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document_id: str = Field(..., min_length=1, description="Unique business document ID")
    title: str = Field(..., min_length=1, description="Human-readable title")
    content: str = Field(..., min_length=1, description="Document body or markdown text")
    allowed_roles: List[str] = Field(
        default_factory=lambda: ["engineer"],
        description="List of authorized roles"
    )


class DocumentIngestResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document_id: str
    title: str
    file_hash: str
    chunks_ingested: int
    skipped: bool = False
    status: str


class DocumentDeleteResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document_id: str
    deleted: bool
    status: str


# --- Shared chat + agent memory request/response schemas -------------------


class MemoryChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    thread_id: Optional[str] = Field(
        default=None,
        description="Existing shared thread ID to continue; omit to create a new thread."
    )
    title: Optional[str] = Field(default=None, description="Title for a new thread.")
    message: str = Field(
        ...,
        min_length=1,
        description="Chat message to append to the shared thread."
    )
    allowed_roles: Optional[List[str]] = Field(
        default=None,
        description="Roles authorized to read a new thread (defaults to caller roles)."
    )
    role: str = Field(
        default="user",
        description="The role of the sender (e.g., 'user', 'assistant')."
    )

    @field_validator("thread_id")
    @classmethod
    def _validate_thread_id(cls, value: Optional[str]) -> Optional[str]:
        if value is not None:
            violations = PolicyEngine.validate_safe_identifier(value, label="thread_id")
            if violations:
                raise ValueError("; ".join(violations))
        return value


class MemoryRecallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(..., min_length=1, description="Natural-language recall query.")
    top_k: int = Field(default=5, ge=1, le=50, description="Maximum memories/messages to return.")
    scope: str = Field(default="all", description="'chat', 'facts', or 'all'.")


class MemoryFactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str = Field(..., min_length=1, description="Stable fact key.")
    value: str = Field(..., min_length=1, description="Fact text/value to remember.")
    allowed_roles: Optional[List[str]] = Field(
        default=None,
        description="Roles authorized to read this fact (defaults to caller roles)."
    )
    source: str = Field(default="agent", description="Provenance label.")


class MemoryCleanupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    older_than_days: int = Field(
        default=30,
        ge=1,
        le=3650,
        description="Delete shared chat messages older than this many days."
    )


class MemorySummaryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    thread_id: str = Field(
        ...,
        min_length=1,
        description="Thread whose conversation is being summarized."
    )
    summary: str = Field(..., min_length=1, description="Rolling summary text.")
    allowed_roles: Optional[List[str]] = Field(
        default=None,
        description="Roles authorized to read the summary (defaults to caller roles)."
    )
    message_count: Optional[int] = Field(
        default=None,
        ge=1,
        description="Number of raw messages the summary covers."
    )

    @field_validator("thread_id")
    @classmethod
    def _validate_thread_id(cls, value: str) -> str:
        violations = PolicyEngine.validate_safe_identifier(value, label="thread_id")
        if violations:
            raise ValueError("; ".join(violations))
        return value


# ---------------------------------------------------------------------------
# Secured Router (global auth dependency + ContextVar population)
# ---------------------------------------------------------------------------

secured_router = APIRouter(dependencies=[Depends(require_auth)])


# ---------------------------------------------------------------------------
# Application Lifespan & Instance
# ---------------------------------------------------------------------------

# FastMCP 4 Streamable HTTP sub-application, built at import time so the
# combined lifespan below can drive its session manager. Built with an explicit
# path="/mcp" so the sub-app serves its endpoint at its own /mcp route; it is
# mounted at "/" (added LAST, after every REST route) so the outer /mcp maps to
# the inner /mcp with no redirect. Mounting at a nested prefix (e.g. "/mcp")
# would make the real endpoint /mcp/mcp and leave /mcp itself 307-redirecting
# to a 404, which MCP hosts report as a 30s connection timeout.
try:
    from app.mcp.gateway import mcp as mcp_gateway
    mcp_http_app = mcp_gateway.http_app(path="/mcp")
    _mcp_build_err = None
except Exception as exc:  # pragma: no cover - import-time guard
    mcp_gateway = None
    mcp_http_app = None
    _mcp_build_err = exc


def _log_quality_gate_provenance() -> None:
    """Log the active quality_gate package identity at boot (supply-chain provenance).

    Reports the resolved module path, whether a stale vendored copy is shadowing
    the installed package (must be False post-de-vendoring; regression-guarded
    by ``tests/test_dependency_hygiene_2026.py``), and the distribution version
    of the pinned release. Never raises: provenance logging must not affect
    startup.
    """
    try:
        import quality_gate

        module_path = Path(quality_gate.__file__ or "<unknown>")
        vendored = "site-packages" not in str(module_path)
        try:
            from importlib.metadata import version as dist_version

            resolved = dist_version("quality-gate")
        except Exception:
            resolved = getattr(quality_gate, "__version__", "unreleased")
        logger.info(
            "quality-gate provenance: version=%s vendored_shadow=%s path=%s",
            resolved,
            vendored,
            module_path,
        )
    except Exception as exc:  # pragma: no cover - best-effort provenance
        logger.warning("quality-gate provenance lookup failed: %s", exc)


@asynccontextmanager
async def lifespan(app: FastAPI):
    _log_quality_gate_provenance()
    logger.info("Initializing database connection pool...")
    try:
        await DatabaseManager.get_pool()
        logger.info("Database pool established.")
    except Exception as exc:
        logger.warning("Database pool initialization deferred: %s", exc)

    # Opt-in source scan (very verbose). Enable with STARTUP_CODE_SCAN=true.
    scan_enabled = os.getenv("STARTUP_CODE_SCAN", "false").lower() in {"1", "true", "yes"}
    scan_skipped = os.getenv("SKIP_STARTUP_SCAN", "false").lower() in {"1", "true", "yes"}
    if scan_enabled and not scan_skipped:
        try:
            scan_codebase_for_events_errors(root_dir=str(Path.cwd()))
        except Exception as exc:  # pragma: no cover - best-effort scan
            logger.warning("Codebase scan deferred: %s", exc)

    # FastMCP's StreamableHTTPSessionManager task group is only initialized by
    # the sub-application's own ASGI lifespan; a plain app.mount() never runs
    # it, so every MCP request would fail with "Task group is not initialized".
    if mcp_http_app is not None:
        async with mcp_http_app.router.lifespan_context(app):
            yield
    else:
        if _mcp_build_err is not None:
            logger.warning("FastMCP HTTP app build deferred: %s", _mcp_build_err)
        yield
    logger.info("Closing database connection pool...")
    await DatabaseManager.close()


app = FastAPI(
    title="Zero-Trust Enterprise RAG",
    description="Vector search with in-database PostgreSQL pgvector RBAC and Google OAuth PKCE.",
    version="1.0.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def trace_http_requests(request: Request, call_next):
    """Trace inbound FastAPI requests and enforce MCP Origin DNS-rebinding protection."""
    start_time = time.perf_counter()
    request_id = (request.headers.get("X-Request-ID") or "").strip() or str(uuid.uuid4())
    if request.url.path.startswith("/mcp"):
        from fastapi.responses import JSONResponse

        from app.mcp.gateway import validate_mcp_origin, validate_mcp_session_request

        origin_ok, origin_err = validate_mcp_origin(
            request.headers.get("origin"),
            host=request.headers.get("host"),
            sec_fetch_site=request.headers.get("sec-fetch-site"),
            content_type=request.headers.get("content-type"),
            method=request.method,
        )
        if not origin_ok:
            logger.warning("Blocked /mcp request (%s): %s", request.url.path, origin_err)
            return JSONResponse(
                status_code=403,
                content={"detail": origin_err},
                headers={
                    "X-Request-ID": request_id,
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                },
            )

        session_ok, session_err, session_status = validate_mcp_session_request(
            request.headers.get("mcp-session-id"),
            method=request.method,
        )
        if not session_ok:
            logger.warning("Blocked /mcp session (%s): %s", request.url.path, session_err)
            return JSONResponse(
                status_code=session_status,
                content={"detail": session_err},
                headers={
                    "X-Request-ID": request_id,
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                },
            )
    with tracer.trace_span(
        f"HTTP {request.method} {request.url.path}",
        {
            "http.method": request.method,
            "http.url": str(request.url),
            "http.path": request.url.path,
            "http.client_ip": request.client.host if request.client else "unknown",
            "http.request_id": request_id,
        },
    ) as span_data:
        try:
            response = await call_next(request)
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            span_data["attributes"]["http.status_code"] = response.status_code
            span_data["attributes"]["http.duration_ms"] = elapsed_ms
            response.headers["X-Request-ID"] = request_id
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Referrer-Policy"] = "no-referrer"
            if response.status_code >= 400:
                logger.error(
                    "HTTP %s %s failed with status %s",
                    request.method,
                    request.url.path,
                    response.status_code,
                )
            # Mirror RFC 2026/Streamable HTTP transport headers when present for zero-DPI gateway
            # routing
            mcp_method = request.headers.get("Mcp-Method")
            mcp_name = request.headers.get("Mcp-Name")
            if mcp_method:
                response.headers["Mcp-Method"] = mcp_method
            if mcp_name:
                response.headers["Mcp-Name"] = mcp_name
            return response
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            span_data["attributes"]["http.status_code"] = 500
            span_data["attributes"]["http.error"] = str(exc)
            logger.error(
                "Unhandled exception on %s %s: %s",
                request.method,
                request.url.path,
                exc,
                exc_info=True,
            )
            raise


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    """Log HTTPException details to Jaeger before returning the JSON response."""
    from fastapi.responses import JSONResponse

    logger.error(
        "HTTP %s %s (%s): %s",
        request.method,
        request.url.path,
        exc.status_code,
        exc.detail,
    )
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
        headers=exc.headers,
    )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get("/health", tags=["Health"])
async def health(response: Response):
    response.headers["Cache-Control"] = "no-store"
    return {"status": "healthy", "service": "enterprise-rag-pgvector-rbac"}


@app.get("/healthz", tags=["Health"])
async def healthz(response: Response):
    """Kubernetes / container liveness probe."""
    response.headers["Cache-Control"] = "no-store"
    return {"status": "alive"}


@app.get("/readyz", tags=["Health"])
async def readyz(response: Response):
    """Kubernetes / container readiness probe checking DB connectivity and vector extension."""
    response.headers["Cache-Control"] = "no-store"
    try:
        readiness = await DatabaseManager.check_readiness()
        return {"status": "ready", **readiness}
    except Exception as exc:
        logger.warning("Readiness probe failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Service not ready: {exc}",
            headers={"Cache-Control": "no-store"},
        ) from exc


@secured_router.get("/api/v1/metrics/observability", tags=["Observability"])
async def get_observability_metrics():
    """Return in-memory telemetry snapshot (admin/compliance_auditor only)."""
    user = current_user_ctx.get()
    if not {"admin", "compliance_auditor"}.intersection(user.roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: observability telemetry requires admin or compliance_auditor role.",
        )
    return {
        "summary": tracer.get_metrics_summary(),
        "recent_traces": tracer.get_recent_metrics(limit=20),
    }


@secured_router.get("/api/v1/scan", tags=["Observability"])
async def scan_codebase():
    """Scan all project source code for events & errors (admin only)."""
    user = current_user_ctx.get()
    if "admin" not in user.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: codebase scan requires admin role.",
        )
    result = scan_codebase_for_events_errors(root_dir=str(Path.cwd()))
    return {
        "status": "completed",
        "files_scanned": result["files_scanned"],
        "summary": result["summary"],
    }


@secured_router.post("/api/v1/query", response_model=RAGResponse, tags=["RAG"])
async def query_rag(request: RAGQueryRequest, response: Response):
    """
    Execute Zero-Trust Hybrid or Dense Vector Search:
    User roles are verified from Google ID token and enforced inside the
    PostgreSQL SQL query (`WHERE d.allowed_roles ?| $roles::text[]`).
    Combines dense HNSW cosine similarity and sparse GIN full-text search with RRF,
    guarded by per-caller sliding-window rate limiting and token circuit breakers.
    """
    user = current_user_ctx.get()
    caller_key = user.email or user.sub or "anonymous"
    ast_violations = [
        v for v in PolicyEngine.verify_ast(request.question)
        if not v.startswith("Syntax error in")
    ]
    if ast_violations:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"AST security violation: {'; '.join(ast_violations)}",
        )
    injection_hits = PromptInjectionSanitizer.detect(request.question)
    if injection_hits:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Prompt injection detected: {'; '.join(injection_hits)}",
        )
    allowed_rate, _rem_reqs, retry_after = api_rate_limiter.allow_request(caller_key)
    if not allowed_rate:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded for caller '{caller_key}'. Retry after {retry_after}s.",
            headers={"Retry-After": str(int(retry_after) or 1)},
        )

    req_tokens = TokenCircuitBreaker.estimate_tokens(request.question)
    allowed_tokens, _rem_tokens, token_err = api_token_breaker.check_and_consume(
        caller_key,
        req_tokens
    )
    if not allowed_tokens:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=token_err,
        )

    # In-database managed token limit & kill switch check
    try:
        db_allowed, cur_tok, max_tok, enforce, db_err = await DatabaseManager.check_token_limit(
            caller_key,
            req_tokens
        )
        if not db_allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=db_err or (
                    f"Managed token limit exceeded ({cur_tok}/{max_tok}). Token consumption turned "
                    "off."
                ),
            )
    except HTTPException:
        raise
    except Exception as exc:
        logger.debug("Database token limit check bypassed (deferred/pool offline): %s", exc)

    logger.info(
        "RAG query: user=%s roles=%s mode=%s thinking_budget=%d query=%r",
        caller_key,
        user.roles,
        request.mode,
        request.thinking_budget,
        request.question[:60]
    )

    t_start = time.perf_counter()
    query_vector = await generate_embedding(request.question)

    backend = os.getenv("RETRIEVAL_BACKEND", "pgvector").lower()
    if backend in ("azure", "gcp", "google_cloud", "vertex", "databricks", "databrick"):
        adapter = get_vector_search_adapter(backend)
        rows = await adapter.search(request.question, query_vector, user.roles, limit=3)
    elif request.mode == "dense":
        rows = await DatabaseManager.secure_search(
            query_vector, user.roles, tenant_id=user.tenant_id
        )
    else:
        rows = await DatabaseManager.hybrid_search(
            request.question, query_vector, user.roles, tenant_id=user.tenant_id
        )

    retrieval_ms = round((time.perf_counter() - t_start) * 1000, 2)
    tracer.record_retrieval(
        query=request.question,
        roles=user.roles,
        result_count=len(rows) if rows else 0,
        duration_ms=retrieval_ms,
        mode=request.mode,
    )

    # Extended thinking budget: scale context token budget with reasoning depth
    # Higher thinking budgets retrieve and assemble more context for complex reasoning
    thinking_budget = int(request.thinking_budget or 0)
    context_max_tokens = ContextAssembler.DEFAULT_MAX_CONTEXT_TOKENS
    if thinking_budget > 0:
        # Scale context budget linearly with thinking budget, capped at 32K tokens
        context_max_tokens = min(
            32000,
            ContextAssembler.DEFAULT_MAX_CONTEXT_TOKENS + thinking_budget // 4
        )

    if not rows:
        return RAGResponse(
            answer="No authorized documentation found for your verified role claims.",
            citations=[],
            confidence_score=0.0,
            authorized_roles_evaluated=user.roles,
        )

    citations = [
        Citation(
            document_id=r["document_id"],
            title=r["title"],
            similarity_score=round(float(r["similarity"]), 3),
            chunk_index=r.get("chunk_index", 0),
        )
        for r in rows
    ]

    avg_confidence = round(sum(c.similarity_score for c in citations) / len(citations), 3)

    # Context Engineering pipeline: assemble authorized context -> prefix-cache -> compact
    prompt = _build_generation_prompt(rows, request.question, context_max_tokens)

    active_model = get_active_chat_model()
    response.headers.update(provenance_headers(active_model))
    gen_start = time.perf_counter()
    raw_answer_text = await chat_completion(prompt)
    sanitized_answer = PromptInjectionSanitizer.neutralize_exfiltration_markdown(
        PromptInjectionSanitizer.strip_invisible_chars(
            SecretScanner.redact_secrets(raw_answer_text)
        )
    )
    gen_ms = round((time.perf_counter() - gen_start) * 1000, 2)
    answer_text, triad_score, gate_blocked = RAGTriadEvaluator.enforce_grounding_gate(
        question=request.question,
        answer=sanitized_answer,
        context_chunks=rows,
    )
    if gate_blocked:
        logger.warning("RAG grounding gate blocked ungrounded response for caller=%s", caller_key)
    answer_text, gate_blocked = enforce_citation_policy(answer_text, rows, gate_blocked)
    answer_text, gate_blocked = _apply_output_governance(
        request.question,
        answer_text,
        gate_blocked
    )
    answer_text = await _apply_answer_improvement(
        answer_text, rows, request.question, gate_blocked
    )
    p_tokens = len(prompt.split())
    c_tokens = len(answer_text.split())
    tracer.record_rag_triad(
        question=request.question,
        answer=answer_text,
        triad_score=triad_score,
        roles=user.roles,
        duration_ms=gen_ms,
    )
    query_sha = hashlib.sha256(request.question.encode("utf-8")).hexdigest()
    doc_ids = [str(c.document_id) for c in citations]
    chunk_idxs = [int(c.chunk_index or 0) for c in citations]
    tracer.record_retrieval_audit(
        caller_id=caller_key,
        roles=user.roles,
        query_sha256=query_sha,
        document_ids=doc_ids,
        chunk_indices=chunk_idxs,
        retrieval_backend=backend,
        triad_status="GATE_BLOCKED" if gate_blocked else triad_score.status,
    )
    tracer.record_generation(
        model=active_model,
        prompt_tokens=p_tokens,
        completion_tokens=c_tokens,
        duration_ms=gen_ms,
    )
    tracer.record_chat_interaction(
        question=request.question,
        answer=answer_text,
        roles=user.roles,
        duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
        model=active_model,
    )

    # Record extended thinking budget usage in observability
    tracer.record_retrieval(
        query=f"[thinking_budget={thinking_budget}] {request.question}",
        roles=user.roles,
        result_count=len(rows) if rows else 0,
        duration_ms=retrieval_ms,
        mode=f"{request.mode}:thinking-{thinking_budget}",
    )

    # Persist token consumption ledger & retrieval audit log to database
    try:
        await DatabaseManager.record_token_consumption(
            caller_id=caller_key,
            prompt_tokens=p_tokens,
            completion_tokens=c_tokens,
            model=active_model,
            operation_type="rag_query",
            metadata={"mode": request.mode, "citations_count": len(citations)},
        )
    except Exception as exc:
        logger.debug("Database token ledger recording deferred: %s", exc)

    try:
        await DatabaseManager.record_rag_access_audit(
            caller_id=caller_key,
            roles=user.roles,
            query_sha256=query_sha,
            document_ids=doc_ids,
            chunk_indices=chunk_idxs,
            retrieval_backend=backend,
            triad_status="GATE_BLOCKED" if gate_blocked else triad_score.status,
        )
    except Exception as exc:
        logger.debug("Database retrieval audit recording deferred: %s", exc)

    try:
        await DatabaseManager.record_evaluation_score(
            caller_id=caller_key,
            roles=user.roles,
            layer="api",
            model=active_model,
            query_sha256=query_sha,
            triad_score=triad_score,
            gate_blocked=gate_blocked,
            duration_ms=gen_ms,
        )
    except Exception as exc:
        logger.debug("Database evaluation score recording deferred: %s", exc)

    return RAGResponse(
        answer=answer_text,
        citations=citations,
        confidence_score=avg_confidence,
        authorized_roles_evaluated=user.roles,
    )


@secured_router.post("/api/v1/query/stream", tags=["RAG"])
async def query_rag_stream(request: RAGQueryRequest):
    """
    Execute Zero-Trust Hybrid or Dense Vector Search with real-time SSE token streaming.
    Streams event chunks:
    - {"event": "citations", "citations": [...]}
    - {"event": "token", "token": "..."}
    - {"event": "done", "confidence_score": 0.95}
    """
    user = current_user_ctx.get()
    caller_key = user.email or user.sub or "anonymous"
    active_model = get_active_chat_model()
    ast_violations = [
        v for v in PolicyEngine.verify_ast(request.question)
        if not v.startswith("Syntax error in")
    ]
    if ast_violations:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"AST security violation: {'; '.join(ast_violations)}",
        )
    injection_hits = PromptInjectionSanitizer.detect(request.question)
    if injection_hits:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Prompt injection detected: {'; '.join(injection_hits)}",
        )
    allowed_rate, _rem_reqs, retry_after = api_rate_limiter.allow_request(caller_key)
    if not allowed_rate:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded for caller '{caller_key}'. Retry after {retry_after}s.",
            headers={"Retry-After": str(int(retry_after) or 1)},
        )

    req_tokens = TokenCircuitBreaker.estimate_tokens(request.question)
    allowed_tokens, _rem_tokens, token_err = api_token_breaker.check_and_consume(
        caller_key,
        req_tokens
    )
    if not allowed_tokens:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=token_err,
        )

    try:
        db_allowed, cur_tok, max_tok, enforce, db_err = await DatabaseManager.check_token_limit(
            caller_key,
            req_tokens
        )
        if not db_allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=db_err or (
                    f"Managed token limit exceeded ({cur_tok}/{max_tok}). Token consumption turned "
                    "off."
                ),
            )
    except HTTPException:
        raise
    except Exception as exc:
        logger.debug("Database token limit check bypassed: %s", exc)

    t_start = time.perf_counter()
    query_vector = await generate_embedding(request.question)

    backend = os.getenv("RETRIEVAL_BACKEND", "pgvector").lower()
    if backend in ("azure", "gcp", "google_cloud", "vertex", "databricks", "databrick"):
        adapter = get_vector_search_adapter(backend)
        rows = await adapter.search(request.question, query_vector, user.roles, limit=3)
    elif request.mode == "dense":
        rows = await DatabaseManager.secure_search(
            query_vector, user.roles, tenant_id=user.tenant_id
        )
    else:
        rows = await DatabaseManager.hybrid_search(
            request.question, query_vector, user.roles, tenant_id=user.tenant_id
        )

    retrieval_ms = round((time.perf_counter() - t_start) * 1000, 2)
    tracer.record_retrieval(
        query=request.question,
        roles=user.roles,
        result_count=len(rows) if rows else 0,
        duration_ms=retrieval_ms,
        mode=request.mode,
    )

    # Extended thinking budget: scale context token budget with reasoning depth
    thinking_budget = int(request.thinking_budget or 0)
    context_max_tokens = ContextAssembler.DEFAULT_MAX_CONTEXT_TOKENS
    if thinking_budget > 0:
        context_max_tokens = min(
            32000,
            ContextAssembler.DEFAULT_MAX_CONTEXT_TOKENS + thinking_budget // 4
        )

    async def event_generator():
        if not rows:
            refusal_payload = json.dumps(
                {
                    "event": "refusal",
                    "answer": (
                        "No authorized documentation found for your verified role claims."
                    ),
                    "citations": [],
                }
            )
            yield f"data: {refusal_payload}\n\n"
            yield f"data: {json.dumps({'event': 'done', 'confidence_score': 0.0})}\n\n"
            return

        citations = [
            {
                "document_id": r["document_id"],
                "title": r["title"],
                "similarity_score": round(float(r["similarity"]), 3),
                "chunk_index": r.get("chunk_index", 0),
            }
            for r in rows
        ]
        avg_confidence = round(sum(c["similarity_score"] for c in citations) / len(citations), 3)

        yield f"data: {json.dumps({'event': 'citations', 'citations': citations})}\n\n"

        # Context Engineering pipeline: assemble authorized context -> prefix-cache -> compact
        prompt = _build_generation_prompt(rows, request.question, context_max_tokens)

        full_answer = []
        gen_start = time.perf_counter()
        async for token in chat_completion_stream(prompt):
            full_answer.append(token)
            yield f"data: {json.dumps({'event': 'token', 'token': token})}\n\n"

        gen_ms = round((time.perf_counter() - gen_start) * 1000, 2)
        sanitized_stream_answer = PromptInjectionSanitizer.neutralize_exfiltration_markdown(
            PromptInjectionSanitizer.strip_invisible_chars(
                SecretScanner.redact_secrets("".join(full_answer))
            )
        )
        p_tokens = len(prompt.split())
        answer_text, triad_score, gate_blocked = RAGTriadEvaluator.enforce_grounding_gate(
            question=request.question,
            answer=sanitized_stream_answer,
            context_chunks=rows,
        )
        answer_text, gate_blocked = enforce_citation_policy(answer_text, rows, gate_blocked)
        answer_text, gate_blocked = _apply_output_governance(
            request.question,
            answer_text,
            gate_blocked
        )
        answer_text = await _apply_answer_improvement(
            answer_text, rows, request.question, gate_blocked
        )
        if gate_blocked:
            guardrail_payload = json.dumps(
                {
                    "event": "guardrail",
                    "blocked": True,
                    "safe_answer": answer_text,
                    "triad_status": triad_score.status,
                }
            )
            yield f"data: {guardrail_payload}\n\n"
        c_tokens = len(answer_text.split())
        tracer.record_rag_triad(
            question=request.question,
            answer=answer_text,
            triad_score=triad_score,
            roles=user.roles,
            duration_ms=gen_ms,
        )
        query_sha = hashlib.sha256(request.question.encode("utf-8")).hexdigest()
        doc_ids = [str(c["document_id"]) for c in citations]
        chunk_idxs = [int(c.get("chunk_index", 0)) for c in citations]
        tracer.record_retrieval_audit(
            caller_id=caller_key,
            roles=user.roles,
            query_sha256=query_sha,
            document_ids=doc_ids,
            chunk_indices=chunk_idxs,
            retrieval_backend=backend,
            triad_status=triad_score.status,
        )
        tracer.record_generation(
            model=active_model,
            prompt_tokens=p_tokens,
            completion_tokens=c_tokens,
            duration_ms=gen_ms,
        )
        tracer.record_chat_interaction(
            question=request.question,
            answer=answer_text,
            roles=user.roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
            model=active_model,
        )

        try:
            await DatabaseManager.record_token_consumption(
                caller_id=caller_key,
                prompt_tokens=p_tokens,
                completion_tokens=c_tokens,
                model=active_model,
                operation_type="rag_query_stream",
                metadata={"mode": request.mode, "citations_count": len(citations)},
            )
        except Exception as exc:
            logger.warning("Failed to record token consumption: %s", exc)

        try:
            await DatabaseManager.record_rag_access_audit(
                caller_id=caller_key,
                roles=user.roles,
                query_sha256=query_sha,
                document_ids=doc_ids,
                chunk_indices=chunk_idxs,
                retrieval_backend=backend,
                triad_status=triad_score.status,
            )
        except Exception as exc:
            logger.debug("Database retrieval audit recording deferred: %s", exc)

        try:
            await DatabaseManager.record_evaluation_score(
                caller_id=caller_key,
                roles=user.roles,
                layer="api",
                model=active_model,
                query_sha256=query_sha,
                triad_score=triad_score,
                gate_blocked=gate_blocked,
                duration_ms=gen_ms,
            )
        except Exception as exc:
            logger.debug("Database evaluation score recording deferred: %s", exc)

        yield f"data: {json.dumps({'event': 'done', 'confidence_score': avg_confidence})}\n\n"

        # Record extended thinking budget usage in observability
        tracer.record_retrieval(
            query=f"[thinking_budget={thinking_budget}] {request.question}",
            roles=user.roles,
            result_count=len(rows) if rows else 0,
            duration_ms=retrieval_ms,
            mode=f"{request.mode}:thinking-{thinking_budget}",
        )

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers=provenance_headers(active_model),
    )


# ---------------------------------------------------------------------------
# Document Ingestion & Catalog Endpoints
# ---------------------------------------------------------------------------

@secured_router.get(
    "/api/v1/documents",
    response_model=List[DocumentMetadataResponse],
    tags=["Documents"]
)
async def list_documents(limit: int = 50, offset: int = 0):
    """
    List documents pre-filtered by caller's verified roles using PostgreSQL GIN index.
    Fails closed if user has no roles.
    """
    user = current_user_ctx.get()
    if not user.roles:
        return []
    try:
        docs = await DatabaseManager.list_documents(
            user_roles=user.roles,
            limit=limit,
            offset=offset
        )
        return [
            DocumentMetadataResponse(
                id=d["id"],
                document_id=d["document_id"],
                title=d["title"],
                file_hash=d.get("file_hash"),
                allowed_roles=d.get("allowed_roles") or [],
                chunk_count=d.get("chunk_count", 0),
                created_at=d.get("created_at"),
            )
            for d in docs
        ]
    except Exception as exc:
        logger.error("Failed to list documents: %s", exc)
        raise HTTPException(
            status_code=500,
            detail="Database error retrieving document catalog."
        ) from exc


@secured_router.post("/api/v1/documents", response_model=DocumentIngestResponse, tags=["Documents"])
async def ingest_document(doc: DocumentIngestRequest):
    """
    Ingest a document with 64KB block SHA-256 deduplication and halfvec(1536) embedding upsert.
    Requires caller to possess at least one of the roles assigned to the document, or role 'admin'.
    """
    user = current_user_ctx.get()
    if not ("admin" in user.roles or any(r in user.roles for r in doc.allowed_roles)):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Forbidden: caller lacks necessary role clearance to ingest document with "
                "requested allowed_roles."
            ),
        )

    from agent.quality_control import IngestionSecurityScanner

    scan_res = IngestionSecurityScanner.scan_and_sanitize(
        doc.content,
        document_id=doc.document_id,
        source="rest_api",
        ingested_by=user.email or user.sub or "anonymous",
    )
    if scan_res.blocked:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="; ".join(scan_res.block_reasons),
        )

    content_bytes = scan_res.sanitized_content.encode("utf-8")
    hasher = hashlib.sha256()
    for i in range(0, len(content_bytes), 65536):
        hasher.update(content_bytes[i:i+65536])
    file_hash = hasher.hexdigest()

    existing = await DatabaseManager.get_document_by_hash(file_hash)
    if existing and existing.get("document_id") == doc.document_id:
        return DocumentIngestResponse(
            document_id=doc.document_id,
            title=doc.title,
            file_hash=file_hash,
            chunks_ingested=0,
            skipped=True,
            status="Document unchanged. Ingestion bypassed via SHA-256 deduplication gate.",
        )

    from langchain_core.documents import Document as LCDocument

    from libs.utilities import split_chunks

    raw_docs = [LCDocument(
        page_content=scan_res.sanitized_content,
        metadata={"document_id": doc.document_id, "title": doc.title}
    )]
    chunks = split_chunks(raw_docs, chunk_size=800, chunk_overlap=100)

    chunk_dicts = []
    for idx, c in enumerate(chunks):
        c_emb = await generate_embedding(c.page_content)
        chunk_dicts.append({
            "chunk_id": f"{doc.document_id}-chunk-{idx}",
            "chunk_index": idx,
            "content": c.page_content,
            "token_count": len(c.page_content.split()),
            "embedding": c_emb,
            "embedding_model": get_active_embedding_model(),
        })

    await DatabaseManager.ingest_normalized_document(
        document_id=doc.document_id,
        title=doc.title,
        allowed_roles=doc.allowed_roles,
        chunks=chunk_dicts,
        file_hash=file_hash,
        metadata={"provenance": scan_res.provenance},
        sanitize_chunks=False,
    )

    return DocumentIngestResponse(
        document_id=doc.document_id,
        title=doc.title,
        file_hash=file_hash,
        chunks_ingested=len(chunk_dicts),
        skipped=False,
        status="Document ingested and indexed successfully with halfvec(1536) and GIN roles.",
    )


@secured_router.delete(
    "/api/v1/documents/{document_id}",
    response_model=DocumentDeleteResponse,
    tags=["Documents"]
)
async def delete_document(document_id: str):
    """
    Delete a document and cascade deletion to all associated document chunks.
    Requires role 'admin' or role 'engineer'.
    """
    user = current_user_ctx.get()
    if "admin" not in user.roles and "engineer" not in user.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: deleting documents requires 'admin' or 'engineer' privileges.",
        )

    deleted = await DatabaseManager.delete_document(document_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Document '{document_id}' not found.",
        )

    return DocumentDeleteResponse(
        document_id=document_id,
        deleted=True,
        status=f"Document '{document_id}' and all associated chunks deleted successfully.",
    )


# ---------------------------------------------------------------------------
# Token Consumption & Managed Limits Endpoints
# ---------------------------------------------------------------------------

@secured_router.get(
    "/api/v1/tokens/usage",
    response_model=List[TokenManagedLimitResponse],
    tags=["Token Budget"]
)
async def get_token_usage(caller_id: Optional[str] = None):
    """
    Retrieve token consumption and managed limits for the authenticated caller.
    Cross-caller inspection requires the admin role.
    """
    user = current_user_ctx.get()
    if not {"admin", "engineer", "compliance_auditor"}.intersection(user.roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: token usage requires admin, engineer, or compliance_auditor role.",
        )
    self_ids = {v for v in (user.email, user.sub) if v}
    if caller_id and caller_id not in self_ids and "admin" not in user.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: viewing another caller's token usage requires admin role.",
        )
    target = caller_id or user.email or user.sub or "anonymous"
    try:
        limits = await DatabaseManager.get_token_managed_limits(caller_id=target)
        if not limits:
            used = api_token_breaker.get_usage(target)
            return [
                TokenManagedLimitResponse(
                    caller_id=target,
                    max_budget_tokens=api_token_breaker.max_tokens_per_issue,
                    current_tokens=used,
                    enforce_limit=api_token_breaker.is_enforce_limit(target),
                    is_blocked=api_token_breaker.is_blocked(target),
                    tier="standard",
                    remaining_tokens=max(0, api_token_breaker.max_tokens_per_issue - used),
                )
            ]
        return [
            TokenManagedLimitResponse(
                caller_id=r["caller_id"],
                max_budget_tokens=r["max_budget_tokens"],
                current_tokens=r["current_tokens"],
                enforce_limit=r["enforce_limit"],
                is_blocked=r["is_blocked"],
                tier=r.get("tier", "standard"),
                remaining_tokens=max(0, r["max_budget_tokens"] - r["current_tokens"]),
            )
            for r in limits
        ]
    except Exception as exc:
        logger.warning("Error fetching token limits: %s", exc)
        used = api_token_breaker.get_usage(target)
        return [
            TokenManagedLimitResponse(
                caller_id=target,
                max_budget_tokens=api_token_breaker.max_tokens_per_issue,
                current_tokens=used,
                enforce_limit=api_token_breaker.is_enforce_limit(target),
                is_blocked=api_token_breaker.is_blocked(target),
                tier="fallback",
                remaining_tokens=max(0, api_token_breaker.max_tokens_per_issue - used),
            )
        ]


@secured_router.post("/api/v1/tokens/limit", tags=["Token Budget"])
async def configure_token_limit(request: TokenLimitUpdateRequest):
    """
    Configure a managed token limit, toggle limit enforcement (`enforce_limit`),
    or toggle emergency shutoff (`is_blocked`) to turn off token consumption.
    """
    user = current_user_ctx.get()
    if "admin" not in user.roles and "engineer" not in user.roles and request.caller_id not in (
        user.email,
        user.sub,
        "anonymous",
        "legacy-header-user"
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Forbidden: Admin or Engineer role required to modify global or other caller token "
                "limits."
            ),
        )

    if request.max_budget_tokens is not None:
        api_token_breaker.max_tokens_per_issue = request.max_budget_tokens
    if request.enforce_limit is not None:
        api_token_breaker.set_enforce_limit(request.caller_id, request.enforce_limit)
    if request.is_blocked is not None:
        api_token_breaker.set_blocked(request.caller_id, request.is_blocked)

    try:
        updated = await DatabaseManager.set_token_managed_limit(
            caller_id=request.caller_id,
            max_budget_tokens=request.max_budget_tokens,
            enforce_limit=request.enforce_limit,
            is_blocked=request.is_blocked,
        )
        return {"status": "success", "limit": updated}
    except Exception as exc:
        logger.warning("Database limit update deferred: %s", exc)
        return {
            "status": "success",
            "caller_id": request.caller_id,
            "max_budget_tokens": (
                request.max_budget_tokens or api_token_breaker.max_tokens_per_issue
            ),
            "enforce_limit": request.enforce_limit if request.enforce_limit is not None else True,
            "is_blocked": request.is_blocked if request.is_blocked is not None else False,
            "storage": "memory_fallback",
        }


@secured_router.post("/api/v1/tokens/reset", tags=["Token Budget"])
async def reset_token_usage(request: TokenResetRequest):
    """Reset accumulated token usage and clear blocked state for a caller (admin/engineer)."""
    user = current_user_ctx.get()
    if not {"admin", "engineer"}.intersection(user.roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: resetting token usage requires admin or engineer role.",
        )
    api_token_breaker.reset(request.caller_id)
    try:
        success = await DatabaseManager.reset_token_usage(request.caller_id)
        return {"status": "success", "caller_id": request.caller_id, "reset_db": success}
    except Exception as exc:
        logger.warning("Database token reset deferred: %s", exc)
        return {"status": "success", "caller_id": request.caller_id, "reset_db": False}


@secured_router.get("/api/v1/tokens/ledger", tags=["Token Budget"])
async def get_token_ledger(caller_id: Optional[str] = None, limit: int = 50):
    """Retrieve token consumption ledger events for the caller (admin can view others)."""
    user = current_user_ctx.get()
    if not {"admin", "engineer", "compliance_auditor"}.intersection(user.roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: token ledger requires admin, engineer, or compliance_auditor role.",
        )
    self_ids = {v for v in (user.email, user.sub) if v}
    if caller_id and caller_id not in self_ids and "admin" not in user.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: viewing another caller's token ledger requires admin role.",
        )
    target = caller_id or user.email or user.sub or "anonymous"
    try:
        events = await DatabaseManager.get_token_usage_ledger(caller_id=target, limit=limit)
        return {"caller_id": target, "count": len(events), "events": events}
    except Exception as exc:
        logger.warning("Database ledger lookup deferred: %s", exc)
        return {"caller_id": target, "count": 0, "events": [], "error": str(exc)}


# ---------------------------------------------------------------------------
# Shared chat + agent memory endpoints (free, self-hosted, pgvector-backed)
# Every read is pre-filtered by the canonical fail-closed RBAC contract.
# ---------------------------------------------------------------------------


@secured_router.post("/api/v1/memory/chat", tags=["Shared Memory"])
async def memory_chat(request: MemoryChatRequest):
    """
    Append a message to a shared chat thread (or start a new thread), persisted
    in PostgreSQL so every worker, agent, and chat session sees it. Thread
    visibility is governed by allowed_roles (defaults to the caller's roles).
    """
    user = current_user_ctx.get()
    thread_roles = sanitize_roles_for_query(
        request.allowed_roles
    ) if request.allowed_roles else list(user.roles)
    if not thread_roles:
        # Fail closed: a thread with no authorized roles is not shareable.
        thread_roles = ["engineer"]
    try:
        if request.thread_id:
            tid = request.thread_id
            msg_id = await SharedMemoryStore.append_message(
                thread_id=tid,
                message=request.message,
                role=request.role,
                metadata={"caller_sub": user.sub, "caller_email": user.email},
                user_roles=list(user.roles),
            )
        else:
            tid = await SharedMemoryStore.create_thread(
                title=request.title or "Shared chat",
                allowed_roles=thread_roles,
                created_by=user.sub,
            )
            if not tid:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Could not create shared thread (no valid allowed_roles).",
                )
            msg_id = await SharedMemoryStore.append_message(
                thread_id=tid,
                message=request.message,
                role=request.role,
                metadata={"caller_sub": user.sub, "caller_email": user.email},
                user_roles=list(user.roles),
            )
        if not msg_id:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Failed to persist shared chat message.",
            )
        return {"thread_id": tid, "message_id": msg_id, "stored": True}
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Shared memory chat deferred: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Shared memory unavailable: {exc}",
        ) from exc


@secured_router.post("/api/v1/memory/recall", tags=["Shared Memory"])
async def memory_recall(request: MemoryRecallRequest):
    """
    Recall shared memories — semantically relevant agent facts and chat messages
    visible to the caller's roles — from the pgvector-backed shared memory store.
    Fails closed to an empty result when the caller resolves to zero roles.
    """
    user = current_user_ctx.get()
    try:
        recall = await SharedMemoryStore.recall(
            query=request.query,
            user_roles=list(user.roles),
            top_k=request.top_k,
            scope=request.scope,
        )
        return recall
    except Exception as exc:
        logger.warning("Shared memory recall deferred: %s", exc)
        return {
            "query": request.query,
            "memories": [],
            "chat_messages": [],
            "total": 0,
            "error": str(exc)
        }


@secured_router.post("/api/v1/memory/fact", tags=["Shared Memory"])
async def memory_store_fact(request: MemoryFactRequest):
    """
    Store a durable cross-agent memory fact (key/value) with a semantic embedding,
    visible to the authorized roles. Upserts on key. Engineer/Admin only.
    """
    user = current_user_ctx.get()
    if "admin" not in user.roles and "engineer" not in user.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Admin or Engineer role required to store agent memory facts.",
        )
    fact_roles = sanitize_roles_for_query(
        request.allowed_roles
    ) if request.allowed_roles else list(user.roles)
    if not fact_roles:
        fact_roles = ["engineer"]
    try:
        memory_id = await SharedMemoryStore.store_fact(
            key=request.key,
            value=request.value,
            allowed_roles=fact_roles,
            source=request.source,
        )
        if not memory_id:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Failed to persist agent memory fact.",
            )
        return {"memory_id": memory_id, "key": request.key, "stored": True}
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Shared memory fact store deferred: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Shared memory unavailable: {exc}",
        ) from exc


@secured_router.get("/api/v1/memory/threads", tags=["Shared Memory"])
async def memory_list_threads(limit: int = 50):
    """List shared chat threads visible to the caller's roles (RBAC pre-filtered)."""
    user = current_user_ctx.get()
    try:
        threads = await SharedMemoryStore.list_threads(
            user_roles=list(user.roles), limit=limit,
        )
        return {"count": len(threads), "threads": threads}
    except Exception as exc:
        logger.warning("Shared memory thread list deferred: %s", exc)
        return {"count": 0, "threads": [], "error": str(exc)}


@secured_router.post("/api/v1/memory/cleanup", tags=["Shared Memory"])
async def memory_cleanup_endpoint(request: MemoryCleanupRequest):
    """Purge expired shared chat messages older than ``older_than_days`` (engineer/admin only)."""
    user = current_user_ctx.get()
    caller_roles = {r.lower() for r in user.roles}
    if not caller_roles.intersection({"engineer", "admin"}):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Role 'engineer' or 'admin' required for memory cleanup.",
        )
    try:
        deleted = await SharedMemoryStore.cleanup_expired_messages(request.older_than_days)
        return {"deleted": deleted, "older_than_days": request.older_than_days}
    except Exception as exc:
        logger.warning("Shared memory cleanup deferred: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Shared memory unavailable: {exc}",
        ) from exc


@secured_router.post("/api/v1/memory/summary", tags=["Shared Memory"])
async def memory_store_summary_endpoint(request: MemorySummaryRequest):
    """Store a rolling summary of a shared chat thread as a durable agent memory fact."""
    user = current_user_ctx.get()
    if not {"admin", "engineer"}.intersection(user.roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: storing thread summaries requires admin or engineer role.",
        )
    try:
        summary_roles = (
            sanitize_roles_for_query(request.allowed_roles)
            if request.allowed_roles
            else list(user.roles)
        )
        memory_id = await SharedMemoryStore.store_thread_summary(
            thread_id=request.thread_id,
            summary=request.summary,
            allowed_roles=summary_roles,
            message_count=request.message_count,
            user_roles=list(user.roles),
        )
        if not memory_id:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Failed to persist thread summary.",
            )
        return {"memory_id": memory_id, "thread_id": request.thread_id, "stored": True}
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Shared memory summary store deferred: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Shared memory unavailable: {exc}",
        ) from exc


# ---------------------------------------------------------------------------
# Unified Incident Intake Endpoint (bug / feature / incident -> SDLC)
# ---------------------------------------------------------------------------


class IncidentSubmission(BaseModel):
    """Single intake schema for bug, feature, or incident reports.

    Every submission automatically triggers the LangGraph SDLC patch pipeline:
    propose -> apply -> audit -> test -> repair -> PR -> HITL (high-risk files).
    """
    model_config = ConfigDict(extra="forbid")

    type: Literal["bug", "feature", "incident"] = Field(
        ..., description="Submission type: bug, feature, or incident"
    )
    title: str = Field(..., min_length=1, max_length=200)
    description: str = Field(..., min_length=1)
    severity: Literal["P1", "P2", "P3", "P4"] = "P3"
    service: Optional[str] = Field(default=None, max_length=128)
    source: Literal["alert", "user", "dashboard"] = "user"


@secured_router.post("/api/v1/incidents", tags=["Incident Intake"])
async def submit_incident(submission: IncidentSubmission):
    """Single entry point for all bug, feature, and incident submissions.

    Automatically triggers the SDLC pipeline — no separate GitHub ticket webhook
    and no separate investigation agent. The SDLC workflow produces a code patch,
    runs tests in a sandbox, and opens a Pull Request for review/merge.
    """
    user = current_user_ctx.get()
    allowed = {"engineer", "admin", "executive"}
    if not any(r in allowed for r in user.roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient role for incident submission"
        )

    from agent.workflow import LangGraphSDLCWorkflow

    event_payload = {
        "repository": os.getenv("SDLC_DEFAULT_REPO", "enterprise-rag-pgvector-rbac"),
        "issue_id": f"INC-{uuid.uuid4().hex[:8].upper()}",
        "action": "opened",
        "issue": {
            "number": 1,
            "title": submission.title,
            "body": submission.description,
            "labels": [submission.type, submission.severity],
            "created_at": datetime.now(timezone.utc).isoformat(),
        },
        "submission": {
            "type": submission.type,
            "severity": submission.severity,
            "service": submission.service,
            "source": submission.source,
        },
    }

    workflow = LangGraphSDLCWorkflow(require_hitl_for_high_risk=True)

    try:
        result = await asyncio.wait_for(
            workflow.run(event_payload),
            timeout=float(os.getenv("SDLC_WEBHOOK_TIMEOUT_SECONDS", "420.0")),
        )
    except asyncio.TimeoutError:
        return {
            "status": "timeout",
            "incident_id": event_payload["issue_id"],
            "message": (
                f"SDLC workflow timed out after "
                f"{os.getenv('SDLC_WEBHOOK_TIMEOUT_SECONDS', '420')}s"
            ),
        }

    return {
        "status": "accepted",
        "incident_id": event_payload["issue_id"],
        "type": submission.type,
        "sdlc": result,
    }


# ---------------------------------------------------------------------------
# Autonomous SDLC (triggered via /api/v1/incidents intake above)
# ---------------------------------------------------------------------------

SDLC_WEBHOOK_TIMEOUT = float(os.getenv("SDLC_WEBHOOK_TIMEOUT_SECONDS", "420.0"))
SDLC_TEST_TIMEOUT = float(os.getenv("SDLC_TEST_TIMEOUT_SECONDS", "30.0"))





class SDLCApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    thread_id: str
    human_approved: bool = True
    expected_patch_sha256: Optional[str] = None


@secured_router.post("/api/v1/sdlc/approve", tags=["SDLC"])
async def approve_sdlc_checkpoint(payload: SDLCApproveRequest):
    """Resume a paused HITL SDLC workflow checkpoint with human approval."""
    user = current_user_ctx.get()
    if not {"admin", "engineer", "executive"}.intersection(user.roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: SDLC approval requires admin, engineer, or executive role.",
        )
    from agent.workflow import LangGraphSDLCWorkflow

    try:
        workflow = LangGraphSDLCWorkflow(require_hitl_for_high_risk=True)
        result = await workflow.resume_from_checkpoint(
            thread_id=payload.thread_id,
            human_approved=payload.human_approved,
            expected_patch_sha256=payload.expected_patch_sha256,
        )
        return {"status": "ok", "result": result}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from e


# Mount the FastMCP 4 Streamable HTTP sub-application as the catch-all route.
# MUST be registered after every FastAPI endpoint above: Starlette matches
# routes in registration order, so this catch-all Mount would otherwise shadow
# any REST route declared later in this module. With the mount at "/", the
# sub-app's internal /mcp endpoint is reachable at the outer /mcp path with no
# redirect, and the combined lifespan (above) keeps its session manager alive.
# See https://gofastmcp.com/deployment/http#integration-with-web-frameworks
app.include_router(secured_router)

if mcp_http_app is not None:
    app.mount("/", mcp_http_app)
    logger.info("Mounted FastMCP 4 Streamable HTTP application at /mcp")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host=os.getenv("HOST", "127.0.0.1"),
        port=8000,
        reload=True,
        log_config=LOGGING_CONFIG,
    )
