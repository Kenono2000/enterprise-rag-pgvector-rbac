"""
app/api/rag.py
--------------
FastAPI router for the Zero-Trust RAG endpoint.

Authentication
--------------
Accepts Google / Firebase ID tokens via the standard Bearer scheme:

    Authorization: Bearer <id_token>

The token is verified against Google's public JWKS (RS256) and the caller's
application roles are extracted from the ``app_roles`` Firebase custom claim
(see app/auth/role_mapper.py).

Backward-compatibility / local dev
-----------------------------------
If no Authorization header is present AND the request includes the legacy
``X-User-Roles`` header, the legacy header is honoured so that existing tests
and demo scripts continue to work.  This fallback is disabled in production
by setting the ``REQUIRE_GOOGLE_AUTH=true`` environment variable.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import time
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Security, status
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from app.auth.jwks import verify_google_token
from app.auth.role_mapper import extract_roles
from app.core.config import MAX_RAG_QUERY_LENGTH
from app.db.llm import chat_completion, chat_completion_stream, generate_embedding
from app.db.manager import DatabaseManager
from app.observability import tracer
from app.rag import ContextAssembler

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1")

# ---------------------------------------------------------------------------
# Security scheme
# ---------------------------------------------------------------------------

bearer_scheme = HTTPBearer(auto_error=False)


# ---------------------------------------------------------------------------
# Pydantic models (Strict Deterministic Schemas)
# ---------------------------------------------------------------------------


class Citation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document_id: str
    title: str
    similarity_score: float


class RAGQueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str = Field(
        ..., json_schema_extra={"example": "What is my life purpose in God's eyes?"}
    )
    search_mode: str = Field(default="hybrid", pattern="^(hybrid|vector)$")


class RAGResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    answer: str
    citations: List[Citation]
    confidence_score: float
    authorized_roles_evaluated: List[str]


class UserIdentity(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sub: str
    email: Optional[str] = None
    roles: List[str]


# ---------------------------------------------------------------------------
# Auth dependency
# ---------------------------------------------------------------------------


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> UserIdentity:
    """
    Resolve the caller's identity and application roles via Google OAuth Bearer token.
    """
    require_google = os.getenv("REQUIRE_GOOGLE_AUTH", "false").lower() == "true"

    # --- Path 1: Bearer token ---
    if credentials and credentials.credentials:
        try:
            payload = verify_google_token(credentials.credentials)
        except Exception as exc:
            logger.warning("Token verification failed: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired Google ID token",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        roles = extract_roles(payload)
        return UserIdentity(
            sub=payload["sub"],
            email=payload.get("email"),
            roles=roles,
        )

    # --- Path 2: No credentials ---
    if require_google:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header with a Google ID token is required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Permissive default for local dev (no REQUIRE_GOOGLE_AUTH, no headers)
    logger.debug("No auth credentials provided — using empty role list (local dev)")
    return UserIdentity(sub="anonymous", roles=[])


# ---------------------------------------------------------------------------
# Endpoint
# ---------------------------------------------------------------------------


async def _retrieve_and_build_prompt(
    request: RAGQueryRequest,
    user: UserIdentity,
):
    """Validate input, enforce token limits, retrieve authorized chunks, and build a fenced prompt."""
    caller_key = user.email or user.sub or "anonymous"
    from agent.guardrails import PolicyEngine
    from agent.quality_control import PromptInjectionSanitizer

    ast_violations = [
        v
        for v in PolicyEngine.verify_ast(request.question)
        if not v.startswith("Syntax error in code:")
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
    est_tokens = max(len(request.question.split()), (len(request.question) + 3) // 4)
    try:
        (
            allowed,
            cur_tok,
            max_tok,
            enforce,
            err_reason,
        ) = await DatabaseManager.check_token_limit(caller_key, est_tokens)
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=err_reason
                or f"Managed token limit exceeded ({cur_tok}/{max_tok}). Token consumption turned off.",
            )
    except HTTPException:
        raise
    except Exception as exc:
        logger.debug("Database token limit check bypassed in rag router: %s", exc)

    logger.info(
        "RAG query: sub=%s roles=%s mode=%s question=%r",
        user.sub,
        user.roles,
        request.search_mode,
        request.question[:80],
    )

    query_vector = await generate_embedding(request.question)
    if request.search_mode == "hybrid":
        rows = await DatabaseManager.hybrid_search(
            request.question, query_vector, user.roles
        )
    else:
        rows = await DatabaseManager.secure_search(query_vector, user.roles)

    if not rows:
        return None, [], 0.0, caller_key, []

    citations = [
        Citation(
            document_id=r["document_id"],
            title=r["title"],
            similarity_score=round(
                float(r.get("similarity", r.get("rrf_score", 0.0))), 3
            ),
        )
        for r in rows
    ]
    avg_confidence = round(
        sum(c.similarity_score for c in citations) / len(citations), 3
    )

    assembly = ContextAssembler.assemble(rows, request.question)
    return assembly.prompt, citations, avg_confidence, caller_key, rows


async def _record_tokens_safe(
    caller_key: str,
    prompt: str,
    answer_text: str,
    citations_count: int,
    operation_type: str,
    search_mode: str,
    model: Optional[str] = None,
) -> None:
    """Record token consumption without failing the response on DB errors."""
    try:
        from app.db.llm import get_active_chat_model

        resolved_model = model or get_active_chat_model()
        await DatabaseManager.record_token_consumption(
            caller_id=caller_key,
            prompt_tokens=len(prompt.split()),
            completion_tokens=len(answer_text.split()),
            model=resolved_model,
            operation_type=operation_type,
            metadata={"citations_count": citations_count, "search_mode": search_mode},
        )
    except Exception as exc:
        logger.debug(
            "Token consumption recording deferred in %s: %s", operation_type, exc
        )


def validate_query_length(query: str, max_length: int = MAX_RAG_QUERY_LENGTH) -> str:
    """
    Strip surrounding whitespace from a RAG query and enforce a length cap.

    Returns the trimmed query, or raises ``ValueError`` when the query is empty
    after trimming or exceeds ``max_length`` characters.
    """
    trimmed = query.strip()
    if not trimmed:
        raise ValueError("Query must not be empty.")
    if len(trimmed) > max_length:
        raise ValueError(
            f"Query exceeds maximum length of {max_length} characters "
            f"(got {len(trimmed)})."
        )
    return trimmed


@router.post("/query", response_model=RAGResponse)
def validate_query_length(query: str, max_length: int = 2000) -> str:
    query = query.strip()
    if not query or len(query) > max_length:
        raise ValueError("Query is empty or exceeds maximum length")
    return query

async def query_rag(
    request: RAGQueryRequest,
    user: UserIdentity = Depends(get_current_user),
):
    """
    Zero-Trust RAG query.

    The caller's roles (extracted from the verified Google ID token) are passed
    directly into the pgvector RBAC SQL filter — no post-processing step.
    """
    request.question = validate_query_length(request.question)
    (
        prompt,
        citations,
        avg_confidence,
        caller_key,
        rows,
    ) = await _retrieve_and_build_prompt(request, user)
    if prompt is None:
        return RAGResponse(
            answer="No authorized documentation found.",
            citations=[],
            confidence_score=0.0,
            authorized_roles_evaluated=user.roles,
        )

    from agent.quality_control import PromptInjectionSanitizer, SecretScanner
    from app.db.llm import get_active_chat_model
    from app.rag.evaluator import RAGTriadEvaluator

    active_model = get_active_chat_model()
    t_gen = time.perf_counter()
    raw_answer_text = await chat_completion(prompt)
    sanitized_answer = PromptInjectionSanitizer.neutralize_exfiltration_markdown(
        PromptInjectionSanitizer.strip_invisible_chars(
            SecretScanner.redact_secrets(raw_answer_text)
        )
    )
    gen_ms = round((time.perf_counter() - t_gen) * 1000, 2)
    answer_text, triad_score, gate_blocked = RAGTriadEvaluator.enforce_grounding_gate(
        question=request.question,
        answer=sanitized_answer,
        context_chunks=rows,
    )
    tracer.record_rag_triad(
        question=request.question,
        answer=answer_text,
        triad_score=triad_score,
        roles=user.roles,
        duration_ms=gen_ms,
        model=active_model,
    )
    tracer.record_retrieval_audit(
        caller_id=caller_key,
        roles=user.roles,
        query_sha256=hashlib.sha256(request.question.encode("utf-8")).hexdigest(),
        document_ids=[str(c.document_id) for c in citations],
        chunk_indices=[int(r.get("chunk_index", 0)) for r in rows],
        retrieval_backend=os.getenv("RETRIEVAL_BACKEND", "pgvector").lower(),
        triad_status="GATE_BLOCKED" if gate_blocked else triad_score.status,
    )
    await _record_tokens_safe(
        caller_key,
        prompt,
        answer_text,
        len(citations),
        "rag_query",
        request.search_mode,
        model=active_model,
    )

    return RAGResponse(
        answer=answer_text,
        citations=citations,
        confidence_score=avg_confidence,
        authorized_roles_evaluated=user.roles,
    )


@router.post("/query/stream")
async def stream_rag(
    request: RAGQueryRequest,
    user: UserIdentity = Depends(get_current_user),
):
    """
    Zero-Trust RAG SSE streaming endpoint.

    Retrieves authorized context and releases the DB connection before
    streaming LLM tokens over Server-Sent Events.
    """
    (
        prompt,
        citations,
        avg_confidence,
        caller_key,
        rows,
    ) = await _retrieve_and_build_prompt(request, user)

    async def event_generator():
        try:
            meta = {
                "citations": [c.model_dump() for c in citations],
                "confidence_score": avg_confidence,
                "authorized_roles_evaluated": user.roles,
            }
            yield f"event: metadata\ndata: {json.dumps(meta)}\n\n"
            if prompt is None:
                yield f"data: {json.dumps({'token': 'No authorized documentation found.'})}\n\n"
                yield "data: [DONE]\n\n"
                return

            from agent.quality_control import PromptInjectionSanitizer, SecretScanner
            from app.rag.evaluator import RAGTriadEvaluator

            chunks: List[str] = []
            async for token in chat_completion_stream(prompt):
                chunks.append(token)
                yield f"data: {json.dumps({'token': token})}\n\n"
            sanitized = PromptInjectionSanitizer.neutralize_exfiltration_markdown(
                PromptInjectionSanitizer.strip_invisible_chars(
                    SecretScanner.redact_secrets("".join(chunks))
                )
            )
            final_text, _triad, _blocked = RAGTriadEvaluator.enforce_grounding_gate(
                question=request.question,
                answer=sanitized,
                context_chunks=rows,
            )
            yield "data: [DONE]\n\n"
            await _record_tokens_safe(
                caller_key,
                prompt,
                final_text,
                len(citations),
                "rag_query_stream",
                request.search_mode,
            )
        except asyncio.CancelledError:
            logger.debug("Client disconnected from SSE stream")
            raise

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )
