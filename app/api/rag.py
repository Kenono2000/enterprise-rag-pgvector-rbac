""""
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
import json
import logging
import os
from typing import List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Security, status
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from app.auth.jwks import verify_google_token
from app.auth.role_mapper import extract_roles, sanitize_roles_for_query
from app.db.llm import chat_completion, chat_completion_stream, generate_embedding
from app.db.manager import DatabaseManager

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

    question: str = Field(..., json_schema_extra={"example": "What is my life purpose in God's eyes?"})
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
    x_user_roles: Optional[str] = Header(default=None),
) -> UserIdentity:
    """
    Resolve the caller's identity and application roles.

    Verification priority:
    1. ``Authorization: Bearer <google_id_token>`` — verified via Google JWKS.
    2. ``X-User-Roles`` legacy header — only when REQUIRE_GOOGLE_AUTH is not "true".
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

    # --- Path 2: Legacy X-User-Roles header (dev / backward-compat) ---
    if not require_google and x_user_roles:
        try:
            raw_roles = json.loads(x_user_roles)
            if not isinstance(raw_roles, list):
                raise ValueError("X-User-Roles must be a JSON array")
            roles = sanitize_roles_for_query(raw_roles)
            logger.debug("Using legacy X-User-Roles header: %s", roles)
            return UserIdentity(sub="legacy-header-user", roles=roles)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid X-User-Roles header: {exc}",
            ) from exc

    # --- Path 3: No credentials ---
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

    ast_violations = [
        v for v in PolicyEngine.verify_ast(request.question)
        if not v.startswith("Syntax error in code:")
    ]
    if ast_violations:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"AST security violation: {'; '.join(ast_violations)}",
        )
    est_tokens = max(len(request.question.split()), (len(request.question) + 3) // 4)
    try:
        allowed, cur_tok, max_tok, enforce, err_reason = await DatabaseManager.check_token_limit(caller_key, est_tokens)
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=err_reason or f"Managed token limit exceeded ({cur_tok}/{max_tok}). Token consumption turned off.",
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
        rows = await DatabaseManager.hybrid_search(request.question, query_vector, user.roles)
    else:
        rows = await DatabaseManager.secure_search(query_vector, user.roles)

    if not rows:
        return None, [], 0.0, caller_key

    citations = [
        Citation(
            document_id=r["document_id"],
            title=r["title"],
            similarity_score=round(float(r.get("similarity", r.get("rrf_score", 0.0))), 3),
        )
        for r in rows
    ]
    avg_confidence = round(
        sum(c.similarity_score for c in citations) / len(citations), 3
    )

    from agent.quality_control import PromptInjectionSanitizer

    fenced_chunks = []
    for r in rows:
        raw_content = str(r.get("content") or "")
        if PromptInjectionSanitizer.detect(raw_content):
            logger.warning("Potential indirect prompt injection detected in RAG doc_id=%s", r.get("document_id"))
        cleaned_content = PromptInjectionSanitizer.neutralize_exfiltration_markdown(
            PromptInjectionSanitizer.strip_invisible_chars(raw_content)
        )
        fenced = PromptInjectionSanitizer.fence_untrusted_text(cleaned_content, source=f"rag_{r.get('document_id', 'doc')}")
        fenced_chunks.append(f"[{r['title']}]:\n{fenced}")
    context_chunks = "\n\n".join(fenced_chunks)

    prompt = f"Answer strictly using context:\n\n{context_chunks}\n\nQuestion: {request.question}"
    return prompt, citations, avg_confidence, caller_key


async def _record_tokens_safe(
    caller_key: str,
    prompt: str,
    answer_text: str,
    citations_count: int,
    operation_type: str,
    search_mode: str,
) -> None:
    """Record token consumption without failing the response on DB errors."""
    try:
        await DatabaseManager.record_token_consumption(
            caller_id=caller_key,
            prompt_tokens=len(prompt.split()),
            completion_tokens=len(answer_text.split()),
            model="gpt-4o-mini",
            operation_type=operation_type,
            metadata={"citations_count": citations_count, "search_mode": search_mode},
        )
    except Exception as exc:
        logger.debug("Token consumption recording deferred in %s: %s", operation_type, exc)


@router.post("/query", response_model=RAGResponse)
async def query_rag(
    request: RAGQueryRequest,
    user: UserIdentity = Depends(get_current_user),
):
    """
    Zero-Trust RAG query.

    The caller's roles (extracted from the verified Google ID token) are passed
    directly into the pgvector RBAC SQL filter — no post-processing step.
    """
    prompt, citations, avg_confidence, caller_key = await _retrieve_and_build_prompt(request, user)
    if prompt is None:
        return RAGResponse(
            answer="No authorized documentation found.",
            citations=[],
            confidence_score=0.0,
            authorized_roles_evaluated=user.roles,
        )

    from agent.quality_control import PromptInjectionSanitizer, SecretScanner

    raw_answer_text = await chat_completion(prompt)
    answer_text = PromptInjectionSanitizer.neutralize_exfiltration_markdown(
        SecretScanner.redact_secrets(raw_answer_text)
    )
    await _record_tokens_safe(
        caller_key, prompt, answer_text, len(citations), "rag_query", request.search_mode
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
    prompt, citations, avg_confidence, caller_key = await _retrieve_and_build_prompt(request, user)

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

            chunks: List[str] = []
            async for token in chat_completion_stream(prompt):
                chunks.append(token)
                yield f"data: {json.dumps({'token': token})}\n\n"
            yield "data: [DONE]\n\n"
            await _record_tokens_safe(
                caller_key,
                prompt,
                "".join(chunks),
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
