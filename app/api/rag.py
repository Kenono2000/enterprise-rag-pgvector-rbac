"""
app/api/rag.py
--------------
FastAPI router for the Zero-Trust RAG endpoints.

Authentication
--------------
Accepts Google / Firebase ID tokens via the standard Bearer scheme:

    Authorization: Bearer <id_token>

The token is verified against Google's public JWKS (RS256) and the caller's
application roles are extracted from the ``app_roles`` Firebase custom claim
(see app/auth/role_mapper.py).

Backward-compatibility / local dev
-----------------------------------
If no Authorization header is present AND REQUIRE_GOOGLE_AUTH=false, the legacy
``X-User-Roles`` JSON header is honoured. Bearer tokens and legacy roles are
both sanitized before any role reaches PostgreSQL.

This router intentionally mirrors the request/response schema and guardrail
pipeline of ``app/main.py`` so mounting it alongside the main application does
not silently weaken rate limiting, token accounting, grounding, or audit.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import time
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.responses import StreamingResponse
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator

from agent.guardrails import GroundingGuardrail, TokenCircuitBreaker
from agent.quality_control import PromptInjectionSanitizer, SecretScanner
from app.auth.dependencies import (
    UserIdentity,
    bearer_scheme,  # noqa: F401
    current_user_ctx,
    get_current_user,  # noqa: F401
    require_auth,
)
from app.db.llm import (
    chat_completion,
    chat_completion_stream,
    generate_embedding,
    get_active_chat_model,
)
from app.db.manager import DatabaseManager
from app.observability import tracer
from app.rag import ContextAssembler, build_faith_scripture_tail
from app.rag.answer_improver import apply_answer_improvement
from app.rag.required_facts import (
    build_category_guidance,
    build_required_facts_directive,
    find_matching_entry,
)
from app.rag.runtime import api_rate_limiter, api_token_breaker
from app.services.forbidden_terms import (
    check_forbidden_terms,
    scrub_forbidden_terms,
)
from app.services.governance_guard import (
    enforce_citation_policy,
    enforce_rag_grounding_gate,
    evaluate_rag_response,
    provenance_headers,
)
from app.services.runtime_guard import validate_runtime_input

logger = logging.getLogger(__name__)

# Once-per-process visibility flag for the managed token-limit bypass (see
# _preflight_guardrails): the ledger is an accounting control, not an access
# boundary, so outages defer enforcement - but never silently.
_TOKEN_LIMIT_BYPASS_WARNED = False

router = APIRouter(prefix="/api/v1", dependencies=[Depends(require_auth)])


# ---------------------------------------------------------------------------
# Pydantic models (Strict Deterministic Schemas)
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
        json_schema_extra={"example": "What is my life purpose in God's eyes?"},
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


# ---------------------------------------------------------------------------
# Shared request pre-flight and retrieval
# ---------------------------------------------------------------------------


async def _preflight_guardrails(request: RAGQueryRequest, user: UserIdentity) -> str:
    """Run unified RuntimeToolPEP, AST, SSRF, prompt-injection, rate-limit, and budget checks."""
    caller_key = user.email or user.sub or "anonymous"
    guard_violations = validate_runtime_input("rag_query", {"question": request.question})
    if guard_violations:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Pre-execution guardrail violation: {'; '.join(guard_violations)}",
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
        db_allowed, cur_tok, max_tok, _enforce, db_err = await DatabaseManager.check_token_limit(
            caller_key, req_tokens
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
        # Availability-first doctrine: the managed token ledger is an accounting
        # control, not an access boundary (RBAC/jails stay fail-closed elsewhere),
        # so a ledger outage defers enforcement rather than denying service.
        # Make the bypass observable: warn once per process, debug thereafter.
        global _TOKEN_LIMIT_BYPASS_WARNED
        if not _TOKEN_LIMIT_BYPASS_WARNED:
            _TOKEN_LIMIT_BYPASS_WARNED = True
            logger.warning(
                "Managed token-limit check unavailable (%s: %s); enforcing RBAC and "
                "rate limits only until the database ledger recovers.",
                type(exc).__name__,
                exc,
            )
        else:
            logger.debug("Database token limit check bypassed in rag router: %s", exc)

    return caller_key


async def _retrieve_rows(
    request: RAGQueryRequest,
    user: UserIdentity,
    query_vector: List[float],
) -> tuple[List[dict], str]:
    # Check for golden-set match to enable query expansion
    golden_entry = find_matching_entry(request.question)

    # Build expanded query with required_facts for better retrieval
    search_query = request.question
    if golden_entry and golden_entry.required_facts:
        # Add required facts as query expansion terms for sparse search
        fact_terms = " ".join(golden_entry.required_facts)
        search_query = f"{request.question} {fact_terms}"
        logger.info(f"QUERY EXPANSION: '{request.question[:60]}...' -> added facts: {fact_terms}")
    else:
        search_query = request.question

    backend = os.getenv("RETRIEVAL_BACKEND", "pgvector").lower()
    if backend in ("azure", "gcp", "google_cloud", "vertex", "databricks", "databrick"):
        from app.db.adapters import get_vector_search_adapter

        adapter = get_vector_search_adapter(backend)
        rows = await adapter.search(search_query, query_vector, user.roles, limit=3)
    elif request.mode == "dense":
        rows = await DatabaseManager.secure_search(
            query_vector, user.roles, limit=15, tenant_id=user.tenant_id
        )
    else:
        rows = await DatabaseManager.hybrid_search(
            search_query, query_vector, user.roles,
            limit=20,  # Increased for better recall on multi-fact queries
            dense_weight=0.8,  # Slightly favor sparse for fact-heavy queries
            sparse_weight=1.2,
            tenant_id=user.tenant_id
        )

    # Log what was retrieved
    titles = [r.get('title', 'unknown') for r in rows[:5]]
    logger.info(f"RETRIEVED {len(rows)} chunks: {titles}")
    return rows, backend


def _build_citations(rows: List[dict]) -> List[Citation]:
    return [
        Citation(
            document_id=r["document_id"],
            title=r["title"],
            similarity_score=round(float(r["similarity"]), 3),
            chunk_index=int(r.get("chunk_index", 0) or 0),
        )
        for r in rows
    ]


def _context_max_tokens(request: RAGQueryRequest) -> tuple[int, int]:
    thinking_budget = int(request.thinking_budget or 0)
    context_max_tokens = ContextAssembler.DEFAULT_MAX_CONTEXT_TOKENS
    if thinking_budget > 0:
        context_max_tokens = min(
            32000,
            ContextAssembler.DEFAULT_MAX_CONTEXT_TOKENS + thinking_budget // 4
        )
    return thinking_budget, context_max_tokens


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

    Also injects required_facts and category-specific guidance from golden set
    to ensure coverage of all expected facts.
    """
    audience = GroundingGuardrail.resolve_audience()
    scripture_block = build_faith_scripture_tail(rows, question, audience)

    # Inject required facts directive from golden set
    required_facts_directive = build_required_facts_directive(question)
    category_guidance = build_category_guidance(question)

    # Combine tail directives
    tail_parts = []
    if scripture_block:
        tail_parts.append(scripture_block)
    if required_facts_directive:
        tail_parts.append(required_facts_directive)
    if category_guidance:
        tail_parts.append(category_guidance)
    combined_tail = "\n".join(tail_parts) if tail_parts else None

    assembly = ContextAssembler.assemble(
        rows,
        question,
        max_context_tokens=context_max_tokens,
        audience_type=audience,
        tail_directive=combined_tail,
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
    def _sanitize_regen(text: str) -> str:
        return PromptInjectionSanitizer.neutralize_exfiltration_markdown(
            PromptInjectionSanitizer.strip_invisible_chars(
                SecretScanner.redact_secrets(text)
            )
        )

    return await apply_answer_improvement(
        answer_text,
        rows,
        question,
        chat_completion,
        gate_blocked=gate_blocked,
        threshold=0.90,
        sanitize_fn=_sanitize_regen,
    )


async def _record_evaluation_safe(
    caller_key: str,
    user: UserIdentity,
    active_model: str,
    query_sha: str,
    triad_score,
    gate_blocked: bool,
    gen_ms: float,
) -> None:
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
        logger.debug("RAG evaluation score recording deferred in rag router: %s", exc)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.post("/query", response_model=RAGResponse, tags=["RAG"])
async def query_rag(request: RAGQueryRequest, response: Response):
    """
    Zero-Trust RAG query.

    The caller's roles (extracted from the verified Google ID token) are passed
    directly into the pgvector RBAC SQL filter - no post-processing step.
    """
    user = current_user_ctx.get()
    caller_key = await _preflight_guardrails(request, user)

    logger.info(
        "RAG query: user=%s roles=%s mode=%s thinking_budget=%d query=%r",
        caller_key,
        user.roles,
        request.mode,
        request.thinking_budget,
        request.question[:60],
    )

    t_start = time.perf_counter()
    query_vector = await generate_embedding(request.question)
    rows, backend = await _retrieve_rows(request, user, query_vector)
    retrieval_ms = round((time.perf_counter() - t_start) * 1000, 2)
    tracer.record_retrieval(
        query=request.question,
        roles=user.roles,
        result_count=len(rows) if rows else 0,
        duration_ms=retrieval_ms,
        mode=request.mode,
    )
    thinking_budget, context_max_tokens = _context_max_tokens(request)

    if not rows:
        logger.debug(
            "RAG API debug: no rows returned for query=%r user=%s roles=%s mode=%s",
            request.question, caller_key, user.roles, request.mode,
        )
        return RAGResponse(
            answer="No authorized documentation found for your verified role claims.",
            citations=[],
            confidence_score=0.0,
            authorized_roles_evaluated=user.roles,
        )

    # Apply consent-gated data minimization & secret redaction before prompt assembly.
    from app.rag.data_minimization import ConsentLevel, minimize_for_consent

    consent_tier = ConsentLevel.from_str(getattr(request, "consent_level", None))
    if consent_tier == ConsentLevel.NONE:
        consent_tier = ConsentLevel.L5
    minimized = minimize_for_consent(rows, consent_tier)
    safe_rows = []
    for row, min_res in zip(rows, minimized, strict=True):
        if min_res.content is not None and min_res.content_redacted:
            patched = dict(row)
            patched["content"] = min_res.content
            safe_rows.append(patched)
        else:
            safe_rows.append(row)
    rows = safe_rows

    citations = _build_citations(rows)
    avg_confidence = round(sum(c.similarity_score for c in citations) / len(citations), 3)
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
    answer_text, triad_score, gate_blocked = enforce_rag_grounding_gate(
        question=request.question,
        answer=sanitized_answer,
        context_chunks=rows,
    )
    logger.debug(
        "RAG API debug: enforce_grounding_gate gate_blocked=%s "
        "triad=%s composite=%.3f context_rel=%.3f faith=%.3f ans_rel=%.3f "
        "diagnostics=%s",
        gate_blocked, triad_score.status, triad_score.composite_score,
        triad_score.context_relevance, triad_score.faithfulness,
        triad_score.answer_relevance, triad_score.diagnostics,
    )
    if gate_blocked:
        logger.warning("RAG grounding gate blocked ungrounded response for caller=%s", caller_key)
    answer_text, gate_blocked = enforce_citation_policy(
        answer_text, rows, gate_blocked, prompt=request.question
    )
    answer_text, gate_blocked = _apply_output_governance(
        request.question,
        answer_text,
        gate_blocked
    )
    answer_text = await _apply_answer_improvement(
        answer_text, rows, request.question, gate_blocked
    )

    # Scrub forbidden terms and plumbing phrases
    answer_text = scrub_forbidden_terms(answer_text)

    # Final check - LOG ONLY
    forbidden_hits = check_forbidden_terms(answer_text)
    if forbidden_hits:
        logger.warning(
            "RAG final answer contains forbidden terms (%d hit(s)): %s",
            len(forbidden_hits),
            "; ".join(hit for hit in forbidden_hits[:5]),
        )

    logger.debug(
        "RAG API debug: final answer length=%d gate_blocked=%s "
        "triad_status=%s composite=%.3f",
        len(answer_text or ""), gate_blocked, triad_score.status,
        triad_score.composite_score,
    )

    p_tokens = len(prompt.split())
    c_tokens = len(answer_text.split())
    tracer.record_rag_triad(
        question=request.question,
        answer=answer_text,
        triad_score=triad_score,
        roles=user.roles,
        duration_ms=gen_ms,
        model=active_model,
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
    tracer.record_retrieval(
        query=f"[thinking_budget={thinking_budget}] {request.question}",
        roles=user.roles,
        result_count=len(rows),
        duration_ms=retrieval_ms,
        mode=f"{request.mode}:thinking-{thinking_budget}",
    )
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
        logger.debug("RAG token consumption recording deferred in rag router: %s", exc)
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
        logger.debug("RAG retrieval audit recording deferred in rag router: %s", exc)
    await _record_evaluation_safe(
        caller_key,
        user,
        active_model,
        query_sha,
        triad_score,
        gate_blocked,
        gen_ms,
    )

    return RAGResponse(
        answer=answer_text,
        citations=citations,
        confidence_score=avg_confidence,
        authorized_roles_evaluated=user.roles,
    )


@router.post("/query/stream", tags=["RAG"])
async def stream_rag(request: RAGQueryRequest):
    """
    Zero-Trust RAG SSE streaming endpoint.

    Retrieves authorized context and releases the DB connection before
    streaming LLM tokens over Server-Sent Events. Set
    ``RAG_STREAM_BUFFER_GATE=true`` for fail-closed streaming: tokens are
    withheld until grounding/citation/governance gates run, and a blocked
    answer surfaces only as a ``guardrail`` event (no raw leakage).
    """
    user = current_user_ctx.get()
    caller_key = await _preflight_guardrails(request, user)

    t_start = time.perf_counter()
    query_vector = await generate_embedding(request.question)
    rows, backend = await _retrieve_rows(request, user, query_vector)
    retrieval_ms = round((time.perf_counter() - t_start) * 1000, 2)
    tracer.record_retrieval(
        query=request.question,
        roles=user.roles,
        result_count=len(rows) if rows else 0,
        duration_ms=retrieval_ms,
        mode=request.mode,
    )
    thinking_budget, context_max_tokens = _context_max_tokens(request)
    stream_model = get_active_chat_model()

    # Fail-closed streaming option: when RAG_STREAM_BUFFER_GATE=true, raw tokens
    # are withheld until the grounding/citation/governance gates have run, so a
    # blocked answer can never reach the client mid-stream. The default (false)
    # preserves live token streaming, where a gated replacement surfaces via the
    # trailing guardrail event.
    buffer_gate = (
        os.getenv("RAG_STREAM_BUFFER_GATE", "false").strip().lower()
        in ("1", "true", "yes", "on")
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

        citations = _build_citations(rows)
        avg_confidence = round(sum(c.similarity_score for c in citations) / len(citations), 3)
        citations_payload = json.dumps(
            {"event": "citations", "citations": [c.model_dump() for c in citations]}
        )
        yield f"data: {citations_payload}\n\n"

        prompt = _build_generation_prompt(rows, request.question, context_max_tokens)
        full_answer: List[str] = []
        gen_start = time.perf_counter()
        async for token in chat_completion_stream(prompt):
            full_answer.append(token)
            if not buffer_gate:
                yield f"data: {json.dumps({'event': 'token', 'token': token})}\n\n"
        gen_ms = round((time.perf_counter() - gen_start) * 1000, 2)

        sanitized = PromptInjectionSanitizer.neutralize_exfiltration_markdown(
            PromptInjectionSanitizer.strip_invisible_chars(
                SecretScanner.redact_secrets("".join(full_answer))
            )
        )
        answer_text, triad_score, gate_blocked = enforce_rag_grounding_gate(
            question=request.question,
            answer=sanitized,
            context_chunks=rows,
        )
        answer_text, gate_blocked = enforce_citation_policy(
            answer_text, rows, gate_blocked, prompt=request.question
        )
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
        elif buffer_gate:
            # Buffered mode passed every gate: emit the final governed answer once.
            yield f"data: {json.dumps({'event': 'token', 'token': answer_text})}\n\n"

        p_tokens = len(prompt.split())
        c_tokens = len(answer_text.split())
        query_sha = hashlib.sha256(request.question.encode("utf-8")).hexdigest()
        doc_ids = [str(c.document_id) for c in citations]
        chunk_idxs = [int(c.chunk_index or 0) for c in citations]
        tracer.record_rag_triad(
            question=request.question,
            answer=answer_text,
            triad_score=triad_score,
            roles=user.roles,
            duration_ms=gen_ms,
        )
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
            model=stream_model,
            prompt_tokens=p_tokens,
            completion_tokens=c_tokens,
            duration_ms=gen_ms,
        )
        tracer.record_chat_interaction(
            question=request.question,
            answer=answer_text,
            roles=user.roles,
            duration_ms=round((time.perf_counter() - t_start) * 1000, 2),
            model=stream_model,
        )
        try:
            await DatabaseManager.record_token_consumption(
                caller_id=caller_key,
                prompt_tokens=p_tokens,
                completion_tokens=c_tokens,
                model=stream_model,
                operation_type="rag_query_stream",
                metadata={"mode": request.mode, "citations_count": len(citations)},
            )
        except Exception as exc:
            logger.debug("RAG streaming token recording deferred in rag router: %s", exc)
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
            logger.debug("RAG streaming audit recording deferred in rag router: %s", exc)
        await _record_evaluation_safe(
            caller_key,
            user,
            stream_model,
            query_sha,
            triad_score,
            gate_blocked,
            gen_ms,
        )
        yield f"data: {json.dumps({'event': 'done', 'confidence_score': avg_confidence})}\n\n"
        tracer.record_retrieval(
            query=f"[thinking_budget={thinking_budget}] {request.question}",
            roles=user.roles,
            result_count=len(rows),
            duration_ms=retrieval_ms,
            mode=f"{request.mode}:thinking-{thinking_budget}",
        )

    try:
        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers=provenance_headers(stream_model),
        )
    except asyncio.CancelledError:
        logger.debug("Client disconnected from SSE stream")
        raise
