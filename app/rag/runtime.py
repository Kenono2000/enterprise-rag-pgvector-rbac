"""
app/rag/runtime.py
------------------
Process-wide API guardrail instances shared by every mounted RAG router so
rate-limit and token-budget state cannot diverge between routers.
"""

from __future__ import annotations

import os

from agent.guardrails import SlidingWindowRateLimiter, TokenCircuitBreaker

api_rate_limiter = SlidingWindowRateLimiter(
    max_requests=int(os.getenv("API_RATE_LIMIT_MAX_REQUESTS", "60")),
    window_seconds=float(os.getenv("API_RATE_LIMIT_WINDOW_SECONDS", "60")),
)
api_token_breaker = TokenCircuitBreaker(
    max_tokens_per_request=int(os.getenv("API_MAX_TOKENS_PER_REQUEST", "8000")),
    max_tokens_per_issue=int(os.getenv("API_MAX_TOKENS_PER_ISSUE", "50000")),
)
