"""
app/rag/runtime.py
------------------
Process-wide API guardrail instances shared by every mounted RAG router so
rate-limit and token-budget state cannot diverge between routers.
"""

from __future__ import annotations

import os

from agent.guardrails import SlidingWindowRateLimiter, TokenCircuitBreaker


def _env_positive_int(name: str, default: int) -> int:
    raw_value = os.getenv(name, str(default))
    try:
        value = int(raw_value)
    except (TypeError, ValueError):
        print(f"Warning: invalid {name}={raw_value!r}; using default {default}")
        return default
    if value <= 0:
        print(f"Warning: non-positive {name}={raw_value!r}; using default {default}")
        return default
    return value


def _env_positive_float(name: str, default: float) -> float:
    raw_value = os.getenv(name, str(default))
    try:
        value = float(raw_value)
    except (TypeError, ValueError):
        print(f"Warning: invalid {name}={raw_value!r}; using default {default}")
        return default
    if value <= 0:
        print(f"Warning: non-positive {name}={raw_value!r}; using default {default}")
        return default
    return value


api_rate_limiter = SlidingWindowRateLimiter(
    max_requests=_env_positive_int("API_RATE_LIMIT_MAX_REQUESTS", 60),
    window_seconds=_env_positive_float("API_RATE_LIMIT_WINDOW_SECONDS", 60.0),
)
api_token_breaker = TokenCircuitBreaker(
    max_tokens_per_request=_env_positive_int("API_MAX_TOKENS_PER_REQUEST", 8000),
    max_tokens_per_issue=_env_positive_int("API_MAX_TOKENS_PER_ISSUE", 50000),
)


api_rate_limiter = SlidingWindowRateLimiter(
    max_requests=_env_positive_int("API_RATE_LIMIT_MAX_REQUESTS", 60),
    window_seconds=_env_positive_float("API_RATE_LIMIT_WINDOW_SECONDS", 60.0),
)
api_token_breaker = TokenCircuitBreaker(
    max_tokens_per_request=_env_positive_int("API_MAX_TOKENS_PER_REQUEST", 8000),
    max_tokens_per_issue=_env_positive_int("API_MAX_TOKENS_PER_ISSUE", 50000),
)
