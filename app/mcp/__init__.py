"""
app/mcp package
---------------
FastMCP gateway for Zero-Trust SDLC context retrieval
and operational budget policies.
"""

from app.mcp.gateway import (
    _resolve_tool_roles,
    get_budget_policy,
    mcp,
    run_server,
    search_sdlc_context,
)

__all__ = [
    "mcp",
    "run_server",
    "_resolve_tool_roles",
    "search_sdlc_context",
    "get_budget_policy",
]

