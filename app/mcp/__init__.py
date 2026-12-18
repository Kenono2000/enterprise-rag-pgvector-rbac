"""
app/mcp package
---------------
FastMCP gateway for Zero-Trust SDLC context retrieval, patch submission,
and operational budget policies.
"""

from app.mcp.gateway import (
    _resolve_tool_roles,
    get_budget_policy,
    mcp,
    propose_patch,
    run_server,
    search_sdlc_context,
)

__all__ = [
    "mcp",
    "run_server",
    "_resolve_tool_roles",
    "search_sdlc_context",
    "propose_patch",
    "get_budget_policy",
]

