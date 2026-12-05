"""
app/config.py
-------------
Backward-compatibility shim.

The canonical configuration lives in ``app.core.config``. This module re-exports
everything so existing imports of ``from app.config import ...`` continue to work.
"""

from app.core.config import (  # noqa: F401
    MAX_RAG_QUERY_LENGTH,
    Settings,
    get_db_pool_config,
    settings,
)

__all__ = ["MAX_RAG_QUERY_LENGTH", "Settings", "get_db_pool_config", "settings"]
