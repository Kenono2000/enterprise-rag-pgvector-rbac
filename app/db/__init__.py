"""
app/db package
Consolidates DatabaseManager, connection pooling, and LLM services.
"""

from app.db.adapters import (
    AzureSearchAdapter,
    DatabricksSearchAdapter,
    GCPSearchAdapter,
    PgvectorSearchAdapter,
    get_vector_search_adapter,
)
from app.db.azure_search import azure_hybrid_search, get_search_client
from app.db.databricks_search import (
    databricks_hybrid_search,
    get_databricks_vector_client,
)
from app.db.gcp_search import gcp_hybrid_search, get_gcp_vector_client
from app.db.llm import (
    chat_completion,
    chat_completion_stream,
    chat_completion_stream_sync,
    generate_embedding,
    get_active_chat_model,
    get_active_embedding_model,
)
from app.db.manager import DatabaseManager, get_db_url
from app.db.protocols import VectorSearchProvider

__all__ = [
    "DatabaseManager",
    "get_db_url",
    "get_active_chat_model",
    "get_active_embedding_model",
    "generate_embedding",
    "chat_completion",
    "chat_completion_stream",
    "chat_completion_stream_sync",
    "azure_hybrid_search",
    "get_search_client",
    "gcp_hybrid_search",
    "get_gcp_vector_client",
    "databricks_hybrid_search",
    "get_databricks_vector_client",
    "VectorSearchProvider",
    "PgvectorSearchAdapter",
    "AzureSearchAdapter",
    "GCPSearchAdapter",
    "DatabricksSearchAdapter",
    "get_vector_search_adapter",
]

