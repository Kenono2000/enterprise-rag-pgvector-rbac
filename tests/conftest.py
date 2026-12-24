"""Hermetic offline test configuration for enterprise-rag-pgvector-rbac."""

import os

# Override .env production/live-service settings before app modules run
# load_dotenv(..., override=False), keeping unit tests offline and hermetic.
os.environ["ENVIRONMENT"] = "development"
os.environ["DATABASE_URL"] = ""
os.environ["OTEL_ENABLED"] = "false"
os.environ["RETRIEVAL_BACKEND"] = "pgvector"
os.environ.setdefault("REQUIRE_GOOGLE_AUTH", "true")
os.environ.setdefault("SKIP_STARTUP_SCAN", "true")
