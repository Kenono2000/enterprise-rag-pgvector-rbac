"""Reusable Pydantic V2 models enforcing extra="forbid".

Operationalizes EU CRA "secure by default" and ISO/IEC 42001 input validation:
unknown fields are rejected at model validation time, preventing mass-assignment
and unexpected tool/input fields across any downstream REST or MCP service.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class SecureBaseModel(BaseModel):
    """Base model that forbids extra fields (EU CRA / ISO 42001 input control)."""

    model_config = ConfigDict(extra="forbid")


class SearchRequest(SecureBaseModel):
    """Validated request for vector search with bounded, known fields only."""

    query_text: str = Field(min_length=1, max_length=2000)
    query_vector: List[float] = Field(min_length=1)
    user_roles: List[str] = Field(default_factory=list)
    limit: int = Field(default=3, ge=1, le=100)


class SearchResponse(SecureBaseModel):
    """Validated search response with audit metadata."""

    results: List[Dict[str, Any]]
    roles_evaluated: List[str] = Field(default_factory=list)
    short_circuited: bool = False


class UserClaims(SecureBaseModel):
    """JWT user claims model with strict field rejection."""

    sub: str
    roles: List[str] = Field(default_factory=list)
    aud: Optional[str] = None
