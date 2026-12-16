"""
app/auth/dependencies.py
------------------------
Centralized, reusable FastAPI authentication dependencies and request-scoped
identity ContextVar shared across app/main.py and app/api/ routers.
"""

from __future__ import annotations

import logging
import os
from contextvars import ContextVar
from typing import Callable, List, Optional

from fastapi import Depends, HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict

from app.auth.jwks import verify_google_token
from app.auth.role_mapper import extract_roles

logger = logging.getLogger(__name__)

bearer_scheme = HTTPBearer(auto_error=False)
current_user_ctx: ContextVar[Optional["UserIdentity"]] = ContextVar(
    "current_user_ctx", default=None
)


class UserIdentity(BaseModel):
    """Strictly validated caller identity extracted from a verified JWT payload."""

    model_config = ConfigDict(extra="forbid")

    sub: str
    email: Optional[str] = None
    roles: List[str]


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),  # noqa: B008
) -> UserIdentity:
    """Resolve caller identity and application roles via Google OAuth Bearer token."""
    require_google = os.getenv("REQUIRE_GOOGLE_AUTH", "false").lower() == "true"

    if credentials and credentials.credentials:
        try:
            payload = verify_google_token(credentials.credentials)
        except Exception as exc:
            logger.warning("Token verification failed: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid or expired Google ID token: {exc}",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        identity = UserIdentity(
            sub=payload["sub"],
            email=payload.get("email"),
            roles=extract_roles(payload),
        )
        current_user_ctx.set(identity)
        return identity

    if require_google:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header with a Google ID token is required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    identity = UserIdentity(sub="anonymous", roles=[])
    current_user_ctx.set(identity)
    return identity


async def require_auth(
    user: UserIdentity = Depends(get_current_user),  # noqa: B008
) -> UserIdentity:
    """
    Router-level auth dependency.

    Delegates to ``get_current_user`` (preserving FastAPI ``dependency_overrides``
    in tests) and populates ``current_user_ctx`` for downstream handlers.
    """
    current_user_ctx.set(user)
    return user


def require_roles(*allowed_roles: str) -> Callable[..., UserIdentity]:
    """Reusable FastAPI dependency factory for router- or route-level RBAC."""

    async def _guard(
        user: UserIdentity = Depends(get_current_user),  # noqa: B008
    ) -> UserIdentity:
        if allowed_roles and not set(user.roles).intersection(allowed_roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires one of: {', '.join(allowed_roles)}",
            )
        current_user_ctx.set(user)
        return user

    return _guard
