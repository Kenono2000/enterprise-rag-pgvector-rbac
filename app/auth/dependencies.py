from __future__ import annotations

import json
import logging
import os
from contextvars import ContextVar
from typing import Callable, List, Optional

from fastapi import Depends, Header, HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict

from app.auth.claims import claims_from_payload
from app.auth.jwks import verify_google_token
from app.auth.role_mapper import extract_roles, sanitize_roles_for_query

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
    tenant_id: str = "default"


def _parse_legacy_roles_header(raw: Optional[str]) -> List[str]:
    """Parse the development-only X-User-Roles JSON header and sanitize its roles."""
    if raw is None:
        return []
    raw = raw.strip()
    try:
        decoded = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed X-User-Roles header: expected a JSON array of roles.",
        ) from exc
    if not isinstance(decoded, list):
        return []
    return sanitize_roles_for_query(decoded)


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),  # noqa: B008
    x_user_roles: Optional[str] = Header(default=None, alias="X-User-Roles"),
    x_tenant_id: Optional[str] = Header(default=None, alias="X-Tenant-Id"),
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

        try:
            claims = claims_from_payload(payload)
        except Exception as exc:
            logger.warning("Verified token claims failed strict validation: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid Google ID token claims: {exc}",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        identity = UserIdentity(
            sub=claims.sub,
            email=claims.email,
            roles=extract_roles(payload),
            tenant_id=claims.tenant_id,
        )
        current_user_ctx.set(identity)
        return identity

    if require_google:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header with a Google ID token is required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Development-only legacy fallback: honour X-User-Roles when Google auth is
    # explicitly disabled. Never active when REQUIRE_GOOGLE_AUTH=true.
    dev_tenant = (x_tenant_id or "").strip().lower() or "default"
    legacy_roles = _parse_legacy_roles_header(x_user_roles)
    if legacy_roles:
        identity = UserIdentity(
            sub="legacy-header-user",
            roles=legacy_roles,
            tenant_id=dev_tenant,
        )
        current_user_ctx.set(identity)
        return identity

    identity = UserIdentity(sub="anonymous", roles=[], tenant_id=dev_tenant)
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
