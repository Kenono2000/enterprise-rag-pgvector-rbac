"""Reusable zero-trust RBAC access-control enforcement.

Vendored from https://github.com/Kenono2000/quality-gate
"""

from __future__ import annotations

import hashlib
import hmac
import threading
import time
from dataclasses import dataclass
from typing import Any, Iterable, List, Optional, Sequence

from pydantic import BaseModel, ConfigDict, Field, field_validator


@dataclass(frozen=True)
class AccessDecision:
    """Result of evaluating an access-control policy."""

    allowed: bool
    granted_roles: tuple[str, ...]
    missing_roles: tuple[str, ...]
    reason: str
    require_approval: bool = False
    args_sha256: str = ""
    required_approvers: int = 1
    impact_tier: str = "low"
    tainted: bool = False


@dataclass(frozen=True)
class AgentIdentity:
    (
        """Verifiable persistent non-human agent identity with declared authority bounds """
        """(IEEE-USA / NIST AASI)."""
    )

    agent_id: str
    version: str
    owner: str
    max_impact_tier: str = "medium"
    allowed_tools: tuple[str, ...] = ()


@dataclass(frozen=True)
class ApprovalToken:
    """Argument-bound, TTL-bounded, optionally HMAC-signed HITL approval token."""

    principal_id: str
    args_sha256: str
    approvers: tuple[str, ...]
    issued_at: float
    expires_at: float
    nonce: str = ""
    signature: str = ""


class RolePolicy:
    """Configurable role-based access control (RBAC) policy."""

    def __init__(
        self,
        known_roles: Optional[Iterable[str]] = None,
        deny_by_default: bool = True,
    ) -> None:
        self.known_roles: frozenset[str] = (
            frozenset(r.strip().lower() for r in known_roles if r and r.strip())
            if known_roles is not None
            else frozenset()
        )
        self.deny_by_default = deny_by_default

    def sanitize_roles(self, roles: Optional[Iterable[str]]) -> tuple[str, ...]:
        """Normalize and filter roles against `known_roles` when configured."""
        if not roles:
            return ()
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw in roles:
            role = (raw or "").strip().lower()
            if not role or role in seen:
                continue
            if self.known_roles and role not in self.known_roles:
                continue
            seen.add(role)
            cleaned.append(role)
        return tuple(cleaned)

    @staticmethod
    def hash_args(args_payload: str) -> str:
        """Compute deterministic SHA-256 digest for argument-bound HITL approval."""
        return hashlib.sha256(args_payload.encode("utf-8")).hexdigest()

    def evaluate(
        self,
        user_roles: Optional[Iterable[str]],
        required_roles: Sequence[str],
        require_all: bool = False,
        *,
        require_approval: bool = False,
        args_payload: Optional[str] = None,
        required_approvers: int = 1,
        impact_tier: str = "low",
        tainted: bool = False,
    ) -> AccessDecision:
        """Evaluate whether `user_roles` satisfies `required_roles`."""
        granted = self.sanitize_roles(user_roles)
        norm_tier = (impact_tier or "low").strip().lower() or "low"
        escalated_approval = bool(require_approval or tainted or norm_tier in ("high", "critical"))
        required = tuple(r.strip().lower() for r in required_roles if r and r.strip())

        if not required:
            if self.deny_by_default and not granted:
                return AccessDecision(
                    allowed=False,
                    granted_roles=granted,
                    missing_roles=(),
                    reason="Denied by default: no valid roles presented.",
                    impact_tier=norm_tier,
                    tainted=tainted,
                )
            args_digest = self.hash_args(args_payload) if args_payload is not None else ""
            if escalated_approval:
                return AccessDecision(
                    allowed=False,
                    granted_roles=granted,
                    missing_roles=(),
                    reason="Approval required due to impact tier or tainted provenance.",
                    require_approval=True,
                    args_sha256=args_digest,
                    required_approvers=max(1, required_approvers),
                    impact_tier=norm_tier,
                    tainted=tainted,
                )
            return AccessDecision(
                allowed=True,
                granted_roles=granted,
                missing_roles=(),
                reason="Allowed: no specific roles required.",
                args_sha256=args_digest,
                impact_tier=norm_tier,
                tainted=tainted,
            )

        granted_set = set(granted)
        missing = tuple(r for r in required if r not in granted_set)

        if require_all:
            allowed = len(missing) == 0
        else:
            allowed = any(r in granted_set for r in required)

        if allowed:
            args_digest = self.hash_args(args_payload) if args_payload is not None else ""
            if escalated_approval:
                return AccessDecision(
                    allowed=False,
                    granted_roles=granted,
                    missing_roles=missing if not require_all else (),
                    reason="Approval required before execution.",
                    require_approval=True,
                    args_sha256=args_digest,
                    required_approvers=max(1, required_approvers),
                    impact_tier=norm_tier,
                    tainted=tainted,
                )
            return AccessDecision(
                allowed=True,
                granted_roles=granted,
                missing_roles=missing if not require_all else (),
                reason="Access granted.",
                args_sha256=args_digest,
                impact_tier=norm_tier,
                tainted=tainted,
            )

        return AccessDecision(
            allowed=False,
            granted_roles=granted,
            missing_roles=missing,
            reason=f"Access denied: missing required role(s) {missing}.",
            impact_tier=norm_tier,
            tainted=tainted,
        )

    _NONCE_LOCK = threading.Lock()

    @classmethod
    def verify_approval(
        cls,
        token: Optional[ApprovalToken],
        *,
        expected_args_sha256: str,
        expected_principal_id: Optional[str] = None,
        required_approvers: int = 1,
        now: Optional[float] = None,
        signing_key: Optional[str] = None,
        consumed_nonces: Optional[set[str]] = None,
    ) -> tuple[bool, str]:
        (
            """Verify argument-bound HITL approval with fail-closed TTL, HMAC, principal, """
            """and nonce replay checks."""
        )
        if token is None:
            return False, "Missing HITL approval token."
        if not expected_args_sha256 or not token.args_sha256:
            return False, "Missing args_sha256 binding."
        if not hmac.compare_digest(token.args_sha256, expected_args_sha256):
            return False, "Approval args_sha256 mismatch."
        principal = (token.principal_id or "").strip()
        if not principal:
            return False, "Missing principal_id on HITL approval token."
        if expected_principal_id is not None and not hmac.compare_digest(
            principal.lower(), expected_principal_id.strip().lower()
        ):
            return False, "HITL approval token principal_id mismatch."
        current = time.time() if now is None else float(now)
        if token.issued_at <= 0 or token.expires_at <= token.issued_at:
            return False, "Invalid approval validity window."
        if current >= token.expires_at:
            return False, "HITL approval token expired."
        if signing_key is not None:
            if not token.signature:
                return False, "Missing HMAC signature on HITL approval token."
            expected_sig = hmac.new(
                signing_key.encode("utf-8"),
                cls._approval_signing_payload(token),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(token.signature, expected_sig):
                return False, "Invalid HITL approval HMAC signature."
        unique_approvers = {a.strip().lower() for a in token.approvers if a and a.strip()}
        if principal.lower() in unique_approvers:
            return False, "Self-approval is not permitted: principal_id cannot be an approver."
        if len(unique_approvers) < max(1, required_approvers):
            return (
                False,
                f"Insufficient approvers ({len(unique_approvers)} < {max(1, required_approvers)}).",
            )
        if consumed_nonces is not None:
            if not token.nonce or not token.nonce.strip():
                return False, "Missing single-use nonce on HITL approval token."
            with cls._NONCE_LOCK:
                if token.nonce in consumed_nonces:
                    return False, "HITL approval token nonce already consumed (replay blocked)."
                consumed_nonces.add(token.nonce)
        return True, "HITL approval verified."

    _TIER_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

    @classmethod
    def verify_agent_authority(
        cls,
        identity: Optional[AgentIdentity],
        *,
        tool_name: str,
        impact_tier: str = "low",
        allow_unrestricted_tools: bool = False,
    ) -> tuple[bool, str]:
        """Enforce persistent agent identity, version/owner lineage, and authority bounds."""
        if (
            identity is None
            or not identity.agent_id.strip()
            or not identity.owner.strip()
            or not identity.version.strip()
        ):
            return (
                False,
                "Missing verifiable persistent AgentIdentity (agent_id, version, owner required).",
            )
        if not identity.allowed_tools:
            if not allow_unrestricted_tools:
                return False, f"Agent '{identity.agent_id}' has empty allowed_tools (fail-closed)."
        elif "*" not in identity.allowed_tools and tool_name not in identity.allowed_tools:
            return False, f"Agent '{identity.agent_id}' is not authorized for tool '{tool_name}'."
        req_rank = cls._TIER_RANK.get((impact_tier or "low").strip().lower(), 99)
        max_rank = cls._TIER_RANK.get((identity.max_impact_tier or "low").strip().lower(), 0)
        if req_rank > max_rank:
            return False, (
                f"Agent '{identity.agent_id}' impact_tier '{impact_tier}' exceeds "
                f"max_impact_tier '{identity.max_impact_tier}'."
            )
        return True, "Agent authority verified."


def sanitize_roles_for_query(
    user_roles: Any,
    known_roles: Optional[Iterable[str]] = None,
) -> List[str]:
    """
    Fail-closed role sanitization for database/vector pre-filters.

    Keeps only non-empty identifier-shaped strings (or members of `known_roles`),
    rejecting SQL-injection payloads and non-string claims. Returns `[]` when
    nothing survives so callers treat empty results as fail-closed.
    """
    if not isinstance(user_roles, (list, tuple, set)):
        return []
    allowed = (
        frozenset(r.strip() for r in known_roles if isinstance(r, str) and r.strip())
        if known_roles is not None
        else frozenset()
    )
    cleaned: List[str] = []
    for raw in user_roles:
        if not isinstance(raw, str):
            continue
        role = raw.strip()
        if not role:
            continue
        if role in allowed or role.isidentifier():
            cleaned.append(role)
    return cleaned


class UserClaims(BaseModel):
    """
    Strictly validated user claims extracted from a verified OIDC/JWT payload.

    Uses `extra="forbid"` and strips/lowercases identity fields and roles so
    malformed or over-privileged claims fail closed before reaching RBAC paths.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    sub: str = Field(..., min_length=1, description="Subject identifier from JWT 'sub' claim")
    email: Optional[str] = Field(default=None, description="User email from JWT 'email' claim")
    roles: List[str] = Field(
        default_factory=list,
        description="Application roles extracted from token claims",
    )
    tenant_id: str = Field(
        default="default",
        min_length=1,
        max_length=128,
        description="Tenant identifier for multi-tenant isolation",
    )
    aud: Optional[str] = Field(default=None, description="Audience claim")
    iss: Optional[str] = Field(default=None, description="Issuer claim")

    @field_validator("roles", mode="before")
    @classmethod
    def normalize_roles(cls, v: Any) -> List[str]:
        """Normalize role strings: lowercase, strip, drop empties."""
        if v is None:
            return []
        if isinstance(v, str):
            items = [item.strip() for item in v.split(",")]
        elif isinstance(v, (list, tuple, set)):
            items = []
            for item in v:
                if not isinstance(item, str):
                    raise ValueError(f"Role entries must be strings, got {type(item).__name__}.")
                items.append(item.strip())
        else:
            return []
        return [item.lower() for item in items if item]

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: Optional[str]) -> Optional[str]:
        """Lowercase and strip email."""
        if v is None:
            return None
        return v.strip().lower()

    @field_validator("sub", "aud", "iss", "tenant_id")
    @classmethod
    def strip_identity_fields(cls, v: Optional[str]) -> Optional[str]:
        """Strip whitespace from identity fields."""
        if v is None:
            return None
        return v.strip()

    @field_validator("tenant_id", mode="before")
    @classmethod
    def normalize_tenant_id(cls, v: Any) -> str:
        """Normalize tenant_id to lowercase, defaulting empty/None to 'default'."""
        if v is None:
            return "default"
        cleaned = str(v).strip().lower()
        return cleaned or "default"


def claims_from_payload(payload: dict) -> UserClaims:
    """
    Build a validated `UserClaims` instance from a verified JWT payload dict.

    Raises `pydantic.ValidationError` if the payload fails strict validation.
    """
    raw_roles: Any = []
    for key in ("app_roles", "roles", "groups", "custom:roles", "custom_roles"):
        if key in payload and payload[key] is not None:
            raw_roles = payload[key]
            break
    return UserClaims(
        sub=payload.get("sub", ""),
        email=payload.get("email"),
        roles=raw_roles,
        tenant_id=payload.get("tenant_id")
        or payload.get("tid")
        or payload.get("org_id")
        or "default",
        aud=payload.get("aud"),
        iss=payload.get("iss"),
    )
