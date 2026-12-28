"""
agent/parser.py
---------------
GitHub webhook payload parsing and HMAC-SHA256 signature verification.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Optional

from pydantic import BaseModel


class SDLCEvent(BaseModel):
    source: str
    event_type: str
    issue_id: str
    title: str
    description: str
    repository: str


def parse_github_webhook(payload: dict) -> SDLCEvent:
    """Transform GitHub webhook JSON payload to internal SDLCEvent.

    ``payload["repository"]`` may be either the raw ``full_name`` string
    (as submitted via /api/v1/incidents) or a GitHub webhook dict containing
    a ``full_name`` key.
    """
    action = payload.get("action", "opened")
    repository = payload["repository"]
    if not isinstance(repository, str):
        repository = repository["full_name"]
    return SDLCEvent(
        source="github",
        event_type=f"issue_{action}",
        issue_id=str(payload["issue"]["number"]),
        title=payload["issue"]["title"],
        description=payload["issue"]["body"] or "",
        repository=repository,
    )


def verify_github_signature(
    body: bytes,
    signature: Optional[str],
    secret: Optional[str],
) -> bool:
    """Verify GitHub webhook X-Hub-Signature-256 header using HMAC-SHA256.

    Fail-closed: a missing or empty configured secret rejects the payload.
    An unverified webhook must never pass silently just because the server
    was never given a secret (the previous fail-open behaviour would have
    accepted any payload on a misconfigured deployment).
    """
    if not secret:
        return False
    if not signature or not signature.startswith("sha256="):
        return False
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature[7:], digest)
