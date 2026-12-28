"""
app/rag/prompt_registry.py
--------------------------
Prompt-as-code registry with canary rollout (§D-4 / Batch 4 #18).

Manages prompt templates as versioned, code-like artifacts that can be
rolled out via canary deployments. Each prompt version is pinned by SHA-256
digest, and rollouts can target a percentage of traffic (canary) before
full promotion.

Design
------
* ``PromptRegistry`` stores prompt templates keyed by name + version.
* Each version has a SHA-256 digest of its content for integrity.
* Canary rollout: a percentage of traffic (0.0-1.0) is routed to the
  candidate version; the rest stays on the current production version.
* ``get_prompt()`` returns the appropriate version for a given request
  based on a deterministic hash of the request ID.
* ``promote()`` promotes a canary version to full production (100%).
* All operations are deterministic — same request ID always routes to
  the same version.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass(frozen=True)
class PromptVersion:
    """A versioned prompt template."""

    name: str
    version: str
    content: str
    digest: str  # SHA-256 of content
    is_production: bool = False
    canary_percentage: float = 0.0  # 0.0-1.0


@dataclass(frozen=True)
class PromptSelection:
    """Result of prompt selection."""

    name: str
    version: str
    content: str
    digest: str
    is_canary: bool


class PromptRegistry:
    """
    Prompt-as-code registry with canary rollout.

    Manages prompt templates as versioned, code-like artifacts.
    Each version is pinned by SHA-256 digest. Canary rollouts route a
    configurable percentage of traffic to candidate versions.
    """

    def __init__(self) -> None:
        # name -> {version_str: PromptVersion}
        self._versions: Dict[str, Dict[str, PromptVersion]] = {}
        # name -> production version string
        self._production: Dict[str, str] = {}

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register(
        self,
        name: str,
        content: str,
        version: Optional[str] = None,
        is_production: bool = False,
        canary_percentage: float = 0.0,
    ) -> PromptVersion:
        """Register a prompt version.

        Parameters
        ----------
        name:
            Prompt name (e.g., "system_prompt", "rag_summary").
        content:
            Prompt template content.
        version:
            Version string. If None, a digest-based version is generated.
        is_production:
            Whether this version should be the production version.
        canary_percentage:
            Percentage of traffic (0.0-1.0) to route to this version
            during canary rollout.

        Returns
        -------
        The registered PromptVersion.
        """
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        if version is None:
            version = digest[:12]

        versions = self._versions.setdefault(name, {})
        pv = PromptVersion(
            name=name,
            version=version,
            content=content,
            digest=digest,
            is_production=is_production,
            canary_percentage=canary_percentage,
        )
        versions[version] = pv

        if is_production:
            self._production[name] = version
            # Clear canary on other versions
            for v in versions.values():
                if v.version != version:
                    v = PromptVersion(
                        name=v.name,
                        version=v.version,
                        content=v.content,
                        digest=v.digest,
                        is_production=False,
                        canary_percentage=0.0,
                    )
                    versions[v.version] = v

        return pv

    # ------------------------------------------------------------------
    # Selection
    # ------------------------------------------------------------------

    def get_prompt(
        self,
        name: str,
        request_id: Optional[str] = None,
    ) -> Optional[PromptSelection]:
        """Get the appropriate prompt version for a request.

        Parameters
        ----------
        name:
            Prompt name.
        request_id:
            Request identifier used for deterministic canary routing.
            If None, the production version is always returned.

        Returns
        -------
        PromptSelection or None if no version is registered.
        """
        versions = self._versions.get(name)
        if not versions:
            return None

        prod_version = self._production.get(name)
        if prod_version is None:
            # No production version; return the first available
            prod_version = next(iter(versions))

        # If no request_id or no canary versions, return production
        if request_id is None:
            pv = versions[prod_version]
            return PromptSelection(
                name=name,
                version=pv.version,
                content=pv.content,
                digest=pv.digest,
                is_canary=False,
            )

        # Deterministic routing based on request_id hash
        request_hash = hashlib.sha256(
            f"{name}:{request_id}".encode("utf-8")
        ).hexdigest()
        request_value = int(request_hash, 16) / (16 ** len(request_hash))

        for pv in versions.values():
            if pv.is_production:
                continue
            if pv.canary_percentage > 0 and request_value < pv.canary_percentage:
                return PromptSelection(
                    name=name,
                    version=pv.version,
                    content=pv.content,
                    digest=pv.digest,
                    is_canary=True,
                )

        pv = versions[prod_version]
        return PromptSelection(
            name=name,
            version=pv.version,
            content=pv.content,
            digest=pv.digest,
            is_canary=False,
        )

    # ------------------------------------------------------------------
    # Promotion
    # ------------------------------------------------------------------

    def promote(self, name: str, version: str) -> bool:
        """Promote a version to production (100% traffic).

        Returns True if the promotion succeeded, False if the version
        doesn't exist.
        """
        versions = self._versions.get(name)
        if versions is None or version not in versions:
            return False

        # Clear canary on all versions
        for v in versions.values():
            if v.version != version:
                v = PromptVersion(
                    name=v.name,
                    version=v.version,
                    content=v.content,
                    digest=v.digest,
                    is_production=False,
                    canary_percentage=0.0,
                )
                versions[v.version] = v

        # Promote the target
        pv = versions[version]
        pv = PromptVersion(
            name=pv.name,
            version=pv.version,
            content=pv.content,
            digest=pv.digest,
            is_production=True,
            canary_percentage=0.0,
        )
        versions[version] = pv
        self._production[name] = version
        return True

    def canary(self, name: str, version: str, percentage: float) -> bool:
        """Set a version as canary with the given traffic percentage.

        Returns True if successful, False if version doesn't exist.
        """
        versions = self._versions.get(name)
        if versions is None or version not in versions:
            return False
        if not 0.0 <= percentage <= 1.0:
            return False

        pv = versions[version]
        pv = PromptVersion(
            name=pv.name,
            version=pv.version,
            content=pv.content,
            digest=pv.digest,
            is_production=False,
            canary_percentage=percentage,
        )
        versions[version] = pv
        return True

    # ------------------------------------------------------------------
    # Observability
    # ------------------------------------------------------------------

    def list_versions(self, name: str) -> List[PromptVersion]:
        """List all versions for a prompt name."""
        return list(self._versions.get(name, {}).values())

    def get_production(self, name: str) -> Optional[PromptVersion]:
        """Get the production version for a prompt name."""
        versions = self._versions.get(name)
        if versions is None:
            return None
        prod = self._production.get(name)
        if prod is None:
            return None
        return versions.get(prod)

    @property
    def stats(self) -> Dict[str, int]:
        return {
            "prompt_names": len(self._versions),
            "total_versions": sum(len(v) for v in self._versions.values()),
            "production_count": len(self._production),
        }


__all__ = [
    "PromptRegistry",
    "PromptSelection",
    "PromptVersion",
]
