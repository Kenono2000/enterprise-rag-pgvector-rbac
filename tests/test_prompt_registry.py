"""
tests/test_prompt_registry.py
-----------------------------
Tests for Prompt-as-code registry with canary rollout (§D-4 / Batch 4 #18).

Covers:
* Prompt registration and retrieval
* Version pinning by SHA-256 digest
* Canary rollout with deterministic routing
* Promotion to production
* Stats reporting
"""

from __future__ import annotations

import hashlib

from app.rag.prompt_registry import PromptRegistry

# ---------------------------------------------------------------------------
# Registration and retrieval
# ---------------------------------------------------------------------------


def test_register_and_get():
    """Register a prompt and retrieve it."""
    registry = PromptRegistry()
    pv = registry.register(
        name="system_prompt",
        content="You are a helpful assistant.",
        version="v1",
        is_production=True,
    )
    assert pv.version == "v1"
    assert pv.content == "You are a helpful assistant."
    assert pv.is_production is True
    assert pv.digest == hashlib.sha256(
        "You are a helpful assistant.".encode("utf-8")
    ).hexdigest()


def test_get_production():
    """Get production prompt."""
    registry = PromptRegistry()
    registry.register(
        name="sys_prompt",
        content="v1 content",
        version="v1",
        is_production=True,
    )
    registry.register(
        name="sys_prompt",
        content="v2 content",
        version="v2",
        is_production=False,
    )
    sel = registry.get_prompt("sys_prompt")
    assert sel is not None
    assert sel.version == "v1"
    assert sel.content == "v1 content"
    assert sel.is_canary is False


def test_get_unknown_name():
    """Get prompt for unknown name returns None."""
    registry = PromptRegistry()
    assert registry.get_prompt("nonexistent") is None


# ---------------------------------------------------------------------------
# Canary rollout
# ---------------------------------------------------------------------------


def test_canary_routing():
    """Canary routing sends matching request IDs to canary version."""
    registry = PromptRegistry()
    registry.register(
        name="sys_prompt",
        content="prod content",
        version="v1",
        is_production=True,
    )
    registry.register(
        name="sys_prompt",
        content="canary content",
        version="v2",
        is_production=False,
        canary_percentage=0.5,
    )

    # Multiple requests with different IDs
    canary_count = 0
    prod_count = 0
    for i in range(100):
        sel = registry.get_prompt("sys_prompt", request_id=f"req-{i}")
        if sel.is_canary:
            canary_count += 1
            assert sel.content == "canary content"
        else:
            prod_count += 1
            assert sel.content == "prod content"

    # Roughly 50% should go to canary (with some variance)
    assert 30 <= canary_count <= 70
    assert canary_count + prod_count == 100


def test_canary_zero_percent():
    """Zero percent canary never routes to canary."""
    registry = PromptRegistry()
    registry.register(
        name="sys_prompt",
        content="prod content",
        version="v1",
        is_production=True,
    )
    registry.register(
        name="sys_prompt",
        content="canary content",
        version="v2",
        is_production=False,
        canary_percentage=0.0,
    )

    for i in range(50):
        sel = registry.get_prompt("sys_prompt", request_id=f"req-{i}")
        assert sel.is_canary is False
        assert sel.content == "prod content"


def test_canary_hundred_percent():
    """100% canary always routes to canary."""
    registry = PromptRegistry()
    registry.register(
        name="sys_prompt",
        content="prod content",
        version="v1",
        is_production=True,
    )
    registry.register(
        name="sys_prompt",
        content="canary content",
        version="v2",
        is_production=False,
        canary_percentage=1.0,
    )

    for i in range(50):
        sel = registry.get_prompt("sys_prompt", request_id=f"req-{i}")
        assert sel.is_canary is True
        assert sel.content == "canary content"


# ---------------------------------------------------------------------------
# Promotion
# ---------------------------------------------------------------------------


def test_promote_canary_to_production():
    """Promote canary version to production."""
    registry = PromptRegistry()
    registry.register(
        name="sys_prompt",
        content="prod v1",
        version="v1",
        is_production=True,
    )
    registry.register(
        name="sys_prompt",
        content="canary v2",
        version="v2",
        is_production=False,
        canary_percentage=0.5,
    )

    # Promote v2 to production
    result = registry.promote("sys_prompt", "v2")
    assert result is True

    # Verify v2 is now production
    for i in range(50):
        sel = registry.get_prompt("sys_prompt", request_id=f"req-{i}")
        assert sel.version == "v2"
        assert sel.content == "canary v2"
        assert sel.is_canary is False


def test_promote_unknown_version():
    """Promoting unknown version returns False."""
    registry = PromptRegistry()
    result = registry.promote("sys_prompt", "nonexistent")
    assert result is False


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------


def test_stats():
    """Stats reflect registered prompts and versions."""
    registry = PromptRegistry()
    registry.register(
        name="prompt_a",
        content="content a",
        version="v1",
        is_production=True,
    )
    registry.register(
        name="prompt_b",
        content="content b",
        version="v1",
        is_production=True,
    )
    stats = registry.stats
    assert stats["prompt_names"] == 2
    assert stats["total_versions"] == 2
    assert stats["production_count"] == 2

