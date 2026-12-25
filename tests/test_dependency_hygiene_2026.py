"""Dependency-hygiene gates for quality-gate pin consistency (Phase-1 remediation).

Every quality-gate consumption surface must resolve to ONE immutable ref,
bumped atomically:

* ``requirements.txt`` / ``requirements-gateway.txt`` (git dependency)
* ``.pre-commit-config.yaml`` (hook rev)
* ``.github/workflows/quality-gate.yml`` (reusable workflow ``uses:`` ref)
* ``quality_gate/_SYNC_STAMP.json`` (provenance record)

Operational artifacts added alongside the drift-remediation plan are also
guarded structurally: the boot-time provenance hook in ``app/main.py``, the
weekly staleness workflow, the Dependabot configuration, and the local
drift-measurement script.

The anti-shadowing assertion activates post-de-vendoring (Phase 3) by
exporting ``ENFORCE_NO_SHADOW=1`` in CI; until then the vendored copy is
intentionally active and the test skips with an explanatory reason.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

SURFACE_FILES = (
    "requirements.txt",
    "requirements-gateway.txt",
    ".pre-commit-config.yaml",
    ".github/workflows/quality-gate.yml",
)


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


def _pinned_refs() -> dict[str, str]:
    """Extract the quality-gate git/action rev from every pinned surface."""
    patterns = {
        "requirements.txt": r"quality-gate\.git@([0-9a-f]{7,40})",
        "requirements-gateway.txt": r"quality-gate\.git@([0-9a-f]{7,40})",
        ".pre-commit-config.yaml": r"rev:\s*([0-9a-f]{7,40})",
        ".github/workflows/quality-gate.yml": (
            r"reusable-quality-gate\.yml@([0-9a-f]{7,40})"
        ),
    }
    refs: dict[str, str] = {}
    for name, pattern in patterns.items():
        match = re.search(pattern, _read(name))
        assert match, f"{name}: no quality-gate SHA pin found"
        refs[name] = match.group(1)
    return refs


class TestPinConsistency:
    def test_all_surfaces_resolve_to_the_same_ref(self) -> None:
        refs = _pinned_refs()
        unique = set(refs.values())
        assert len(unique) == 1, f"pin mismatch across surfaces: {refs}"

    def test_pins_use_full_40_hex_sha(self) -> None:
        for name, ref in _pinned_refs().items():
            assert re.fullmatch(r"[0-9a-f]{40}", ref), f"{name}: partial ref {ref!r}"

    def test_no_floating_refs_on_pinned_surfaces(self) -> None:
        floating = re.compile(
            r"(?:quality-gate\.git|reusable-quality-gate\.yml)@(?:main|master|HEAD)\b"
        )
        offenders = {n: floating.findall(_read(n)) for n in SURFACE_FILES}
        offenders = {k: v for k, v in offenders.items() if v}
        assert not offenders, f"floating refs detected: {offenders}"

    def test_sync_stamp_mirrors_pin_scope_and_ref(self) -> None:
        stamp = json.loads(_read("quality_gate/_SYNC_STAMP.json"))
        expected = next(iter(set(_pinned_refs().values())))
        assert stamp["pinned_ref"] == expected
        assert sorted(stamp.get("pin_scope", [])) == sorted(SURFACE_FILES)


class TestOperationalArtifacts:
    def test_boot_provenance_hook_wired_into_lifespan(self) -> None:
        source = _read("app/main.py")
        assert "def _log_quality_gate_provenance()" in source
        # The helper must actually execute during startup, not merely exist.
        lifespan_block = source.split("async def lifespan", 1)[1][:2000]
        assert "_log_quality_gate_provenance()" in lifespan_block

    def test_weekly_staleness_workflow_present(self) -> None:
        text = _read(".github/workflows/quality-gate-staleness.yml")
        assert "cron:" in text
        assert "behind_by" in text
        assert "gh issue create" in text  # tracking-issue automation path

    def test_dependabot_covers_actions_ecosystem(self) -> None:
        text = _read(".github/dependabot.yml")
        assert 'package-ecosystem: "github-actions"' in text

    def test_drift_script_shape_guards(self) -> None:
        path = REPO_ROOT / "scripts" / "check_quality_gate_sync.py"
        assert path.is_file()
        text = path.read_text(encoding="utf-8")
        assert "--strict" in text
        assert "collect_findings" in text

    def test_requirements_header_declares_source_of_truth(self) -> None:
        """Guard the written dependency doctrine against silent removal."""
        text = _read("requirements.txt")
        assert "DEPENDENCY SOURCE OF TRUTH" in text[:2000]
        gw_head = _read("requirements-gateway.txt")[:400]
        assert "SOURCE OF TRUTH" in gw_head


@pytest.mark.skipif(
    os.getenv("ENFORCE_NO_SHADOW", "false").lower() not in {"1", "true", "yes"},
    reason=(
        "pre-Phase-3: the vendored quality_gate/ copy intentionally shadows the "
        "installed package until de-vendoring completes; export ENFORCE_NO_SHADOW=1 "
        "in CI once Phase 3 lands to activate this gate"
    ),
)
def test_imported_quality_gate_resolves_outside_repo_root() -> None:
    import quality_gate

    module_path = Path(quality_gate.__file__ or "").resolve()
    assert module_path.parent != REPO_ROOT / "quality_gate", (
        f"quality_gate still resolves inside the repo ({module_path}); shadowing "
        "was reintroduced or Phase 3 deletion is incomplete"
    )
