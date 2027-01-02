"""Dependency-hygiene gates for quality-gate pin consistency.

Post-de-vendoring state (Phase 3, 2026-12-25): the vendored ``quality_gate/``
tree is GONE; the app consumes the pip-installed package pinned immutably
across every surface below, bumped atomically:

* ``requirements.txt`` / ``requirements-gateway.txt`` (git dependency)
* ``.pre-commit-config.yaml`` (hook rev)
* ``.github/workflows/quality-gate.yml`` (reusable workflow ``uses:`` ref)

Guards:
* all surfaces resolve to the SAME full 40-hex immutable ref;
* no floating @main/@master refs on any pinned surface;
* the imported ``quality_gate`` does NOT resolve to a repo-local vendored
  location (no shadowing) and satisfies the >= v0.2.0 contract (SOC-2/HIPAA
  rules present);
* the vendored tree stays absent (re-vendoring detector);
* operational artifacts (boot provenance hook, staleness workflow, Dependabot
  config, drift/sentinel script, source-of-truth headers) remain wired.
"""
from __future__ import annotations

import re
from pathlib import Path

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


class TestDeVendoredState:
    def test_vendored_tree_is_absent(self) -> None:
        """Re-vendoring detector: no local quality_gate/ or gate/ package may exist."""
        assert not (REPO_ROOT / "quality_gate").exists(), (
            "vendored quality_gate/ tree reappeared - remove it and keep "
            "consuming the pinned distribution"
        )
        assert not (REPO_ROOT / "gate").exists(), (
            "vendored gate/ tree reappeared - it would shadow the installed "
            "package; remove it and keep consuming the pinned distribution"
        )

    def test_import_does_not_resolve_to_vendored_location(self) -> None:
        import gate

        module_path = Path(gate.__file__ or "").resolve()
        assert module_path.parent != REPO_ROOT / "gate", (
            f"gate resolves to the repo-local vendored location "
            f"({module_path}); shadowing was reintroduced"
        )
        # Contract floor: the installed distribution must carry the Phase-2
        # absorbed controls (>= v0.2.0).
        from gate.ai_governance import SOC2_HIPAA_RULE_REGISTRY

        assert len(SOC2_HIPAA_RULE_REGISTRY) == 9

    def test_previously_missing_modules_resolve_fail_closed(self) -> None:
        """Phase-3 closure: governance/cli existed only upstream; both now import."""
        import gate.cli  # noqa: F401
        from gate.governance import GovernancePipeline  # noqa: F401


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
        # ahead_by (not behind_by) measures pin staleness for compare/PINNED...HEAD;
        # the guard below pins that corrected semantics into place.
        assert "ahead_by" in text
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
