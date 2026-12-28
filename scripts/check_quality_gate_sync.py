"""Quality-gate single-source sentinel (post-de-vendoring drift guard).

The companion RAG repo consumes ``quality-gate`` exclusively as a pip-installed
git dependency pinned to an immutable 40-hex SHA across four surfaces
(requirements x2, ``.pre-commit-config.yaml`` rev, CI reusable-workflow ref).
The historical vendored ``quality_gate/`` tree was removed in Phase 3
(Dec 2026); ``tests/test_dependency_hygiene_2026.py`` blocks re-vendoring and
asserts the four-surface pin equality.

This script remains as the single-source sentinel: if a repo-local
``quality_gate/`` tree ever reappears, it is hashed against an upstream
checkout and reported (modules missing locally = fail-open shadowing hazards,
divergent modules, vendored-only fork candidates, top-level symbol deltas),
so the drift can be reconciled upstream or the tree deleted. When no vendored
tree exists it reports ``SINGLE-SOURCE OK`` and exits 0.

Exit codes follow the quality-gate family convention:
``0`` informational pass (no vendored tree) or clean report ·
``1`` blocking findings (with ``--strict``) ·
``2`` configuration error (bad paths).

Usage:
    python scripts/check_quality_gate_sync.py                 # report only
    python scripts/check_quality_gate_sync.py --strict        # CI gate mode
    python scripts/check_quality_gate_sync.py --upstream D:\\src\\quality-gate\\quality_gate
    python scripts/check_quality_gate_sync.py --json          # machine-readable
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import sys
from pathlib import Path
from typing import Dict, List

REPO_ROOT = Path(__file__).resolve().parents[1]
VENDORED_DIR = REPO_ROOT / "quality_gate"
DEFAULT_UPSTREAM = REPO_ROOT.parent / "quality-gate" / "quality_gate"

# Directories excluded from hashing (bytecode caches etc.).
_SKIP_DIRS = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}


def _hash_tree(root: Path) -> Dict[str, str]:
    """Map repo-relative posix path -> SHA-256 hex digest for every .py file."""
    hashes: Dict[str, str] = {}
    for path in sorted(root.rglob("*.py")):
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        rel = path.relative_to(root).as_posix()
        hashes[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def _top_level_symbols(path: Path) -> set[str]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (SyntaxError, OSError):
        return set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(node.name)
    return names


def collect_findings(vendored: Path, upstream: Path) -> Dict[str, object]:
    up_hashes = _hash_tree(upstream)
    vn_hashes = _hash_tree(vendored)

    upstream_only = sorted(set(up_hashes) - set(vn_hashes))
    vendored_only = sorted(set(vn_hashes) - set(up_hashes))
    differing = sorted(
        rel for rel in set(up_hashes) & set(vn_hashes) if up_hashes[rel] != vn_hashes[rel]
    )

    symbol_report: List[Dict[str, object]] = []
    for rel in differing:
        only_up = sorted(_top_level_symbols(upstream / rel) - _top_level_symbols(vendored / rel))
        only_vn = sorted(_top_level_symbols(vendored / rel) - _top_level_symbols(upstream / rel))
        entry: Dict[str, object] = {"file": rel}
        if only_up:
            entry["symbols_only_upstream"] = only_up
        if only_vn:
            entry["symbols_only_vendored"] = only_vn
        symbol_report.append(entry)

    return {
        "upstream_root": str(upstream),
        "vendored_root": str(vendored),
        "counts": {
            "upstream_files": len(up_hashes),
            "vendored_files": len(vn_hashes),
            "identical": len(set(up_hashes) & set(vn_hashes)) - len(differing),
            "differing": len(differing),
            "upstream_only": len(upstream_only),
            "vendored_only": len(vendored_only),
        },
        "upstream_only_modules": upstream_only,
        "vendored_only_modules": vendored_only,
        "differing_modules": differing,
        "symbol_deltas": symbol_report,
    }


def _print_human(report: Dict[str, object]) -> None:
    counts = report["counts"]
    print(f"upstream : {report['upstream_root']}")
    print(f"vendored : {report['vendored_root']}")
    summary = (
        "{identical} identical - {differing} differing - "
        "{upstream_only} upstream-only - {vendored_only} vendored-only"
    ).format(**counts)
    print(f"summary  : {summary}")
    hazards = report["upstream_only_modules"]
    if hazards:
        print("\n[HAZARD] Modules missing locally (imports resolve to nothing/shadowed):")
        for rel in hazards:
            print(f"  - {rel}")
    forked = report["vendored_only_modules"]
    if forked:
        print("\n[FORK] Vendored-only modules (candidates to upstream):")
        for rel in forked:
            print(f"  - {rel}")
    diffs = report["differing_modules"]
    if diffs:
        print(f"\n[DIFF] {len(diffs)} differing module(s):")
        for rel in diffs:
            print(f"  - {rel}")
    for entry in report["symbol_deltas"]:
        parts = [f"\n  {entry['file']}:"]
        if "symbols_only_upstream" in entry:
            parts.append(f"    only upstream : {', '.join(entry['symbols_only_upstream'])}")
        if "symbols_only_vendored" in entry:
            parts.append(f"    only vendored : {', '.join(entry['symbols_only_vendored'])}")
        print("".join(parts))


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--upstream",
        type=Path,
        default=None,
        help="Path to the upstream quality_gate package directory "
        "(default: ../quality-gate/quality_gate sibling checkout)",
    )
    parser.add_argument(
        "--vendored",
        type=Path,
        default=VENDORED_DIR,
        help="Path to the vendored quality_gate directory (default: repo-local)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit 1 when any drift is detected (CI gate mode)",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    args = parser.parse_args(argv)

    upstream: Path = (args.upstream or DEFAULT_UPSTREAM).resolve()
    vendored: Path = args.vendored.resolve()
    if not vendored.is_dir():
        # Post-de-vendoring steady state: there is no local copy to drift from.
        # A re-appearing vendored tree is reported by the diff modes below and
        # blocked by tests/test_dependency_hygiene_2026.py.
        print("SINGLE-SOURCE OK: no vendored quality_gate/ tree present.")
        return 0
    if not upstream.is_dir():
        print(
            f"error: upstream package directory not found ({upstream}); "
            "pass --upstream <path to a quality-gate checkout>",
            file=sys.stderr,
        )
        return 2

    report = collect_findings(vendored, upstream)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_human(report)

    drift_detected = bool(
        report["upstream_only_modules"]  # type: ignore[truthy-iterable]
        or report["vendored_only_modules"]  # type: ignore[truthy-iterable]
        or report["differing_modules"]  # type: ignore[truthy-iterable]
    )
    if args.strict and drift_detected:
        print("\nSTRICT: drift detected — reconcile before merging.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
