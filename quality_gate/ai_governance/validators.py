"""Global static validators for AI governance rules.

Zero AST dynamic execution across app/, agent/, libs/, and sdlc_harness/.
Scans source trees for banned constructs and returns structured findings for
CI/CD gating.
"""
from __future__ import annotations

import ast
import fnmatch
import os
from pathlib import Path
from typing import List, Tuple

BANNED_CALLS = {"eval", "exec", "compile", "__import__"}
BANNED_ATTR_CALLS = {("os", "system"), ("pickle", "loads")}

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".dart_tool",
    "dist",
    "build",
    ".pytest_tmp",
    ".pytest_cache",
    ".ruff_cache",
}


def _should_skip(path: Path) -> bool:
    return any(part in SKIP_DIRS for part in path.parts)


def scan_file(path: Path) -> List[Tuple[int, str, str]]:
    """Return [(lineno, construct, detail)] for banned dynamic execution in one file."""
    findings: List[Tuple[int, str, str]] = []
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError):
        return findings

    for node in ast.walk(tree):
        # Direct calls: eval(...), exec(...), compile(...), __import__(...)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in BANNED_CALLS:
                findings.append(
                    (node.lineno, node.func.id, f"Banned built-in call: {node.func.id}")
                )

        # Attribute calls: os.system(...), pickle.loads(...)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                key = (node.func.value.id, node.func.attr)
                if key in BANNED_ATTR_CALLS:
                    findings.append(
                        (node.lineno, ".".join(key), f"Banned attribute call: {'.'.join(key)}")
                    )

    return findings


def scan_directory(
    root: Path, patterns: Tuple[str, ...] = ("*.py",)
) -> List[Tuple[Path, int, str, str]]:
    """Return [(path, lineno, construct, detail)] for all files under root.

    Skips virtual environments, build artifacts, and other dependency
    directories by default.
    """
    if _should_skip(root):
        return []
    all_findings: List[Tuple[Path, int, str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        # Prune skipped directories in place so os.walk never descends into .venv/.git.
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            if not any(fnmatch.fnmatch(filename, pattern) for pattern in patterns):
                continue
            path = Path(dirpath) / filename
            for lineno, construct, detail in scan_file(path):
                all_findings.append((path, lineno, construct, detail))
    return all_findings
