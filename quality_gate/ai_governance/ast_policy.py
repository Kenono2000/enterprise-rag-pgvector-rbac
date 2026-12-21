"""Reusable zero dynamic-execution AST scanner.

Extends :mod:`quality_gate.ai_governance.validators` (baseline banned calls)
with RAG/agent-grade attribute-call bans and a structured :class:`PolicyResult`
suitable for pre-commit hooks, CI/CD, and agent patch validation.

Bans builtin ``eval``, ``exec``, ``compile``, ``__import__`` plus attribute
calls such as ``os.system``, ``pickle.loads``, ``marshal.loads``, etc.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Sequence, Set

from quality_gate.ai_governance.validators import BANNED_ATTR_CALLS as BASE_BANNED_ATTR_CALLS
from quality_gate.ai_governance.validators import BANNED_CALLS as BASE_BANNED_CALLS
from quality_gate.ai_governance.validators import SKIP_DIRS

# ---------------------------------------------------------------------------
# Extended banned attribute calls (agent/grade security policy)
# ---------------------------------------------------------------------------

EXTENDED_BANNED_ATTR_CALLS: Set[tuple[str, str]] = {
    *BASE_BANNED_ATTR_CALLS,
    ("os", "popen"),
    ("os", "execl"),
    ("os", "execvp"),
    ("os", "execv"),
    ("os", "execle"),
    ("os", "execve"),
    ("pickle", "load"),
    ("pickle", "loads"),
    ("dill", "loads"),
    ("dill", "load"),
    ("cloudpickle", "loads"),
    ("cloudpickle", "load"),
    ("shelve", "open"),
    ("jsonpickle", "decode"),
    ("marshal", "loads"),
    ("marshal", "load"),
    ("pty", "spawn"),
    ("ctypes", "CDLL"),
}

EXTENDED_BANNED_CALLS: Set[str] = {
    *BASE_BANNED_CALLS,
}

# Patterns that are legitimate in RAG/agent code and must NOT be flagged.
# ``re.compile`` is regex compilation (legitimate); ``workflow.compile`` is
# LangGraph graph compilation (legitimate).
LEGITIMATE_COMPILE_CONTEXTS = {"re.compile", "workflow.compile"}

SUBPROCESS_FUNCS = {"run", "Popen", "call", "check_call", "check_output"}

DYNAMIC_GETATTR_ATTRS = {
    "system",
    "popen",
    "loads",
    "load",
    "eval",
    "exec",
    "__import__",
    "execv",
    "execve",
    "execl",
    "execle",
}


@dataclass(frozen=True)
class PolicyResult:
    """Outcome of an AST policy scan."""

    passed: bool
    violations: List[str] = field(default_factory=list)
    files_scanned: int = 0


def _is_legitimate_compile_call(node: ast.Call) -> bool:
    """Return True if a ``compile(...)`` call is a legitimate context."""
    func = node.func
    if isinstance(func, ast.Attribute):
        if isinstance(func.value, ast.Name):
            return f"{func.value.id}.{func.attr}" in LEGITIMATE_COMPILE_CONTEXTS
    return False


def scan_source(text: str, *, filename: str = "<string>") -> List[str]:
    """Scan a single source string and return violation messages."""
    violations: List[str] = []
    try:
        tree = ast.parse(text, filename=filename)
    except SyntaxError as exc:
        return [f"Syntax error in {filename}: {exc}"]

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            # Direct builtin calls: eval(...), exec(...), compile(...), __import__(...)
            if isinstance(node.func, ast.Name):
                if node.func.id in EXTENDED_BANNED_CALLS:
                    # Allow legitimate compile contexts
                    if node.func.id == "compile" and _is_legitimate_compile_call(node):
                        continue
                    violations.append(
                        f"{filename}:{node.lineno} Forbidden dynamic execution: {node.func.id}()"
                    )
                elif node.func.id == "getattr":
                    if (
                        len(node.args) >= 2
                        and isinstance(node.args[1], ast.Constant)
                        and isinstance(node.args[1].value, str)
                        and node.args[1].value in DYNAMIC_GETATTR_ATTRS
                    ):
                        violations.append(
                            f"{filename}:{node.lineno} "
                            f"Forbidden dynamic getattr resolution: "
                            f"getattr(..., '{node.args[1].value}')"
                        )
                elif node.func.id == "open":
                    if node.args and isinstance(node.args[0], ast.Constant) and isinstance(
                        node.args[0].value, str
                    ):
                        path_val = str(node.args[0].value).replace("\\", "/")
                        if (
                            ".." in path_val.split("/")
                            or path_val.startswith("../")
                            or "/../" in path_val
                        ):
                            violations.append(
                                f"{filename}:{node.lineno} "
                                f"Forbidden path traversal in open(): "
                                f"'{node.args[0].value}'"
                            )

            # Attribute calls: os.system(...), pickle.loads(...), etc.
            elif isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name):
                    pair = (node.func.value.id, node.func.attr)
                    if pair in EXTENDED_BANNED_ATTR_CALLS:
                        violations.append(
                            f"{filename}:{node.lineno} "
                            f"Forbidden unsafe call: {pair[0]}.{pair[1]}()"
                        )
                    elif pair[0] == "subprocess" and pair[1] in SUBPROCESS_FUNCS:
                        shell_true = any(
                            kw.arg == "shell"
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True
                            for kw in node.keywords
                        )
                        if shell_true:
                            violations.append(
                                f"{filename}:{node.lineno} "
                                f"Forbidden shell=True execution: "
                                f"subprocess.{pair[1]}(shell=True)"
                            )

    return violations


def scan_directory(
    root: Path,
    patterns: Sequence[str] = ("*.py",),
    *,
    extra_skip_dirs: Optional[Sequence[str]] = None,
) -> PolicyResult:
    """Scan a directory tree and return a :class:`PolicyResult`.

    Skips virtual environments, build artifacts, and dependency directories by
    default (see :data:`SKIP_DIRS`).
    """
    skip_dirs = set(SKIP_DIRS)
    if extra_skip_dirs:
        skip_dirs.update(extra_skip_dirs)

    all_violations: List[str] = []
    files_scanned = 0

    for pattern in patterns:
        for path in root.rglob(pattern):
            if not path.is_file():
                continue
            if any(part in skip_dirs for part in path.parts):
                continue
            files_scanned += 1
            text = path.read_text(encoding="utf-8", errors="replace")
            violations = scan_source(text, filename=str(path))
            all_violations.extend(violations)

    return PolicyResult(
        passed=len(all_violations) == 0,
        violations=all_violations,
        files_scanned=files_scanned,
    )


def scan_file(path: Path) -> PolicyResult:
    """Scan a single file and return a :class:`PolicyResult`."""
    text = path.read_text(encoding="utf-8", errors="replace")
    violations = scan_source(text, filename=str(path))
    return PolicyResult(
        passed=len(violations) == 0,
        violations=violations,
        files_scanned=1,
    )


__all__ = [
    "EXTENDED_BANNED_ATTR_CALLS",
    "EXTENDED_BANNED_CALLS",
    "LEGITIMATE_COMPILE_CONTEXTS",
    "PolicyResult",
    "SUBPROCESS_FUNCS",
    "scan_directory",
    "scan_file",
    "scan_source",
]
