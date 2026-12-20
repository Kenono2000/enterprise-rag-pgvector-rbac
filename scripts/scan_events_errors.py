"""
scripts/scan_events_errors.py
-----------------------------
Scans all project source code for structured events and errors, then prints
them to the console log.

Detects:
  * Events — structured telemetry/log records (ObservabilityTracer.record_*,
    logger.info/warning/debug/error, SDLC events, security events, MCP events,
    RAG triad events, audit events, console.log/warn/error/info)
  * Errors — logger.error calls, print errors, console.error, raise/except
    blocks, st.error, security violations, tool errors, HTTP 4xx/5xx

Usage:
    python scripts/scan_events_errors.py [root_dir]
        [--events-only | --errors-only]
        [--no-events | --no-errors]
        [--verbose]
        [--output {console,json}]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import List, Tuple

# Directories to skip during the scan
SKIP_DIRS = {
    ".venv",
    "__pycache__",
    ".git",
    ".dsh-project-memory",
    "node_modules",
    ".agent",
    ".agents",
    "build",
    "dist",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
}

# Source file extensions to scan
SOURCE_EXTENSIONS = {".py", ".ts", ".tsx", ".js", ".jsx"}

# The scanner script itself should not be reported
SCANNER_NAME = "scan_events_errors.py"

# --- Event patterns (structured telemetry / log / security / SDLC events) ---
EVENT_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    # Observability tracer record calls
    (
        "observability.record_retrieval",
        re.compile(r"\.record_retrieval\(", re.IGNORECASE),
    ),
    (
        "observability.record_generation",
        re.compile(r"\.record_generation\(", re.IGNORECASE),
    ),
    (
        "observability.record_chat_interaction",
        re.compile(r"\.record_chat_interaction\(", re.IGNORECASE),
    ),
    (
        "observability.record_mcp_tool_execution",
        re.compile(r"\.record_mcp_tool_execution\(", re.IGNORECASE),
    ),
    (
        "observability.record_rag_triad",
        re.compile(r"\.record_rag_triad\(", re.IGNORECASE),
    ),
    (
        "observability.record_retrieval_audit",
        re.compile(r"\.record_retrieval_audit\(", re.IGNORECASE),
    ),
    # Structured logger calls (info/warning/debug/error)
    (
        "logger.info",
        re.compile(r"\blogger\.info\(", re.IGNORECASE),
    ),
    (
        "logger.warning",
        re.compile(r"\blogger\.warning\(", re.IGNORECASE),
    ),
    (
        "logger.debug",
        re.compile(r"\blogger\.debug\(", re.IGNORECASE),
    ),
    (
        "logger.error",
        re.compile(r"\blogger\.error\(", re.IGNORECASE),
    ),
    # SDLC / agent events
    (
        "sdlc.event",
        re.compile(r"\bSDLCEvent\b|\bparse_github_webhook\b", re.IGNORECASE),
    ),
    # Security / quality-control events (actual findings, not comments)
    (
        "security.finding",
        re.compile(
            r"security\.finding\s*=\s*true|SEC\d{3}|secret_scanner|prompt_injection|ASI\d{2}",
            re.IGNORECASE,
        ),
    ),
    # MCP tool events
    (
        "mcp.tool.event",
        re.compile(r"mcp_tool_execution|MCP TOOL EXECUTION", re.IGNORECASE),
    ),
    # RAG triad events
    (
        "rag.triad.event",
        re.compile(r"rag_triad_evaluation|RAG TRIAD EVALUATION", re.IGNORECASE),
    ),
    # Audit events
    (
        "audit.event",
        re.compile(r"rag_access_audit|RAG ACCESS AUDIT", re.IGNORECASE),
    ),
    # Console print events (frontend/browser)
    (
        "console.event",
        re.compile(r"\bconsole\.(log|warn|info)\(", re.IGNORECASE),
    ),
]

# --- Error patterns ---
ERROR_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    # Logger error calls
    (
        "logger.error",
        re.compile(r"\blogger\.error\(", re.IGNORECASE),
    ),
    # Print error statements
    (
        "print.error",
        re.compile(r"\bprint\s*\(\s*\[?ERROR", re.IGNORECASE),
    ),
    # Console error (frontend)
    (
        "console.error",
        re.compile(r"\bconsole\.error\(", re.IGNORECASE),
    ),
    # Streamlit errors
    (
        "st.error",
        re.compile(r"\bst\.error\(", re.IGNORECASE),
    ),
    # Raise statements
    (
        "raise.exception",
        re.compile(r"\braise\s+\w+[\w.]*\(", re.IGNORECASE),
    ),
    # Tool errors
    (
        "tool.error",
        re.compile(r"\[TOOL ERROR|Tool authorization error|tool.*error|error.*tool", re.IGNORECASE),
    ),
    # HTTP 4xx/5xx status codes in code
    (
        "http.error",
        re.compile(r"\b(40[0-9]|50[0-9])\b", re.IGNORECASE),
    ),
    # Security violations / findings (actual code, not comments)
    (
        "security.violation",
        re.compile(
            r"security\.finding\s*=\s*true|scan_for_secrets|verify_ast|Severity\.BLOCKING|blocking_count",
            re.IGNORECASE,
        ),
    ),
    # Failed / failure indicators in actual code (not comments)
    (
        "failed.failure",
        re.compile(
            r'status\s*=\s*["\']failed["\']|returncode\s*!=\s*0|returncode\s*==\s*1',
            re.IGNORECASE
        ),
    ),
    # Except blocks
    (
        "except.block",
        re.compile(r"\bexcept\s", re.IGNORECASE),
    ),
]


def collect_source_files(root: Path) -> List[Path]:
    """Recursively collect source files, skipping known non-source directories."""
    files: List[Path] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in SOURCE_EXTENSIONS:
            continue
        if path.name == SCANNER_NAME:
            continue
        files.append(path)
    return sorted(files)


def scan_file(
    file_path: Path,
    include_events: bool,
    include_errors: bool,
    verbose: bool,
) -> Tuple[List[Tuple[int, str, str]], List[Tuple[int, str, str]]]:
    """Scan a single file for events and errors.

    Returns (events, errors) where each item is (line_number, category, matched_text).
    """
    events: List[Tuple[int, str, str]] = []
    errors: List[Tuple[int, str, str]] = []

    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        if verbose:
            print(f"[WARN] Could not read {file_path}: {exc}")
        return events, errors

    lines = content.splitlines()

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()

        if not stripped:
            continue

        # Skip pure comment lines for event/error detection to avoid false positives
        # from documentation text that mentions these terms
        is_comment = (
            stripped.startswith("#")
            or stripped.startswith("//")
            or stripped.startswith("/*")
        )

        if include_events and not is_comment:
            for category, pattern in EVENT_PATTERNS:
                if pattern.search(line):
                    events.append((line_no, category, stripped))
                    break

        if include_errors and not is_comment:
            for category, pattern in ERROR_PATTERNS:
                if pattern.search(line):
                    errors.append((line_no, category, stripped))
                    break

    return events, errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scan project source code for events and errors, print to console log."
    )
    parser.add_argument(
        "root",
        nargs="?",
        default=str(Path.cwd()),
        help="Root directory to scan (default: current working directory).",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--events-only",
        action="store_true",
        help="Show only events (suppress errors).",
    )
    group.add_argument(
        "--errors-only",
        action="store_true",
        help="Show only errors (suppress events).",
    )
    parser.add_argument(
        "--no-events",
        action="store_false",
        dest="include_events",
        default=True,
        help="Suppress event output.",
    )
    parser.add_argument(
        "--no-errors",
        action="store_false",
        dest="include_errors",
        default=True,
        help="Suppress error output.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Show warnings for unreadable files.",
    )
    parser.add_argument(
        "--output",
        choices=["console", "json"],
        default="console",
        help="Output format (default: console).",
    )
    args = parser.parse_args()

    if args.events_only:
        args.include_errors = False
    if args.errors_only:
        args.include_events = False

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"[ERROR] Root path is not a directory: {root}")
        return 1

    files = collect_source_files(root)
    all_events: List[dict] = []
    all_errors: List[dict] = []

    if args.output == "console":
        print(f"[SCAN] Scanning {len(files)} source files under {root} ...")
        print("=" * 80)

    for file_path in files:
        rel_path = file_path.relative_to(root).as_posix()
        file_events, file_errors = scan_file(
            file_path,
            args.include_events,
            args.include_errors,
            args.verbose,
        )

        for line_no, category, text in file_events:
            entry = {"file": rel_path, "line": line_no, "category": category, "text": text}
            all_events.append(entry)
            if args.output == "console":
                print(f"  {rel_path}:{line_no}  [{category}]  {text}")

        for line_no, category, text in file_errors:
            entry = {"file": rel_path, "line": line_no, "category": category, "text": text}
            all_errors.append(entry)
            if args.output == "console":
                print(f"  {rel_path}:{line_no}  [{category}]  {text}")

    if args.output == "console":
        if args.include_events:
            print(f"\n  Total events: {len(all_events)}")
        if args.include_errors:
            print(f"  Total errors: {len(all_errors)}")

        print("\n" + "=" * 80)
        print(
            f"[SUMMARY] Files scanned: {len(files)} | Events: {len(all_events)} | Errors: "
            f"{len(all_errors)}"
        )
    else:
        result = {
            "root": str(root),
            "files_scanned": len(files),
            "events": all_events,
            "errors": all_errors,
            "summary": {
                "total_events": len(all_events),
                "total_errors": len(all_errors),
            },
        }
        print(json.dumps(result, indent=2))

    return 0


if __name__ == "__main__":
    sys.exit(main())
