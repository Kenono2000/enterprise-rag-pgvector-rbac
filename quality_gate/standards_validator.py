"""Deterministic validators for SQL idempotency and Markdown/MDHero standards.

Vendored from https://github.com/Kenono2000/quality-gate
"""

from __future__ import annotations

import re
from pathlib import Path

_DROP_TABLE_RE = re.compile(r"^\s*DROP\s+TABLE\b", re.IGNORECASE | re.MULTILINE)
_CREATE_TABLE_RE = re.compile(
    r"^\s*CREATE\s+TABLE\s+(?!IF\s+NOT\s+EXISTS\b)", re.IGNORECASE | re.MULTILINE
)
_CREATE_INDEX_RE = re.compile(
    r"^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!IF\s+NOT\s+EXISTS\b)",
    re.IGNORECASE | re.MULTILINE,
)
_FILE_URI_RE = re.compile(r"file:///")
_HTML_ANCHOR_RE = re.compile(r"<a\s+id=[\"'][^\"']*[\"']\s*>\s*</a>", re.IGNORECASE)
_SQL_COPY_PROGRAM_RE = re.compile(r"(?is)\bCOPY\b[^;]*\b(?:FROM|TO)\s+PROGRAM\b")
_SQL_UNSAFE_PL_RE = re.compile(r"(?is)\bLANGUAGE\s+(?:plpython3?u|plperlu|c)\b")
_SQL_UNSAFE_FILE_FN_RE = re.compile(
    r"(?i)\b(?:pg_read_file|pg_read_binary_file|pg_write_file|lo_import|lo_export)\s*\("
)
_COMPOSE_WILDCARD_DB_PORT_RE = re.compile(
    r"""(?im)^\s*(?:-\s*["']?(?:0\.0\.0\.0:|\[::\]:)?(?:\d+:)?(?:5432|6379|3306|27017)(?::(?:5432|6379|3306|27017))?["']?|published\s*:\s*["']?(?:5432|6379|3306|27017)["']?)\s*$"""
)
_COMPOSE_DEFAULT_PASS_RE = re.compile(
    r"""(?im)^\s*(?:-\s*)?(?:POSTGRES_PASSWORD|PGPASSWORD|REDIS_PASSWORD|MYSQL_ROOT_PASSWORD)\s*[:=]\s*["']?(?!\$\{)[^"'\s#]+["']?\s*$"""
)


def validate_sql_idempotency(content: str, path: str = "schema.sql") -> list[str]:
    """Validate that SQL scripts are idempotent and free of destructive DROP TABLE."""
    errors: list[str] = []
    if _DROP_TABLE_RE.search(content):
        errors.append(f"{path}: destructive DROP TABLE is disallowed; use idempotent migrations.")
    if _CREATE_TABLE_RE.search(content):
        errors.append(f"{path}: CREATE TABLE must use IF NOT EXISTS.")
    if _CREATE_INDEX_RE.search(content):
        errors.append(f"{path}: CREATE INDEX must use IF NOT EXISTS.")
    return errors


def validate_sql_security(content: str, path: str = "schema.sql") -> list[str]:
    (
        """Block PostgreSQL COPY FROM/TO PROGRAM OS command execution and unsafe procedural """
        """languages (CVE-2026-150649)."""
    )
    errors: list[str] = []
    if _SQL_COPY_PROGRAM_RE.search(content):
        errors.append(
            f"{path}: COPY FROM/TO PROGRAM OS command execution is disallowed (CVE-2026-150649)."
        )
    if _SQL_UNSAFE_PL_RE.search(content):
        errors.append(
            f"{path}: untrusted PostgreSQL procedural language (plpythonu/plperlu/C) is disallowed."
        )
    if _SQL_UNSAFE_FILE_FN_RE.search(content):
        errors.append(
            (
                f"{path}: server-side filesystem SQL function "
                f"(pg_read_file/pg_write_file/lo_import/lo_export) is disallowed."
            )
        )
    return errors


def validate_compose_security(content: str, path: str = "docker-compose.yml") -> list[str]:
    (
        """Flag un-loopbacked DB/cache ports and hardcoded passwords in Compose configs """
        """(CVE-2026-150649)."""
    )
    errors: list[str] = []
    if _COMPOSE_WILDCARD_DB_PORT_RE.search(content):
        errors.append(
            (
                f"{path}: database/cache port exposed without 127.0.0.1 loopback bind "
                f"(CVE-2026-150649)."
            )
        )
    if _COMPOSE_DEFAULT_PASS_RE.search(content):
        errors.append(
            (
                f"{path}: hardcoded database/cache password without ${{VAR}} substitution "
                f"(CVE-2026-150649)."
            )
        )
    return errors


def validate_markdown_standards(content: str, path: str = "README.md") -> list[str]:
    """Validate that Markdown avoids file:/// URIs and raw HTML anchor tags."""
    errors: list[str] = []
    if _FILE_URI_RE.search(content):
        errors.append(f"{path}: local file:/// URIs are disallowed in repository Markdown.")
    if _HTML_ANCHOR_RE.search(content):
        errors.append(f"{path}: raw HTML <a id='...'></a> anchors are disallowed (MDHero-unsafe).")
    return errors


def validate_file(file_path: Path) -> list[str]:
    """Run the appropriate standards validator based on file extension."""
    suffix = file_path.suffix.lower()
    name = file_path.name.lower()
    content = file_path.read_text(encoding="utf-8")
    if suffix == ".sql":
        return validate_sql_idempotency(content, str(file_path)) + validate_sql_security(
            content, str(file_path)
        )
    if name in {"compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"}:
        return validate_compose_security(content, str(file_path))
    if suffix == ".md":
        return validate_markdown_standards(content, str(file_path))
    return []
