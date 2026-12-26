"""
scripts/qc_scripture_labels.py
-----------------------------
Read-only corpus QA for labelled Bible references stored in document_chunks.

Reports (never modifies) two defect classes observed in production answers:

  1. Structurally invalid references — labels outside canonical bounds such as
     "Psalm 68:999" or "Matthew 29:1". These would be silently dropped from
     runtime scripture selection; here they are surfaced with exact locators so
     the source documents can be corrected at the root.
  2. Bracketed translation-gloss artifacts inside chunk wording (e.g.
     "solitary [lonely]"), which leak verbatim into quoted scripture when the
     model obeys the word-for-word quoting rule.

Deliberate limitation: misattribution between two *valid* adjacent verses
(e.g. Psalm 68:6 wording carrying a ":5" label) cannot be detected offline
without a licensed translation text for comparison — fix those via human review
of the flagged documents' neighbourhoods. This tool never rewrites data.

Usage:
    python scripts/qc_scripture_labels.py [--limit N] [--fail-on-findings]

Connects with the same DATABASE_URL / environment as the API. Only SELECT
statements are issued.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import find_dotenv, load_dotenv

load_dotenv(find_dotenv(), override=False)

from app.db.manager import DatabaseManager
from app.rag.scripture import iter_labelled_references
from app.rag.scripture_qa import (
    audit_scripture_chunk,
    ref_issues,
)

_SCAN_SQL = """
    SELECT d.title, d.tenant_id, c.chunk_index, c.content
    FROM document_chunks c
    JOIN documents d ON c.document_id = d.id
    ORDER BY d.title, c.chunk_index
"""


async def _fetch_rows(limit: int | None) -> list:
    pool = await DatabaseManager.get_pool()
    async with pool.acquire() as conn:
        sql = _SCAN_SQL
        if limit:
            # limit comes from argparse (an int), safe to interpolate.
            sql = f"{_SCAN_SQL.rstrip()}\nLIMIT {int(limit)}"
        return await conn.fetch(sql)


def audit_rows(rows: list) -> dict:
    """Pure reporting pass over fetched rows; returns structured findings."""
    invalid_refs: list[dict] = []
    gloss_hits: list[dict] = []
    embedded_citations: list[dict] = []
    watchlist_flags: list[dict] = []
    scanned = 0
    for row in rows:
        scanned += 1
        title = row["title"]
        chunk_index = row["chunk_index"]
        content = row["content"] or ""
        for _match, ref in iter_labelled_references(content):
            issues = ref_issues(ref)
            if issues:
                invalid_refs.append(
                    {
                        "title": title,
                        "tenant_id": str(row["tenant_id"]),
                        "chunk_index": chunk_index,
                        "ref": ref,
                        "issues": issues,
                    }
                )
        # Combined audit: gloss artifacts, embedded citations, watchlist mismatches.
        for finding in audit_scripture_chunk(content):
            if finding.startswith("[gloss]"):
                artifact = finding[len("[gloss] "):]
                gloss_hits.append(
                    {
                        "title": title,
                        "tenant_id": str(row["tenant_id"]),
                        "chunk_index": chunk_index,
                        "artifact": artifact,
                    }
                )
            elif finding.startswith("[embedded citation]"):
                citation = finding[len("[embedded citation] "):]
                embedded_citations.append(
                    {
                        "title": title,
                        "tenant_id": str(row["tenant_id"]),
                        "chunk_index": chunk_index,
                        "citation": citation,
                    }
                )
            elif finding.startswith("Possible misattribution"):
                watchlist_flags.append(
                    {
                        "title": title,
                        "tenant_id": str(row["tenant_id"]),
                        "chunk_index": chunk_index,
                        "warning": finding,
                    }
                )
    return {
        "scanned_chunks": scanned,
        "invalid_refs": invalid_refs,
        "gloss_artifacts": gloss_hits,
        "embedded_citations": embedded_citations,
        "watchlist_flags": watchlist_flags,
    }


def _print_report(report: dict) -> None:
    print("=" * 72)
    print("Scripture corpus QA report (read-only scan)")
    print("=" * 72)
    print(f"Chunks scanned: {report['scanned_chunks']}")

    invalid = report["invalid_refs"]
    print(f"\n[1] Invalid scripture references: {len(invalid)}")
    for item in invalid:
        print(
            f"  - {item['title']} (tenant {item['tenant_id']}, "
            f"chunk {item['chunk_index']}): {item['ref']}"
        )
        for issue in item["issues"]:
            print(f"      * {issue}")

    glosses = report["gloss_artifacts"]
    print(f"\n[2] Bracketed gloss artifacts: {len(glosses)}")
    for item in glosses:
        print(
            f"  - {item['title']} (tenant {item['tenant_id']}, "
            f"chunk {item['chunk_index']}): {item['artifact']}"
        )

    embedded = report["embedded_citations"]
    print(f"\n[3] Embedded verse citations inside text: {len(embedded)}")
    for item in embedded:
        print(
            f"  - {item['title']} (tenant {item['tenant_id']}, "
            f"chunk {item['chunk_index']}): {item['citation']}"
        )

    watchlist = report["watchlist_flags"]
    print(f"\n[4] Watchlist verse-text mismatches: {len(watchlist)}")
    for item in watchlist:
        print(
            f"  - {item['title']} (tenant {item['tenant_id']}, "
            f"chunk {item['chunk_index']}): {item['warning']}"
        )

    total = (
        len(invalid) + len(glosses) + len(embedded) + len(watchlist)
    )
    print("\n" + "=" * 72)
    print(f"Total findings: {total}")
    if total:
        print(
            "Reminder: off-by-one verse mislabels between valid adjacent verses "
            "are NOT detectable offline without licensed translation text — "
            "review flagged documents manually."
        )


async def main_async(args: argparse.Namespace) -> int:
    rows = await _fetch_rows(args.limit)
    report = audit_rows(rows)
    _print_report(report)
    if args.fail_on_findings and (
        report["invalid_refs"]
        or report["gloss_artifacts"]
        or report["embedded_citations"]
        or report["watchlist_flags"]
    ):
        return 1
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--limit", type=int, default=None, help="Max chunks to scan (debug aid)."
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit non-zero when any finding is reported (CI usage).",
    )
    args = parser.parse_args()
    raise SystemExit(asyncio.run(main_async(args)))


if __name__ == "__main__":
    main()
