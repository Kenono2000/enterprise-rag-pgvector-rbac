"""
scripts/ingest.py
-----------------
Document ingestion pipeline for PostgreSQL 16 + pgvector.
Supports normalized schema (documents + document_chunks) with dual indexing (HNSW halfvec + GIN),
Contextual Chunk Headers, cryptographic SHA-256 de-duplication, batched embeddings, and
backward-compatible fallbacks.
Supported file types: .pdf, .md, .markdown, .docx, .txt, .json

Usage:
    python scripts/ingest.py <path_to_file_or_directory> [path2 ...] [options]

Parameters:
    paths                  One or more file paths or directory paths to ingest
                           (.pdf, .md, .markdown, .docx, .txt, .json).
    --roles                Allowed RBAC roles for ingested documents (default: engineer).
                           Example: --roles engineer manager admin
    --force                Force re-ingestion of already existing documents.
    --batch-size           Embedding generation batch size (default: 64).

Examples:
    # Ingest a directory of documents with default role (engineer):
    python scripts/ingest.py ./data

    # Ingest a specific file with custom roles:
    python scripts/ingest.py ./docs/architecture.pdf --roles engineer manager

    # Force re-ingestion with custom batch size:
    python scripts/ingest.py ./data --force --batch-size 128
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any, Optional

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: S110
        pass
if sys.stderr and hasattr(sys.stderr, "reconfigure"):
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: S110
        pass

# Add project root and libs directory to sys.path so utilities can be resolved
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "libs"))
sys.path.insert(0, str(PROJECT_ROOT))

# History tracking file (outside the repo or configurable via env var) to avoid re-ingesting the
# same JSON files.
# Format: {"files": ["#PressOn.json", "I_Will_Not_Come_Down.json", ...]}
# Separate from idisciple_history.json so JSON-import tracking is independent.
import os

_DEFAULT_HISTORY_FILE = PROJECT_ROOT / "data" / "json_import_history.json"
HISTORY_FILE = Path(
    os.environ.get("JSON_IMPORT_HISTORY_FILE", str(_DEFAULT_HISTORY_FILE))
)

import openai
import psycopg2
from langchain_core.documents import Document
from langchain_openai import OpenAIEmbeddings
from psycopg2.extras import execute_values
from utilities import (
    compute_file_hash,
    embed_chunks_with_retry,
    get_db_connection,
    get_documents,
    get_embedding_model,
    load_config,
    quantize_to_halfvec,
    split_chunks,
)

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger("ingest")


def check_document_exists(
    target: Any, filename: str, file_hash: Optional[str] = None
) -> bool:
    """
    Check if a document has already been ingested.

    Checks:
    1. If file_hash is provided, checks documents table via idx_documents_file_hash.
    2. Checks documents.document_id (exact filename, prefix, or stem).

    Supports database cursor, connection, or database URL connection string.
    """
    query_filename = """
        SELECT 1 FROM documents
        WHERE document_id = %s
           OR document_id LIKE %s ESCAPE '\\'
           OR document_id = %s
           OR document_id LIKE %s ESCAPE '\\'
        LIMIT 1
    """
    stem = Path(filename).stem
    escaped_fn = filename.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_")
    escaped_stem = stem.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_")
    params_filename = (filename, f"{escaped_fn}_%", stem, f"{escaped_stem}_%")

    def _execute_check(cur) -> bool:
        # 1. Check by file_hash if provided (exact content match de-duplication)
        if file_hash:
            try:
                cur.execute(
                    "SELECT 1 FROM documents WHERE file_hash = %s LIMIT 1", (file_hash,)
                )
                if cur.fetchone() is not None:
                    return True
                # If file_hash was provided but does not match, file is new or modified
                return False
            except Exception as exc:
                logger.debug("file_hash lookup fallback: %s", exc)

        # 2. Check by filename/prefix/stem in documents (when file_hash is None)
        cur.execute(query_filename, params_filename)
        return cur.fetchone() is not None

    if isinstance(target, str):
        with get_db_connection(target) as conn, conn.cursor() as cur:
            return _execute_check(cur)
    elif hasattr(target, "cursor"):
        with target.cursor() as cur:
            return _execute_check(cur)
    elif hasattr(target, "execute"):
        return _execute_check(target)
    else:
        raise ValueError(
            f"Invalid target type for check_document_exists: {type(target)}"
        )


def load_processed_files() -> set[str]:
    """
    Load the set of already-processed file names from the history file.

    The history file has the shape {"files": ["#PressOn.json", ...]}.
    Returns an empty set if the file is missing, empty, or malformed.
    """
    try:
        if not HISTORY_FILE.is_file():
            return set()
        data = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
        names = data.get("files", []) if isinstance(data, dict) else []
        return {n for n in names if isinstance(n, str)}
    except (json.JSONDecodeError, OSError, ValueError, PermissionError):
        return set()


def save_processed_files(names: set[str]) -> None:
    """
    Persist the set of processed file names back to the history file.

    Preserves the {"files": [...]} format.
    """
    HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    payload = {"files": sorted(names)}
    HISTORY_FILE.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def extract_json_filename(file_path: str) -> str:
    """
    Return the file name of a JSON file for history tracking.

    Example: "C:/data/I_Will_Not_Come_Down.json" -> "I_Will_Not_Come_Down.json"
    """
    return Path(file_path).name


def ingest_data(
    chunks: list[Document],
    embeddings_model: OpenAIEmbeddings,
    db_url: str,
    default_roles: Optional[list[str]] = None,
    batch_size: int = 64,
):
    """
    Embed and ingest document chunks into normalized PostgreSQL schema (documents + document_chunks)
    with 16-bit halfvec quantization.
    """
    if not chunks:
        print("No chunks to ingest.")
        return

    from agent.quality_control import IngestionSecurityScanner
    from app.db.llm import get_active_embedding_model

    embedding_model_name = get_active_embedding_model()
    roles = default_roles or ["engineer"]
    roles_json = json.dumps(roles)

    chunk_texts: list[str] = []
    for idx, chunk in enumerate(chunks):
        doc_id_hint = str(chunk.metadata.get("document_id") or f"chunk_{idx}")
        scan_res = IngestionSecurityScanner.scan_and_sanitize(
            chunk.page_content,
            document_id=doc_id_hint,
            source="cli_ingest",
            ingested_by="scripts/ingest.py",
        )
        if scan_res.blocked:
            raise ValueError(
                f"Ingestion blocked for {doc_id_hint}: {'; '.join(scan_res.block_reasons)}"
            )
        chunk_texts.append(scan_res.sanitized_content)
    print(
        f"🚀 Generating embeddings for {len(chunk_texts)} chunks in batches of {batch_size}..."
    )

    # Batch embedding generation with exponential backoff on rate limits
    embeddings = embed_chunks_with_retry(
        chunk_texts,
        embeddings_model,
        batch_size=batch_size,
    )
    print("  [✓] All embeddings generated.")

    print("📦 Inserting into PostgreSQL...")
    try:
        with get_db_connection(db_url) as conn:
            with conn.cursor() as cur:
                # Group chunks by parent source file
                doc_groups: dict[str, list[tuple[int, str, list[float], Document]]] = {}
                for i, (text, emb, chunk) in enumerate(
                    zip(chunk_texts, embeddings, chunks, strict=False)
                ):
                    src = str(chunk.metadata.get("source", f"document_{i + 1}"))
                    doc_groups.setdefault(src, []).append((i, text, emb, chunk))

                for src, items in doc_groups.items():
                    p = Path(src)
                    title = (
                        p.name
                        if src and src != "unknown"
                        else f"Document_{items[0][0] + 1}"
                    )
                    doc_id = str(items[0][3].metadata.get("document_id") or p.stem)
                    file_type = p.suffix.lstrip(".").lower() if p.suffix else "markdown"
                    file_hash = items[0][3].metadata.get("file_hash")
                    if not file_hash and p.is_file():
                        try:
                            file_hash = compute_file_hash(p)
                        except Exception:
                            file_hash = None

                    # 1. Upsert master document
                    cur.execute(
                        """
                        INSERT INTO documents (
                            document_id, title, source_path, file_hash,
                            file_type, allowed_roles, updated_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s::jsonb, CURRENT_TIMESTAMP)
                        ON CONFLICT (document_id) DO UPDATE
                        SET title = EXCLUDED.title,
                            source_path = EXCLUDED.source_path,
                            file_hash = EXCLUDED.file_hash,
                            file_type = EXCLUDED.file_type,
                            allowed_roles = EXCLUDED.allowed_roles,
                            updated_at = CURRENT_TIMESTAMP
                        RETURNING id
                        """,
                        (doc_id, title, src, file_hash, file_type, roles_json),
                    )
                    doc_uuid = cur.fetchone()[0]

                    # 2. Delete previous chunks if re-indexing an updated file
                    cur.execute(
                        "DELETE FROM document_chunks WHERE document_id = %s",
                        (doc_uuid,),
                    )

                    # 3. Insert chunks for this document with 16-bit halfvec quantization
                    chunks_data = [
                        (
                            doc_uuid,
                            str(
                                chunk.metadata.get("chunk_id", f"{doc_id}_{idx + 1}")
                            ).replace("\x00", ""),
                            idx,
                            text,
                            len(text.split()),
                            str(quantize_to_halfvec(emb)),
                            embedding_model_name,
                        )
                        for idx, (_, text, emb, chunk) in enumerate(items)
                    ]

                    execute_values(
                        cur,
                        """
                        INSERT INTO document_chunks (
                            document_id, chunk_id, chunk_index, content,
                            token_count, embedding, embedding_model
                        )
                        VALUES %s
                        ON CONFLICT (chunk_id) DO UPDATE
                        SET content = EXCLUDED.content,
                            token_count = EXCLUDED.token_count,
                            embedding = EXCLUDED.embedding,
                            embedding_model = EXCLUDED.embedding_model
                        """,
                        chunks_data,
                        template="(%s, %s, %s, %s, %s, %s::vector::halfvec(1536)::vector, %s)",
                        page_size=100,
                    )
            conn.commit()
        print(f"✅ Ingestion complete. Processed {len(chunks)} chunks.")
    except (psycopg2.Error, openai.OpenAIError) as e:
        print(f"❌ Database ingestion failed: {e}")


def main():
    parser = argparse.ArgumentParser(
        description="Ingest docs into PostgreSQL pgvector."
    )
    parser.add_argument("paths", nargs="+", help="File or directory paths.")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force re-ingestion of already existing documents.",
    )
    parser.add_argument(
        "--roles",
        nargs="*",
        default=["engineer"],
        help="Allowed roles for ingested documents.",
    )
    parser.add_argument(
        "--batch-size", type=int, default=64, help="Embedding batch size (default: 64)."
    )
    args = parser.parse_args()

    try:
        openai_api_key, database_url = load_config(str(PROJECT_ROOT / ".env"))
    except ValueError as e:
        print(f"Error: {e}")
        return

    file_paths: list[str] = []
    ignored_dir_names = {
        ".git",
        ".venv",
        ".pytest_cache",
        "__pycache__",
        "node_modules",
        ".vscode",
        ".devcontainer",
    }
    valid_suffixes = {".pdf", ".md", ".markdown", ".docx", ".txt", ".json"}
    for path in args.paths:
        p = Path(path)
        if p.is_dir():
            for f in p.rglob("*"):
                if f.is_file() and not any(
                    part in ignored_dir_names or part.startswith(".")
                    for part in f.parts
                ):
                    if f.suffix.lower() in valid_suffixes:
                        file_paths.append(str(f))
        elif p.is_file() and p.suffix.lower() in valid_suffixes:
            file_paths.append(str(p))
        else:
            print(f"⚠️ Skipping: {path}")

    if not file_paths:
        print("No valid files found.")
        return

    # Load history of already-processed file names to avoid re-ingesting the same JSON files.
    processed_files = load_processed_files()
    files_to_process: list[str] = []
    newly_processed_files: list[str] = []
    for file_path in file_paths:
        p = Path(file_path)
        if p.suffix.lower() == ".json":
            fname = extract_json_filename(file_path)
            if fname in processed_files:
                print(f"⚠️ Skipping already processed JSON file: {p.name}")
                continue
            files_to_process.append(file_path)
            newly_processed_files.append(fname)
        else:
            files_to_process.append(file_path)

    # Check if files already exist via SHA-256 hash or document_id
    if getattr(args, "force", False):
        db_files_to_process = files_to_process
    else:
        try:
            with get_db_connection(database_url) as conn, conn.cursor() as cur:
                db_files_to_process = []
                for file_path in files_to_process:
                    filename = Path(file_path).name
                    file_hash = (
                        compute_file_hash(file_path)
                        if Path(file_path).is_file()
                        else None
                    )
                    if check_document_exists(cur, filename, file_hash=file_hash):
                        print(
                            f"⚠️ Skipping already ingested file: {filename} (content unchanged)"
                        )
                    else:
                        db_files_to_process.append(file_path)
        except psycopg2.Error as e:
            print(
                f"⚠️ Could not verify existing documents in database ({e}). Proceeding with all "
                "files."
            )
            db_files_to_process = files_to_process

    if not db_files_to_process:
        print("All documents have already been ingested.")
        return

    documents = get_documents(db_files_to_process)
    # Attach file_hash to document metadata
    for doc in documents:
        src = doc.metadata.get("source")
        if src and Path(src).is_file():
            try:
                doc.metadata["file_hash"] = compute_file_hash(src)
            except Exception as exc:
                logger.debug("Could not compute file_hash for %s: %s", src, exc)

    chunks = split_chunks(documents)
    embeddings_model = get_embedding_model(openai_api_key)
    ingest_data(
        chunks,
        embeddings_model,
        database_url,
        default_roles=args.roles,
        batch_size=args.batch_size,
    )

    # Record newly processed JSON file names in the history file so they aren't repeated.
    if newly_processed_files:
        all_files = processed_files | set(newly_processed_files)
        save_processed_files(all_files)
        print(
            f"📝 History updated: {len(newly_processed_files)} "
            f"new file(s) tracked in {HISTORY_FILE}"
        )

    # Move ingested .json files to the sibling `imported` folder after DB insertion succeeds.
    for file_path in db_files_to_process:
        p = Path(file_path)
        if p.suffix.lower() == ".json" and p.exists():
            imported_dir = (
                (p.parent.parent / "imported")
                if p.parent.name.lower() == "output"
                else (p.parent / "imported")
            )
            imported_dir.mkdir(parents=True, exist_ok=True)
            p.replace(imported_dir / p.name)


if __name__ == "__main__":
    main()
