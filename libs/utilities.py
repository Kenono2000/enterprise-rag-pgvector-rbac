__all__ = [
    "build_contextual_chunk_header",
    "compute_file_hash",
    "embed_chunks_with_retry",
    "expand_user_roles",
    "get_db_connection",
    "get_documents",
    "get_embedding_model",
    "get_llm",
    "get_ollama_host",
    "get_retry_attempts",
    "get_timeout_seconds",
    "load_config",
    "log_error",
    "quantize_to_halfvec",
    "remove_comments_and_docstrings",
    "rerank_candidates",
    "safe_calculate",
    "split_chunks",
    "summarize_document_context",
    "truncate_and_normalize",
]

import ast
import hashlib
import logging
import operator
import os
import re
import sys
from pathlib import Path
from typing import Union

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception as err:
        logging.getLogger(__name__).debug("stdout reconfigure skipped: %s", err)
if sys.stderr and hasattr(sys.stderr, "reconfigure"):
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception as err:
        logging.getLogger(__name__).debug("stderr reconfigure skipped: %s", err)

import warnings

import numpy as np
import openai
import psycopg2
from dotenv import load_dotenv

with warnings.catch_warnings():
    warnings.filterwarnings(
        "ignore", category=DeprecationWarning, message=r".*langchain-community.*"
    )
    from langchain_community.document_loaders import (
        Docx2txtLoader,
        PyMuPDFLoader,
        PyPDFLoader,
        TextLoader,
    )
from langchain_core.documents import Document
from langchain_openai import ChatOpenAI, OpenAIEmbeddings
from langchain_text_splitters import RecursiveCharacterTextSplitter
from tenacity import (
    RetryCallState,
    retry,
    retry_if_exception,
    stop_after_attempt,
    wait_exponential,
)

ROLE_HIERARCHY = {
    "admin": ["admin", "executive", "finance_analyst", "engineering"],
    "finance_lead": ["finance_lead", "finance_analyst"],
    "engineering": ["engineering"],
}

_SAFE_OPERATORS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.Pow: operator.pow,
    ast.USub: operator.neg,
}

_DOCSTRING_PATTERN = re.compile(r'"""[\s\S]*?"""')


def expand_user_roles(raw_roles: list[str]) -> list[str]:
    expanded = set()
    for role in raw_roles:
        expanded.update(ROLE_HIERARCHY.get(role, [role]))
    return list(expanded)


def compute_file_hash(file_path: Union[str, Path]) -> str:
    """
    Compute SHA-256 hash of a file in 64KB chunks for memory efficiency.
    Used for cryptographic de-duplication in the ingestion pipeline.
    """
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def truncate_and_normalize(
    embedding: Union[list[float], "np.ndarray"], target_dim: int = 1536
) -> list[float]:
    vec = np.asarray(embedding[:target_dim], dtype=np.float32)
    norm = np.linalg.norm(vec)
    if norm == 0.0:
        return vec.tolist()
    normalized_vec = vec / norm
    return normalized_vec.tolist()


def quantize_to_halfvec(
    embedding: Union[list[float], "np.ndarray"],
    target_dim: int = 1536,
) -> list[float]:
    """
    Truncate to Matryoshka target_dim (1536), L2-normalize, and quantize to IEEE 754
    16-bit half-precision float (`np.float16` / pgvector `halfvec(1536)`) for 50% RAM savings.
    """
    normalized = truncate_and_normalize(embedding, target_dim=target_dim)
    half_vec = np.asarray(normalized, dtype=np.float16)
    return [round(float(v), 6) for v in half_vec.tolist()]


def summarize_document_context(text: str, max_chars: int = 180) -> str:
    """
    Extract a concise, deterministic document-level contextual summary from raw document text
    (first heading + key opening proposition) for Anthropic Contextual Retrieval headers.
    """
    if not text or not text.strip():
        return "Enterprise knowledge base document."

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    heading = ""
    body_parts: list[str] = []

    for ln in lines:
        if ln.startswith("#") and not heading:
            heading = ln.lstrip("#").strip()
        elif not ln.startswith("|") and not ln.startswith("---"):
            body_parts.append(ln)
            if sum(len(p) for p in body_parts) >= max_chars:
                break

    body_text = " ".join(body_parts).strip()
    if heading and body_text:
        combined = f"{heading} — {body_text}"
    elif heading:
        combined = heading
    else:
        combined = body_text or lines[0]

    combined = re.sub(r"\s+", " ", combined).strip()
    if len(combined) > max_chars:
        return combined[: max_chars - 3].rstrip() + "..."
    return combined


def build_contextual_chunk_header(
    document_id: str,
    doc_summary: str,
    section_heading: str | None = None,
) -> str:
    """
    Construct a standardized Anthropic Contextual Chunk Header to prepend to chunk text
    before embedding and BM25/tsvector indexing, elevating Context Precision > 0.90.
    """
    sec = f" | Section: {section_heading}" if section_heading else ""
    return f"[Document Context: {document_id}{sec} | Summary: {doc_summary}]"


def load_config(env_path: str | None = None) -> tuple[str, str]:
    if env_path is None:
        env_path = str(Path(__file__).parent / ".env")
    load_dotenv(env_path)
    openai_api_key = os.getenv("OPENAI_API_KEY", "")
    database_url = os.getenv("DATABASE_URL", "")
    if not openai_api_key:
        raise ValueError("OPENAI_API_KEY missing from .env.")
    if not database_url:
        raise ValueError("DATABASE_URL missing from .env.")
    return openai_api_key, database_url


def get_documents(file_paths: list[str]) -> list[Document]:
    print(f"📄 Loading {len(file_paths)} document(s)...")
    documents = []
    for file_path in file_paths:
        try:
            suffix = Path(file_path).suffix.lower()
            if suffix == ".pdf":
                try:
                    loader = PyPDFLoader(file_path)
                    documents.extend(loader.load())
                except Exception as pdf_err:
                    try:
                        loader = PyMuPDFLoader(file_path)
                        documents.extend(loader.load())
                    except Exception as fallback_err:
                        raise pdf_err from fallback_err
            elif suffix in {".md", ".markdown", ".txt"}:
                try:
                    loader = TextLoader(file_path, encoding="utf-8")
                    documents.extend(loader.load())
                except Exception:
                    text = Path(file_path).read_text(encoding="utf-8", errors="replace")
                    documents.append(
                        Document(page_content=text, metadata={"source": str(file_path)})
                    )
            elif suffix == ".docx":
                try:
                    loader = Docx2txtLoader(file_path)
                    documents.extend(loader.load())
                except (ImportError, ModuleNotFoundError):
                    import docx

                    doc = docx.Document(file_path)
                    content_parts = [p.text for p in doc.paragraphs if p.text.strip()]
                    for table in doc.tables:
                        for row in table.rows:
                            row_text = " | ".join(
                                cell.text.strip()
                                for cell in row.cells
                                if cell.text.strip()
                            )
                            if row_text:
                                content_parts.append(row_text)
                    text = "\n\n".join(content_parts)
                    documents.append(
                        Document(page_content=text, metadata={"source": file_path})
                    )
            elif suffix == ".json":
                try:
                    import json

                    data = json.loads(Path(file_path).read_text(encoding="utf-8"))
                    items = (
                        data.get("scraped", [])
                        if isinstance(data, dict)
                        and isinstance(data.get("scraped"), list)
                        else (
                            [data]
                            if isinstance(data, dict)
                            else (data if isinstance(data, list) else [])
                        )
                    )
                    file_hash = compute_file_hash(file_path)
                    hash_assigned = False
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        body = item.get("body", "")
                        if not body:
                            continue
                        metadata = {
                            "source": item.get("url", file_path),
                            "title": item.get("title", ""),
                            "author": item.get("author", ""),
                        }
                        if not hash_assigned:
                            metadata["file_hash"] = file_hash
                            hash_assigned = True
                        documents.append(Document(page_content=body, metadata=metadata))
                except Exception as e:
                    print(f"⚠️ Failed to load JSON {file_path}: {e}")
                    continue
            else:
                print(f"⚠️ Skipping unsupported file: {file_path}")
                continue
            print(f"  [✓] Loaded {file_path}")
        except Exception as e:
            print(f"❌ Failed to load {file_path}: {e}")
    return documents


def split_chunks(
    documents: list[Document],
    chunk_size: int = 800,
    chunk_overlap: int = 100,
    separators: list[str] | None = None,
    use_tokens: bool = True,
    prepend_contextual_headers: bool = True,
) -> list[Document]:
    """
    Split documents into semantic boundary chunks with token limits (512–800 tokens, 10–15% overlap)
    preserving markdown and table structures.
    Pre-calculates parent document summaries and prepends Contextual Chunk Headers
    (`[Document Context: <id> | Section: <sec> | Summary: <summary>]`) to elevate
    RAG Context Precision > 0.90 across multi-document queries.
    Attaches page, chunk_index, source, document_id, doc_summary, and contextual_header
    to each chunk.
    """
    if separators is None:
        # Markdown-table aware: keep `|---|` alignment rows and row separators
        # intact so a single table row/header never straddles two chunks.
        separators = [
            "\n## ",
            "\n### ",
            "\n#### ",
            "\n\n",
            "\n|---|",
            "\n|",
            "\n",
            " ",
            "",
        ]
    if use_tokens:
        try:
            tokenizer_model = (os.getenv("EMBEDDING_MODEL") or "").strip()
            if not tokenizer_model:
                raise ValueError("EMBEDDING_MODEL is not set in .env")
            text_splitter = RecursiveCharacterTextSplitter.from_tiktoken_encoder(
                model_name=tokenizer_model,
                chunk_size=chunk_size,
                chunk_overlap=chunk_overlap,
                separators=separators,
            )
        except Exception:
            text_splitter = RecursiveCharacterTextSplitter(
                chunk_size=chunk_size * 4,
                chunk_overlap=chunk_overlap * 4,
                separators=separators,
            )
    else:
        text_splitter = RecursiveCharacterTextSplitter(
            chunk_size=chunk_size,
            chunk_overlap=chunk_overlap,
            separators=separators,
        )

    # Pre-compute parent document summaries keyed by source path / document_id
    doc_summaries: dict[str, str] = {}
    for doc in documents:
        src = str(doc.metadata.get("source", "document"))
        if src not in doc_summaries:
            explicit_summary = doc.metadata.get("summary") or doc.metadata.get(
                "doc_summary"
            )
            doc_summaries[src] = (
                str(explicit_summary).strip()
                if explicit_summary
                else summarize_document_context(doc.page_content)
            )

    chunks = text_splitter.split_documents(documents)

    # Attach chunk metadata: page, chunk_index, source, document_id, chunk_id, and contextual
    # headers
    doc_chunk_counters: dict[str, int] = {}
    active_section_by_source: dict[str, str | None] = {}
    for chunk in chunks:
        src = str(chunk.metadata.get("source", "document"))
        p = Path(src)
        doc_id = str(chunk.metadata.get("document_id") or p.stem)
        idx = doc_chunk_counters.get(src, 0)
        doc_chunk_counters[src] = idx + 1

        raw_content = chunk.page_content
        # Detect markdown heading inside chunk if present
        heading_match = re.search(r"^(#{1,4})\s+(.+)$", raw_content, flags=re.MULTILINE)
        if heading_match:
            active_section_by_source[src] = heading_match.group(2).strip()
        section_heading = active_section_by_source.get(src)

        doc_summary = doc_summaries.get(src) or summarize_document_context(raw_content)
        header = build_contextual_chunk_header(
            document_id=doc_id,
            doc_summary=doc_summary,
            section_heading=section_heading,
        )

        chunk.metadata["document_id"] = doc_id
        chunk.metadata["source"] = src
        chunk.metadata["chunk_index"] = idx
        chunk.metadata["chunk_id"] = f"{doc_id}_chunk_{idx + 1}"
        chunk.metadata["doc_summary"] = doc_summary
        chunk.metadata["contextual_header"] = header
        chunk.metadata["raw_content"] = raw_content
        if section_heading:
            chunk.metadata["section_heading"] = section_heading
        if "page" not in chunk.metadata:
            chunk.metadata["page"] = chunk.metadata.get("page_number", 1)

        if prepend_contextual_headers and not raw_content.startswith(
            "[Document Context:"
        ):
            chunk.page_content = f"{header}\n{raw_content}"

    print(f"✂️ Created {len(chunks)} text chunks.")
    return chunks


def _is_retryable_embedding_error(exc: BaseException) -> bool:
    """Determine if an embedding API exception is transient (429 rate limit or 5xx server error)."""
    if isinstance(
        exc,
        (
            openai.RateLimitError,
            openai.APIConnectionError,
            openai.InternalServerError,
            openai.APITimeoutError,
        ),
    ):
        return True
    status_code = getattr(exc, "status_code", None) or getattr(exc, "http_status", None)
    if status_code in (429, 500, 502, 503, 504):
        return True
    err_msg = str(exc).lower()
    return (
        "429" in err_msg
        or "rate limit" in err_msg
        or "503" in err_msg
        or "timeout" in err_msg
    )


def _retry_wait(retry_state: "RetryCallState") -> float:
    """Wait for the OpenAI-suggested Retry-After seconds on 429, else exponential backoff."""
    exc = retry_state.outcome.exception() if retry_state.outcome else None
    if exc is not None:
        response = getattr(exc, "response", None) or getattr(exc, "http_response", None)
        if response is not None:
            retry_after = response.headers.get("Retry-After") or response.headers.get(
                "retry-after"
            )
            if retry_after:
                try:
                    return float(retry_after)
                except ValueError:
                    pass
    return wait_exponential(multiplier=1, min=2, max=60)(retry_state)


@retry(
    retry=retry_if_exception(_is_retryable_embedding_error),
    wait=_retry_wait,
    stop=stop_after_attempt(5),
    reraise=True,
)
def _embed_batch_with_retry(
    batch: list[str], model: OpenAIEmbeddings
) -> list[list[float]]:
    return model.embed_documents(batch)


def embed_chunks_with_retry(
    texts: list[str],
    embeddings_model: OpenAIEmbeddings,
    batch_size: int = 64,
) -> list[list[float]]:
    """
    Batch chunk embeddings (64–128 items per call) with exponential backoff
    via tenacity for rate limits (429/503).
    """
    if not texts:
        return []
    embeddings: list[list[float]] = []
    total_batches = (len(texts) + batch_size - 1) // batch_size
    print(
        f"🚀 Generating embeddings for {len(texts)} chunks across {total_batches} batches (batch_"
        f"size={batch_size})..."
    )
    for i in range(0, len(texts), batch_size):
        batch = texts[i : i + batch_size]
        batch_embs = _embed_batch_with_retry(batch, embeddings_model)
        embeddings.extend(batch_embs)
    return embeddings


def get_embedding_model(api_key: str) -> OpenAIEmbeddings:
    model = (os.getenv("EMBEDDING_MODEL") or "").strip()
    if not model:
        raise ValueError(
            "EMBEDDING_MODEL is not set in .env (no hard-coded model defaults)."
        )
    return OpenAIEmbeddings(model=model, dimensions=1536, openai_api_key=api_key)


def rerank_candidates(
    query: str,
    candidates: list[dict],
    top_k: int = 5,
    cross_encoder_model: str | None = None,
) -> list[dict]:
    """
    Support optional cross-encoder re-ranking on top candidates.
    If a cross-encoder model is specified and available, scores candidates with it;
    otherwise applies robust deterministic fusion (combining lexical query overlap,
    semantic similarity, and reciprocal rank).
    """
    if not candidates:
        return []

    if cross_encoder_model:
        try:
            from sentence_transformers import CrossEncoder

            model = CrossEncoder(cross_encoder_model)
            pairs = [[query, c.get("content", "")] for c in candidates]
            scores = model.predict(pairs)
            for c, score in zip(candidates, scores, strict=False):
                c["rerank_score"] = float(score)
            return sorted(candidates, key=lambda x: x["rerank_score"], reverse=True)[
                :top_k
            ]
        except Exception as exc:
            logging.getLogger(__name__).warning(
                "Cross-encoder model unavailable, applying fallback: %s", exc
            )

    # Deterministic hybrid scoring combining lexical token match, similarity, and RRF
    query_terms = set(re.findall(r"\w+", query.lower()))
    for c in candidates:
        content_terms = set(re.findall(r"\w+", c.get("content", "").lower()))
        term_overlap = len(query_terms & content_terms) / max(1, len(query_terms))
        base_sim = float(c.get("similarity", 0.0))
        rrf = float(c.get("rrf_score", 0.0))
        c["rerank_score"] = round(base_sim * 0.5 + term_overlap * 0.35 + rrf * 0.15, 4)

    return sorted(candidates, key=lambda x: x["rerank_score"], reverse=True)[:top_k]


def get_llm(
    api_key: str, model: str | None = None, temperature: float = 0.0
) -> ChatOpenAI:
    resolved_model = (model or os.getenv("LLM_CHAT_MODEL") or "").strip()
    if not resolved_model:
        raise ValueError(
            "LLM_CHAT_MODEL is not set in .env (no hard-coded model defaults)."
        )
    return ChatOpenAI(model=resolved_model, temperature=temperature, openai_api_key=api_key)


def get_db_connection(database_url: str, timeout: int = 30):
    return psycopg2.connect(database_url, connect_timeout=timeout)


# --- Ollama utilities (extracted from py-scripts/ollama-models.py) ---------


def get_ollama_host(cli_host: str | None = None) -> str:
    """Return the Ollama host, preferring a CLI override, then the environment, then localhost."""
    host = cli_host or os.getenv("OLLAMA_HOST", "http://localhost:11434")
    return host.rstrip("/")


def get_timeout_seconds(default: int = 60) -> int:
    """Return the per-request timeout from the environment or a safer default."""
    raw_value = os.getenv("OLLAMA_TIMEOUT_SECONDS", str(default))
    try:
        timeout = int(raw_value)
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        return timeout
    except (TypeError, ValueError):
        print(
            f"[WARN] Invalid OLLAMA_TIMEOUT_SECONDS='{raw_value}'. Using default {default} seconds."
        )
        return default


def get_retry_attempts(default: int = 1) -> int:
    """Return how many times a timed-out request should be retried."""
    raw_value = os.getenv("OLLAMA_RETRY_ATTEMPTS", str(default))
    try:
        attempts = int(raw_value)
        if attempts <= 0:
            raise ValueError("retry attempts must be positive")
        return attempts
    except (TypeError, ValueError):
        print(
            f"[WARN] Invalid OLLAMA_RETRY_ATTEMPTS='{raw_value}'. Using default {default} attempt."
        )
        return default


# --- Logging utility (extracted from py-pgvector-local/api.py) -------------


def log_error(stage: str, error: Exception) -> None:
    """Log an error message with stage context and traceback."""
    import traceback

    print(f"[ERROR] {stage}: {error}")
    traceback.print_exc()


def safe_calculate(expression: str) -> str:
    """Evaluate a mathematical expression safely using AST parsing.
    Supports: +, -, *, /, ** and parentheses.
    """
    try:
        tree = ast.parse(expression.strip(), mode="eval")

        def _eval(node):
            match node:
                case ast.Constant(value=v) if isinstance(v, int | float):
                    return v
                case ast.BinOp(left=left, op=op, right=right) if (
                    type(op) in _SAFE_OPERATORS
                ):
                    return _SAFE_OPERATORS[type(op)](_eval(left), _eval(right))
                case ast.UnaryOp(op=op, operand=operand) if type(op) in _SAFE_OPERATORS:
                    return _SAFE_OPERATORS[type(op)](_eval(operand))
                case _:
                    raise ValueError(f"Unsupported expression: {ast.dump(node)}")

        result = _eval(tree.body)
        return str(result)
    except (ValueError, ZeroDivisionError, SyntaxError) as e:
        return f"Error evaluating expression: {e}"


def remove_comments_and_docstrings(filepath: str) -> None:
    """Remove comments and docstrings from a source code file."""
    if not os.path.exists(filepath):
        print(f"File not found: {filepath}")
        return
    with open(filepath, "r", encoding="utf-8") as file:
        content = file.read()
    content = _DOCSTRING_PATTERN.sub("", content)
    content = re.sub(r"--.*", "", content)
    content = re.sub(r"#.*", "", content)
    lines = [line for line in content.split("\n") if line.strip()]
    with open(filepath, "w", encoding="utf-8") as file:
        file.write("\n".join(lines))
    print(f"Cleaned: {filepath}")
