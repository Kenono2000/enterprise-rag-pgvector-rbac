from __future__ import annotations

import asyncio
import os
from openai import AsyncAzureOpenAI, AsyncOpenAI, OpenAI, AzureOpenAI
from dotenv import load_dotenv, find_dotenv

load_dotenv(find_dotenv(), override=False)

openai_api_key = os.getenv("OPENAI_API_KEY")
azure_openai_endpoint = os.getenv("AZURE_OPENAI_ENDPOINT")
azure_openai_api_key = os.getenv("AZURE_OPENAI_API_KEY")
azure_openai_api_version = os.getenv("AZURE_OPENAI_API_VERSION", "2024-06-01")

_openai_clients: dict[asyncio.AbstractEventLoop, AsyncOpenAI | AsyncAzureOpenAI] = {}


def is_azure_backend() -> bool:
    """Return True if Azure OpenAI should be used."""
    backend = os.getenv("RETRIEVAL_BACKEND", "").lower()
    return backend == "azure" and bool(azure_openai_endpoint and azure_openai_api_key)


def is_databricks_backend() -> bool:
    """Return True if Databricks Model Serving should be used."""
    backend = os.getenv("RETRIEVAL_BACKEND", "").lower()
    host = os.getenv("DATABRICKS_HOST")
    token = os.getenv("DATABRICKS_TOKEN")
    return backend in ("databricks", "databrick") and bool(host and token)


def is_gcp_backend() -> bool:
    """Return True if GCP / Gemini endpoint should be used."""
    backend = os.getenv("RETRIEVAL_BACKEND", "").lower()
    api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GCP_API_KEY")
    return backend in ("gcp", "google_cloud", "vertex") and bool(api_key)


def get_openai_client() -> AsyncOpenAI | AsyncAzureOpenAI | None:
    """Return an AsyncOpenAI or AsyncAzureOpenAI client scoped to the currently running event loop."""
    if is_azure_backend():
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop is not None:
            client = _openai_clients.get(loop)
            if client is None or client.is_closed() or isinstance(client, AsyncAzureOpenAI):
                client = AsyncAzureOpenAI(
                    azure_endpoint=azure_openai_endpoint,
                    api_key=azure_openai_api_key,
                    api_version=azure_openai_api_version,
                )
                _openai_clients[loop] = client
            return client

        return AsyncAzureOpenAI(
            azure_endpoint=azure_openai_endpoint,
            api_key=azure_openai_api_key,
            api_version=azure_openai_api_version,
        )

    if is_databricks_backend():
        host = os.getenv("DATABRICKS_HOST", "").rstrip("/")
        if not host.startswith("http"):
            host = f"https://{host}"
        base_url = f"{host}/serving-endpoints"
        token = os.getenv("DATABRICKS_TOKEN", "")
        return AsyncOpenAI(base_url=base_url, api_key=token)

    if is_gcp_backend():
        api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GCP_API_KEY", "")
        base_url = "https://generativelanguage.googleapis.com/v1beta/openai/"
        return AsyncOpenAI(base_url=base_url, api_key=api_key)

    if not openai_api_key:
        return None

    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop is not None:
        client = _openai_clients.get(loop)
        if client is None or client.is_closed() or isinstance(client, AsyncAzureOpenAI):
            client = AsyncOpenAI(api_key=openai_api_key)
            _openai_clients[loop] = client
        return client

    return AsyncOpenAI(api_key=openai_api_key)


def _get_embedding_model_or_deployment() -> str:
    if is_azure_backend():
        return os.getenv("AZURE_OPENAI_EMBEDDING_DEPLOYMENT", "text-embedding-3-small")
    if is_databricks_backend():
        return os.getenv("DATABRICKS_EMBEDDING_ENDPOINT", "databricks-bge-large-en")
    if is_gcp_backend():
        return os.getenv("GCP_EMBEDDING_MODEL", "text-embedding-3-small")
    return "text-embedding-3-small"


def _get_chat_model_or_deployment(default_model: str = "gpt-4o-mini") -> str:
    if is_azure_backend():
        return os.getenv("AZURE_OPENAI_CHAT_DEPLOYMENT", "gpt-4o-mini")
    if is_databricks_backend():
        return os.getenv("DATABRICKS_CHAT_ENDPOINT", "databricks-meta-llama-3-1-8b-instruct")
    if is_gcp_backend():
        return os.getenv("GCP_CHAT_MODEL", "gemini-3.8-flash")
    return default_model


async def generate_embedding(text: str, dimensions: int = 1536) -> list[float]:
    client = get_openai_client()
    if client:
        model = _get_embedding_model_or_deployment()
        # For standard OpenAI text-embedding-3-small, dimensions can be customized.
        # For Azure OpenAI, pass dimensions if supported or default to deployment behavior.
        kwargs = {"model": model, "input": text}
        if dimensions:
            kwargs["dimensions"] = dimensions
        response = await client.embeddings.create(**kwargs)
        return response.data[0].embedding

    # Mock embedding for local dev/testing
    return [0.01 * (i % 5) for i in range(dimensions)]


def get_active_chat_model(default_model: str = "gpt-4o-mini") -> str:
    """Return the resolved chat model or deployment name for the active backend."""
    return _get_chat_model_or_deployment(default_model)


def _supports_sampling_params(model: str) -> bool:
    """Return False for Anthropic Claude models (API 2026-10-21 rejects temperature/top_p/top_k with HTTP 400)."""
    return "claude" not in (model or "").lower()


async def chat_completion_with_usage(
    prompt: str,
    model: str = "gpt-4o-mini",
    temperature: float = 0.0,
) -> tuple[str, dict]:
    """Execute a chat completion and return ``(text, usage_metadata)``."""
    target_model = _get_chat_model_or_deployment(model)
    client = get_openai_client()
    if client:
        kwargs: dict = {
            "model": target_model,
            "messages": [{"role": "user", "content": prompt}],
        }
        if _supports_sampling_params(target_model):
            kwargs["temperature"] = temperature
        completion = await client.chat.completions.create(**kwargs)
        text = completion.choices[0].message.content or ""
        usage = getattr(completion, "usage", None)
        usage_meta = {
            "model": target_model,
            "prompt_tokens": getattr(usage, "prompt_tokens", None) or len(prompt.split()),
            "completion_tokens": getattr(usage, "completion_tokens", None) or len(text.split()),
        }
        return text, usage_meta

    mock_text = f"[Local Mock Response for]: {prompt[:50]}..."
    return mock_text, {
        "model": target_model,
        "prompt_tokens": len(prompt.split()),
        "completion_tokens": len(mock_text.split()),
    }


async def chat_completion(prompt: str, model: str = "gpt-4o-mini", temperature: float = 0.0) -> str:
    text, _ = await chat_completion_with_usage(prompt, model=model, temperature=temperature)
    return text


async def chat_completion_stream(prompt: str, model: str = "gpt-4o-mini", temperature: float = 0.0):
    """Async generator yielding LLM response tokens in real-time."""
    client = get_openai_client()
    if client:
        target_model = _get_chat_model_or_deployment(model)
        kwargs: dict = {
            "model": target_model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": True,
        }
        if _supports_sampling_params(target_model):
            kwargs["temperature"] = temperature
        stream = await client.chat.completions.create(**kwargs)
        async for chunk in stream:
            if not chunk.choices:
                continue
            content = chunk.choices[0].delta.content or ""
            if content:
                yield content
    else:
        # Mock streaming tokens for local dev and testing
        mock_text = f"[Local Mock Response for]: {prompt[:50]}..."
        for word in mock_text.split(" "):
            yield word + " "


def chat_completion_stream_sync(prompt: str, model: str = "gpt-4o-mini", temperature: float = 0.0):
    """Synchronous generator yielding LLM response tokens (compatible with st.write_stream)."""
    if is_azure_backend():
        sync_client = AzureOpenAI(
            azure_endpoint=azure_openai_endpoint,
            api_key=azure_openai_api_key,
            api_version=azure_openai_api_version,
        )
        target_model = _get_chat_model_or_deployment(model)
        kwargs: dict = {
            "model": target_model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": True,
        }
        if _supports_sampling_params(target_model):
            kwargs["temperature"] = temperature
        stream = sync_client.chat.completions.create(**kwargs)
        for chunk in stream:
            if not chunk.choices:
                continue
            content = chunk.choices[0].delta.content or ""
            if content:
                yield content
    elif openai_api_key:
        sync_client = OpenAI(api_key=openai_api_key)
        kwargs: dict = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": True,
        }
        if _supports_sampling_params(model):
            kwargs["temperature"] = temperature
        stream = sync_client.chat.completions.create(**kwargs)
        for chunk in stream:
            if not chunk.choices:
                continue
            content = chunk.choices[0].delta.content or ""
            if content:
                yield content
    else:
        mock_text = f"[Local Mock Response for]: {prompt[:50]}..."
        for word in mock_text.split(" "):
            yield word + " "
