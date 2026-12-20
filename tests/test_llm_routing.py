"""Unit tests for multi-provider chat model routing in app/db/llm.py."""

from __future__ import annotations

import pytest

from app.db import llm


def test_gemini_model_routes_to_gemini_endpoint_even_on_pgvector_backend(monkeypatch):
    """Explicit gemini-* models must route to Gemini's OpenAI-compatible endpoint."""
    monkeypatch.setenv("RETRIEVAL_BACKEND", "pgvector")
    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-key")
    monkeypatch.setattr(llm, "openai_api_key", "test-openai-key")

    client, target_model = llm._get_chat_client_and_model("gemini-3.8-flash")
    assert client is not None
    assert target_model == "gemini-3.8-flash"
    assert str(client.base_url).startswith(llm.GEMINI_OPENAI_BASE_URL)


def test_gemini_model_without_gemini_key_raises_when_openai_key_present(monkeypatch):
    """Missing GEMINI_API_KEY should fail fast rather than sending Gemini to OpenAI."""
    monkeypatch.setenv("RETRIEVAL_BACKEND", "pgvector")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GCP_API_KEY", raising=False)
    monkeypatch.setattr(llm, "openai_api_key", "test-openai-key")

    with pytest.raises(ValueError, match="GEMINI_API_KEY"):
        llm._get_chat_client_and_model("gemini-3.8-flash")


def test_openai_model_routes_to_openai_even_on_gcp_backend(monkeypatch):
    """Explicit gpt-* models must route to OpenAI even when RETRIEVAL_BACKEND=gcp."""
    monkeypatch.setenv("RETRIEVAL_BACKEND", "gcp")
    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-key")
    monkeypatch.setattr(llm, "openai_api_key", "test-openai-key")

    client, target_model = llm._get_chat_client_and_model("gpt-5.4-mini")
    assert client is not None
    assert target_model == "gpt-5.4-mini"
    assert "generativelanguage.googleapis.com" not in str(client.base_url)


def test_sync_gemini_routing_and_offline_mock_fallback(monkeypatch):
    """Sync helper routes Gemini when key exists and falls back to mock without keys."""
    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-key")
    sync_client, target_model = llm._get_sync_chat_client_and_model("gemini-3.8-flash")
    assert sync_client is not None
    assert target_model == "gemini-3.8-flash"
    assert str(sync_client.base_url).startswith(llm.GEMINI_OPENAI_BASE_URL)

    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GCP_API_KEY", raising=False)
    monkeypatch.setattr(llm, "openai_api_key", None)
    mock_client, mock_model = llm._get_sync_chat_client_and_model("gemini-3.8-flash")
    assert mock_client is None
    assert mock_model == "gemini-3.8-flash"
