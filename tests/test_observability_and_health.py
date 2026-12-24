"""
tests/test_observability_and_health.py
--------------------------------------
Unit and API tests for /healthz, /readyz endpoints, Pydantic BaseSettings,
ObservabilityTracer metrics, and LLM response streaming generators.
"""

from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app.config import Settings
from app.db.llm import chat_completion_stream_sync
from app.main import app
from app.observability import ObservabilityTracer

client = TestClient(app)


def test_healthz_liveness_endpoint():
    """Verify /healthz returns 200 alive for container orchestrators."""
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["status"] == "alive"


def test_readyz_readiness_endpoint_success():
    """Verify /readyz returns 200 when database and vector extension are ready."""
    with patch("app.main.DatabaseManager.check_readiness", new_callable=AsyncMock) as mock_ready:
        mock_ready.return_value = {
            "database": "connected",
            "vector_extension": "available",
        }
        response = client.get("/readyz")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ready"
        assert data["database"] == "connected"
        assert data["vector_extension"] == "available"


def test_readyz_readiness_endpoint_failure():
    """Verify /readyz returns 503 when database connectivity fails."""
    with patch("app.main.DatabaseManager.check_readiness", new_callable=AsyncMock) as mock_ready:
        mock_ready.side_effect = ConnectionError("Could not reach postgres:5432")
        response = client.get("/readyz")
        assert response.status_code == 503
        assert "Service not ready" in response.json()["detail"]


def test_pydantic_base_settings_configuration():
    """Verify Pydantic BaseSettings loads environment variables and sets robust defaults."""
    custom_settings = Settings(
        DATABASE_URL="postgresql://user:pass@localhost:5432/test_db",
        REQUIRE_GOOGLE_AUTH=True,
        ENVIRONMENT="production",
        PORT=8000,
    )
    assert custom_settings.DATABASE_URL == "postgresql://user:pass@localhost:5432/test_db"
    assert custom_settings.REQUIRE_GOOGLE_AUTH is True
    assert custom_settings.ENVIRONMENT == "production"
    assert custom_settings.PORT == 8000


def test_observability_tracer_records_metrics_and_spans():
    """Verify ObservabilityTracer captures spans, retrieval metrics, and generation stats."""
    tracer = ObservabilityTracer(service_name="test-rag")

    with tracer.trace_span("vector_retrieval", {"roles": ["engineer"]}):
        tracer.record_retrieval(
            query="What is the architecture?",
            roles=["engineer"],
            result_count=3,
            duration_ms=12.5,
            mode="hybrid",
        )

    tracer.record_generation(
        model="gpt-5.4-mini",
        prompt_tokens=150,
        completion_tokens=45,
        duration_ms=250.0,
    )

    metrics = tracer.get_recent_metrics()
    assert len(metrics) >= 3
    events = [m.get("event") or m.get("operation") for m in metrics]
    assert "retrieval" in events
    assert "generation" in events
    assert "vector_retrieval" in events


def test_chat_completion_stream_sync_generator():
    """Verify chat_completion_stream_sync yields tokens suitable for st.write_stream offline."""
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    fake_chunks = [
        SimpleNamespace(choices=[]),
        SimpleNamespace(choices=[SimpleNamespace(delta=SimpleNamespace(content="Quarterly "))]),
        SimpleNamespace(choices=[SimpleNamespace(delta=SimpleNamespace(content=""))]),
        SimpleNamespace(choices=[SimpleNamespace(delta=SimpleNamespace(content="figures: $1M"))]),
    ]
    fake_client = MagicMock()
    fake_client.chat.completions.create.return_value = iter(fake_chunks)

    with patch(
        "app.db.llm._get_sync_chat_client_and_model",
        return_value=(fake_client, "gpt-5.4"),
    ):
        tokens = list(
            chat_completion_stream_sync("What are the quarterly figures?", model="gpt-5.4")
        )

    assert tokens == ["Quarterly ", "figures: $1M"]
    assert "".join(tokens).strip() == "Quarterly figures: $1M"
    fake_client.chat.completions.create.assert_called_once()


def test_observability_metrics_endpoint(monkeypatch):
    """Verify /api/v1/metrics/observability returns structured telemetry summary and recent traces.
    """
    from app.main import UserIdentity, get_current_user

    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user,
        lambda: UserIdentity(sub="obs-admin", roles=["admin"]),
    )
    response = client.get("/api/v1/metrics/observability")
    assert response.status_code == 200
    data = response.json()
    assert "summary" in data
    assert "recent_traces" in data
    assert "total_recorded_events" in data["summary"]
    assert "otel_active" in data["summary"]
    assert isinstance(data["recent_traces"], list)


def test_record_chat_interaction():
    """Verify record_chat_interaction records question and response into telemetry and metrics."""
    tracer = ObservabilityTracer(service_name="test-chat-rag")
    tracer.record_chat_interaction(
        question="What is the architecture?",
        answer="The architecture consists of PostgreSQL pgvector and FastAPI.",
        roles=["engineer"],
        duration_ms=45.2,
        model="gpt-5.4-mini",
    )
    summary = tracer.get_metrics_summary()
    assert summary["chat_interactions"] >= 1
    recent = tracer.get_recent_metrics(limit=5)
    interaction_events = [m for m in recent if m.get("event") == "chat_interaction"]
    assert len(interaction_events) >= 1
    assert interaction_events[0]["question"] == "What is the architecture?"
    assert "PostgreSQL" in interaction_events[0]["answer_preview"]


def test_otel_span_nesting_post_yield_attrs_and_chat_attributes():
    """Verify OTel spans use start_as_current_span, flush post-yield attributes,
    and attach rag.question and rag.answer as span attributes for Honeycomb/Jaeger."""
    from contextlib import contextmanager
    from unittest.mock import MagicMock

    created_spans: list[tuple[str, MagicMock]] = []

    class FakeOtelTracer:
        @contextmanager
        def start_as_current_span(self, name: str):
            span = MagicMock()
            created_spans.append((name, span))
            yield span

        def start_span(self, name: str):
            raise AssertionError(f"Expected start_as_current_span instead of start_span for {name}")

    obs = ObservabilityTracer(service_name="test-otel-parity")
    obs._otel_tracer = FakeOtelTracer()

    with obs.trace_span("HTTP POST /api/v1/query", {"http.method": "POST"}) as span_data:
        obs.record_generation("gpt-5.4-mini", 10, 20, 50.0)
        obs.record_chat_interaction(
            question="What is wisdom?",
            answer="Wisdom is rooted in humility.",
            roles=["engineer"],
            duration_ms=123.4,
            model="gpt-5.4-mini",
        )
        obs.record_rag_triad("What is wisdom?", "Wisdom is rooted in humility.", {"status": "PASS"})
        obs.record_retrieval_audit("user@example.com", ["engineer"], "abc", ["doc-1"], [0])
        span_data["attributes"]["http.status_code"] = 200
        span_data["attributes"]["http.duration_ms"] = 123.4

    span_map = dict(created_spans)
    assert set(span_map) == {
        "HTTP POST /api/v1/query",
        "gen_ai.chat",
        "rag_chat_completion",
        "rag_triad_evaluation",
        "rag_access_audit",
    }

    http_attrs = dict(
        call.args for call in span_map["HTTP POST /api/v1/query"].set_attribute.call_args_list
    )
    assert http_attrs["http.method"] == "POST"
    assert http_attrs["http.status_code"] == 200
    assert http_attrs["http.duration_ms"] == 123.4

    chat_attrs = dict(
        call.args for call in span_map["rag_chat_completion"].set_attribute.call_args_list
    )
    assert chat_attrs["rag.question"] == "What is wisdom?"
    assert chat_attrs["rag.answer"] == "Wisdom is rooted in humility."
    event_names = [
        call.args[0] for call in span_map["rag_chat_completion"].add_event.call_args_list
    ]
    assert "user_question" in event_names
    assert "ai_response" in event_names


def test_otel_exporter_parses_headers_and_service_name(monkeypatch):
    """Verify ObservabilityTracer respects OTEL_SERVICE_NAME and passes parsed
    OTEL_EXPORTER_OTLP_HEADERS to OTLPSpanExporter."""
    from unittest.mock import MagicMock

    captured: dict = {}

    class FakeExporter:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        def export(self, spans):
            return None

        def shutdown(self):
            return None

    monkeypatch.delenv("APPLICATIONINSIGHTS_CONNECTION_STRING", raising=False)
    monkeypatch.setenv("OTEL_ENABLED", "true")
    monkeypatch.setenv("OTEL_SERVICE_NAME", "custom-rag-service")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://api.honeycomb.io:443")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_INSECURE", "false")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_HEADERS", "x-honeycomb-team=test-key,x-extra=val")

    with (
        patch(
            "opentelemetry.exporter.otlp.proto.grpc.trace_exporter.OTLPSpanExporter",
            side_effect=FakeExporter,
        ),
        patch("opentelemetry.trace.set_tracer_provider"),
        patch("opentelemetry.trace.get_tracer", return_value=MagicMock()),
        patch("app.observability._attach_jaeger_error_handler"),
    ):
        obs = ObservabilityTracer()

    assert obs.service_name == "custom-rag-service"
    assert obs._otel_tracer is not None
    assert captured["endpoint"] == "https://api.honeycomb.io:443"
    assert captured["insecure"] is False
    assert captured["headers"] == {"x-honeycomb-team": "test-key", "x-extra": "val"}


