"""
app/observability.py
--------------------
Enterprise Observability and Tracing module.
Tracks retrieval latency, candidate counts, token usage, and retrieval precision.
Integrates with OpenTelemetry when configured, with structured metrics fallback.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import time
from contextlib import contextmanager
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

logger = logging.getLogger("enterprise_rag.observability")
_OTLP_UNREACHABLE_WARNED: set[str] = set()


def _is_local_endpoint(endpoint: str) -> bool:
    """Return True if the OTLP endpoint points at a loopback/local host."""
    try:
        host = (urlparse(endpoint).hostname or "").lower()
    except ValueError:
        return False
    return host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}  # noqa: S104


def _endpoint_reachable(endpoint: str, timeout: float = 0.5) -> bool:
    """Quick TCP preflight so a missing local collector doesn't spam export retries."""
    parsed = urlparse(endpoint)
    host = parsed.hostname
    if not host:
        return False
    port = parsed.port or (443 if parsed.scheme in {"https", "grpcs"} else 4317)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _attach_jaeger_error_handler(tracer: Any) -> None:
    """Attach a logging handler that forwards ERROR+ logs to Jaeger via OTel spans."""
    root_logger = logging.getLogger()
    if any(isinstance(h, _JaegerSpanLogHandler) for h in root_logger.handlers):
        return
    root_logger.addHandler(_JaegerSpanLogHandler(tracer))


class _JaegerSpanLogHandler(logging.Handler):
    """Forward Python ERROR+ log records to the active OTel span or a new error span."""

    def __init__(self, tracer: Any):
        super().__init__(level=logging.ERROR)
        self._tracer = tracer

    def emit(self, record: logging.LogRecord) -> None:
        if record.name.startswith("opentelemetry."):
            return
        try:
            from opentelemetry import trace
            from opentelemetry.trace import StatusCode

            msg = self.format(record)
            attrs = {
                "log.level": record.levelname,
                "log.logger": record.name,
                "log.message": msg[:1000],
            }
            span = trace.get_current_span()
            if span and span.is_recording():
                span.add_event("error.log", attributes=attrs)
                span.set_status(StatusCode.ERROR, msg[:256])
                if record.exc_info and record.exc_info[1]:
                    span.record_exception(record.exc_info[1])
            elif self._tracer is not None:
                start_ns = time.time_ns()
                err_span = self._tracer.start_span(f"error.log: {record.name}", start_time=start_ns)
                try:
                    err_span.set_attributes(attrs)
                    err_span.set_status(StatusCode.ERROR, msg[:256])
                    if record.exc_info and record.exc_info[1]:
                        err_span.record_exception(record.exc_info[1])
                finally:
                    err_span.end(end_time=max(time.time_ns(), start_ns + 1))
        except Exception:  # noqa: S110
            pass


class ObservabilityTracer:
    """
    Centralized observability tracer for Enterprise RAG.
    Records structured execution metrics, latency, and token consumption.
    Integrates directly with OpenTelemetry (OTel) when enabled, with structured metrics fallback.
    """

    def __init__(self, service_name: str = "enterprise-rag-pgvector-rbac"):
        env_service = os.getenv("OTEL_SERVICE_NAME", "").strip()
        self.service_name = (
            env_service
            if (service_name == "enterprise-rag-pgvector-rbac" and env_service)
            else service_name
        )
        self._metrics: List[Dict[str, Any]] = []
        self._otel_tracer = None

        # Check if Azure Application Insights or OpenTelemetry is configured
        appinsights_connection = os.getenv("APPLICATIONINSIGHTS_CONNECTION_STRING")
        if appinsights_connection:
            try:
                from azure.monitor.opentelemetry import configure_azure_monitor
                from opentelemetry import trace
                configure_azure_monitor(connection_string=appinsights_connection)
                self._otel_tracer = trace.get_tracer(self.service_name)
                logger.info(
                    "Azure Application Insights OpenTelemetry initialized for service: %s",
                    self.service_name
                )
            except Exception as exc:
                logger.warning(
                    "Azure Application Insights setup failed (%s); "
                    "falling back to standard tracer.",
                    exc,
                )

        if not self._otel_tracer and os.getenv("OTEL_ENABLED", "false").lower() == "true":
            try:
                from opentelemetry import trace
                from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import (
                    OTLPSpanExporter,
                )
                from opentelemetry.sdk.resources import Resource
                from opentelemetry.sdk.trace import TracerProvider
                from opentelemetry.sdk.trace.export import BatchSpanProcessor

                resource = Resource.create({"service.name": self.service_name})
                provider = TracerProvider(resource=resource)

                endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:4317")
                insecure = os.getenv("OTEL_EXPORTER_OTLP_INSECURE", "true").lower() == "true"
                headers_raw = os.getenv("OTEL_EXPORTER_OTLP_HEADERS", "").strip()
                headers: Dict[str, str] = {}
                if headers_raw:
                    for item in headers_raw.split(","):
                        if "=" in item:
                            hk, hv = item.split("=", 1)
                            hk = hk.strip()
                            if hk:
                                headers[hk] = hv.strip()
                if (insecure or _is_local_endpoint(endpoint)) and not _endpoint_reachable(endpoint):
                    if endpoint not in _OTLP_UNREACHABLE_WARNED:
                        _OTLP_UNREACHABLE_WARNED.add(endpoint)
                        logger.warning(
                            "OpenTelemetry OTLP collector unreachable at %s; OTLP span export "
                            "disabled (structured logging remains active).",
                            endpoint,
                        )
                else:
                    exporter_kwargs: Dict[str, Any] = {
                        "endpoint": endpoint,
                        "insecure": insecure,
                    }
                    if headers:
                        exporter_kwargs["headers"] = headers
                    otlp_exporter = OTLPSpanExporter(**exporter_kwargs)

                    provider.add_span_processor(BatchSpanProcessor(otlp_exporter))
                    trace.set_tracer_provider(provider)
                    self._otel_tracer = trace.get_tracer(self.service_name)
                    _attach_jaeger_error_handler(self._otel_tracer)
                    logger.info(
                        "OpenTelemetry OTLP Tracer initialized for service: %s -> %s",
                        self.service_name,
                        endpoint
                    )
            except Exception as exc:
                logger.warning(
                    "OpenTelemetry OTLP setup failed (%s); using structured metric logging.",
                    exc
                )


    @contextmanager
    def trace_span(self, operation: str, attributes: Optional[Dict[str, Any]] = None):
        """Context manager to measure latency and track execution status."""
        attrs = attributes.copy() if attributes else {}
        start_time = time.perf_counter()
        span_data = {
            "operation": operation,
            "start_time": time.time(),
            "attributes": attrs,
            "status": "ok",
        }
        otel_cm = None
        otel_span = None
        if self._otel_tracer:
            try:
                otel_cm = self._otel_tracer.start_as_current_span(operation)
                otel_span = otel_cm.__enter__()
                for k, v in attrs.items():
                    otel_span.set_attribute(
                        str(k), v if isinstance(v, (bool, int, float, str)) else str(v)
                    )
            except Exception:
                otel_cm = None
                otel_span = None

        exc_info: tuple[Any, Any, Any] = (None, None, None)
        try:
            yield span_data
        except Exception as exc:
            span_data["status"] = "error"
            span_data["error"] = str(exc)
            exc_info = (type(exc), exc, exc.__traceback__)
            if otel_span:
                otel_span.record_exception(exc)
            logger.error("Span error in operation '%s': %s", operation, exc)
            raise
        finally:
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            span_data["duration_ms"] = elapsed_ms
            if otel_span:
                try:
                    for k, v in span_data["attributes"].items():
                        otel_span.set_attribute(
                            str(k), v if isinstance(v, (bool, int, float, str)) else str(v)
                        )
                except Exception:  # noqa: S110
                    pass
            if otel_cm is not None:
                try:
                    otel_cm.__exit__(*exc_info)
                except Exception:  # noqa: S110
                    pass
            logger.info(
                "TRACE span='%s' duration=%.2fms status='%s' attrs=%s",
                operation,
                elapsed_ms,
                span_data["status"],
                span_data["attributes"],
            )
            self._metrics.append(span_data)
            # Keep bounded memory
            if len(self._metrics) > 1000:
                self._metrics.pop(0)

    def record_retrieval(
        self,
        query: str,
        roles: List[str],
        result_count: int,
        duration_ms: float,
        mode: str = "hybrid_rrf",
    ) -> None:
        """Record vector and full-text retrieval statistics."""
        data = {
            "event": "retrieval",
            "query_preview": query[:60],
            "roles": roles,
            "result_count": result_count,
            "duration_ms": duration_ms,
            "mode": mode,
            "timestamp": time.time(),
        }
        self._metrics.append(data)
        logger.info(
            "RETRIEVAL mode=%s count=%d latency=%.2fms roles=%s",
            mode,
            result_count,
            duration_ms,
            roles
        )

    def record_generation(
        self,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        duration_ms: float,
    ) -> None:
        """Record LLM token consumption and latency."""
        data = {
            "event": "generation",
            "model": model,
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
            "duration_ms": duration_ms,
            "timestamp": time.time(),
        }
        self._metrics.append(data)
        logger.info(
            "GENERATION model=%s tokens=%d latency=%.2fms",
            model,
            prompt_tokens + completion_tokens,
            duration_ms,
        )

        if self._otel_tracer:
            try:
                with self._otel_tracer.start_as_current_span("gen_ai.chat") as span:
                    span.set_attribute("gen_ai.operation.name", "chat")
                    span.set_attribute("gen_ai.request.model", model)
                    span.set_attribute("gen_ai.usage.input_tokens", prompt_tokens)
                    span.set_attribute("gen_ai.usage.output_tokens", completion_tokens)
            except Exception as exc:
                logger.debug("Failed exporting generation to OTel: %s", exc)

    def record_chat_interaction(
        self,
        question: str,
        answer: str,
        roles: List[str],
        duration_ms: float,
        model: Optional[str] = None,
    ) -> None:
        """Capture user question and AI response in Jaeger spans, tags, and events."""
        if model is None:
            from app.db.llm import get_active_chat_model

            model = get_active_chat_model()
        data = {
            "event": "chat_interaction",
            "question": question,
            "answer_preview": answer[:120],
            "roles": roles,
            "model": model,
            "duration_ms": duration_ms,
            "timestamp": time.time(),
        }
        self._metrics.append(data)
        logger.info(
            "CHAT INTERACTION roles=%s latency=%.2fms",
            roles,
            duration_ms,
        )

        if self._otel_tracer:
            try:
                with self._otel_tracer.start_as_current_span("rag_chat_completion") as span:
                    span.set_attribute("gen_ai.operation.name", "chat")
                    span.set_attribute("gen_ai.request.model", model)
                    span.set_attribute("rag.roles", ",".join(roles))
                    span.set_attribute("rag.model", model)
                    span.set_attribute("rag.duration_ms", duration_ms)
                    span.set_attribute("rag.question", question)
                    span.set_attribute("rag.answer", answer)
                    span.add_event("user_question", {"content": question})
                    span.add_event("ai_response", {"content": answer})
            except Exception as exc:
                logger.debug("Failed exporting chat interaction to OTel: %s", exc)

    def record_mcp_tool_execution(
        self,
        tool_name: str,
        parameters: Dict[str, Any],
        result: str,
        roles: Optional[List[str]],
        duration_ms: float,
        error: Optional[str] = None,
    ) -> None:
        """Capture MCP tool invocations, parameters, and responses in Jaeger spans, tags, and
        events."""
        data = {
            "event": "mcp_tool_execution",
            "tool_name": tool_name,
            "roles": roles or [],
            "duration_ms": duration_ms,
            "status": "error" if error else "ok",
            "error": error,
            "timestamp": time.time(),
        }
        self._metrics.append(data)
        logger.info(
            "MCP TOOL EXECUTION tool=%s roles=%s duration=%.2fms status=%s",
            tool_name,
            roles,
            duration_ms,
            data["status"]
        )

        if self._otel_tracer:
            try:
                capture_content = (
                    os.getenv("OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT")
                    or os.getenv("OTEL_GENAI_CAPTURE_CONTENT", "false")
                ).lower() == "true"
                span_name = f"mcp_tool.{tool_name}"
                with self._otel_tracer.start_as_current_span(span_name) as span:
                    span.set_attribute("gen_ai.operation.name", "execute_tool")
                    span.set_attribute("gen_ai.tool.name", tool_name)
                    span.set_attribute("mcp.method.name", "tools/call")
                    span.set_attribute("mcp.tool_name", tool_name)
                    span.set_attribute("mcp.roles", ",".join(roles) if roles else "none")
                    span.set_attribute("mcp.duration_ms", duration_ms)
                    span.set_attribute("mcp.status", data["status"])
                    if error:
                        span.set_attribute("mcp.error", error)

                    if capture_content:
                        if "question" in parameters:
                            span.set_attribute("rag.question", str(parameters["question"]))
                        span.set_attribute("rag.response", result[:1000])
                        span.add_event(
                            "mcp_parameters",
                            {"params": json.dumps(
                                {k: str(v) for k, v in parameters.items() if k != "auth_token"}
                            )}
                        )
                        span.add_event("mcp_result", {"content": result[:2000]})
            except Exception as exc:
                logger.debug("Failed exporting MCP tool execution to OTel: %s", exc)

    def record_rag_triad(
        self,
        question: str,
        answer: str,
        triad_score: Any,
        roles: Optional[List[str]] = None,
        duration_ms: float = 0.0,
        model: Optional[str] = None,
        variant: Optional[str] = None,
    ) -> None:
        """Capture quantitative RAG Triad evaluation metrics in telemetry ring buffer and OTel
        spans."""
        if hasattr(triad_score, "model_dump"):
            score_dict = triad_score.model_dump()
        elif isinstance(triad_score, dict):
            score_dict = triad_score
        else:
            score_dict = {}

        data = {
            "event": "rag_triad_evaluation",
            "question_preview": (question or "")[:60],
            "context_relevance": float(score_dict.get("context_relevance", 0.0)),
            "faithfulness": float(score_dict.get("faithfulness", 0.0)),
            "answer_relevance": float(score_dict.get("answer_relevance", 0.0)),
            "composite_score": float(score_dict.get("composite_score", 0.0)),
            "status": str(score_dict.get("status", "UNKNOWN")),
            "diagnostics": score_dict.get("diagnostics", []),
            "roles": roles or [],
            "duration_ms": duration_ms,
            "model": model or "unknown",
            "variant": variant or "default",
            "timestamp": time.time(),
        }
        self._metrics.append(data)
        logger.info(
            "RAG TRIAD EVALUATION status=%s composite=%.2f context_rel=%.2f faith=%.2f ans_rel=%."
            "2f",
            data["status"],
            data["composite_score"],
            data["context_relevance"],
            data["faithfulness"],
            data["answer_relevance"],
        )

        if self._otel_tracer:
            try:
                with self._otel_tracer.start_as_current_span("rag_triad_evaluation") as span:
                    span.set_attribute("rag.triad.status", data["status"])
                    span.set_attribute("rag.triad.composite", data["composite_score"])
                    span.set_attribute("rag.triad.context_relevance", data["context_relevance"])
                    span.set_attribute("rag.triad.faithfulness", data["faithfulness"])
                    span.set_attribute("rag.triad.answer_relevance", data["answer_relevance"])
                    span.set_attribute("rag.roles", ",".join(roles) if roles else "none")
                    span.set_attribute("rag.model", data["model"])
                    span.set_attribute("rag.variant", data["variant"])
                    span.add_event(
                        "triad_scorecard",
                        {
                            "composite": str(data["composite_score"]),
                            "faithfulness": str(data["faithfulness"]),
                            "diagnostics": json.dumps(data["diagnostics"]),
                        },
                    )
            except Exception as exc:
                logger.debug("Failed exporting RAG triad evaluation to OTel: %s", exc)

    def record_retrieval_audit(
        self,
        caller_id: str,
        roles: List[str],
        query_sha256: str,
        document_ids: List[str],
        chunk_indices: List[int],
        retrieval_backend: str = "pgvector",
        triad_status: str = "UNVERIFIED",
    ) -> None:
        """Record immutable retrieval provenance event for SOC 2 / EU AI Act traceability."""
        data = {
            "event": "rag_access_audit",
            "caller_id": caller_id,
            "roles": roles,
            "query_sha256": query_sha256[:64],
            "document_ids": list(document_ids),
            "chunk_indices": list(chunk_indices),
            "retrieval_backend": retrieval_backend,
            "triad_status": triad_status,
            "timestamp": time.time(),
        }
        self._metrics.append(data)
        if len(self._metrics) > 1000:
            self._metrics.pop(0)
        logger.info(
            "RAG ACCESS AUDIT caller=%s backend=%s docs=%s triad=%s",
            caller_id,
            retrieval_backend,
            document_ids,
            triad_status,
        )
        if self._otel_tracer:
            try:
                with self._otel_tracer.start_as_current_span("rag_access_audit") as span:
                    span.set_attribute("audit.caller_id", caller_id)
                    span.set_attribute("audit.roles", ",".join(roles))
                    span.set_attribute("audit.query_sha256", query_sha256[:64])
                    span.set_attribute("audit.document_ids", json.dumps(document_ids))
                    span.set_attribute("audit.retrieval_backend", retrieval_backend)
                    span.set_attribute("audit.triad_status", triad_status)
            except Exception as exc:
                logger.debug("Failed exporting RAG access audit to OTel: %s", exc)

    def get_recent_metrics(self, limit: int = 50) -> List[Dict[str, Any]]:
        return self._metrics[-limit:]

    def get_metrics_summary(self) -> Dict[str, Any]:
        """Return aggregated summary counts of recorded telemetry and OTel status."""
        retrievals = [m for m in self._metrics if m.get("event") == "retrieval"]
        generations = [m for m in self._metrics if m.get("event") == "generation"]
        interactions = [m for m in self._metrics if m.get("event") == "chat_interaction"]
        mcp_tools = [m for m in self._metrics if m.get("event") == "mcp_tool_execution"]
        triad_evals = [m for m in self._metrics if m.get("event") == "rag_triad_evaluation"]
        error_spans = [m for m in self._metrics if m.get("status") == "error"]

        avg_composite = (
            round(sum(m["composite_score"] for m in triad_evals) / len(triad_evals), 3)
            if triad_evals
            else 0.0
        )
        avg_faithfulness = (
            round(sum(m["faithfulness"] for m in triad_evals) / len(triad_evals), 3)
            if triad_evals
            else 0.0
        )

        triad_by_model: Dict[str, Dict[str, Any]] = {}
        for m in triad_evals:
            model_key = m.get("model") or "unknown"
            bucket = triad_by_model.setdefault(
                model_key,
                {
                    "count": 0,
                    "pass_count": 0,
                    "composite_sum": 0.0,
                    "faithfulness_sum": 0.0,
                    "duration_sum": 0.0
                },
            )
            bucket["count"] += 1
            if m.get("status") == "PASS":
                bucket["pass_count"] += 1
            bucket["composite_sum"] += float(m.get("composite_score", 0.0))
            bucket["faithfulness_sum"] += float(m.get("faithfulness", 0.0))
            bucket["duration_sum"] += float(m.get("duration_ms", 0.0))

        rag_triad_by_model = {
            model_key: {
                "count": b["count"],
                "pass_rate": round(b["pass_count"] / b["count"], 3),
                "avg_composite": round(b["composite_sum"] / b["count"], 3),
                "avg_faithfulness": round(b["faithfulness_sum"] / b["count"], 3),
                "avg_duration_ms": round(b["duration_sum"] / b["count"], 2),
            }
            for model_key, b in triad_by_model.items()
        }

        return {
            "service_name": self.service_name,
            "otel_active": self._otel_tracer is not None,
            "total_recorded_events": len(self._metrics),
            "retrieval_events": len(retrievals),
            "generation_events": len(generations),
            "chat_interactions": len(interactions),
            "mcp_tool_executions": len(mcp_tools),
            "rag_triad_evaluations": len(triad_evals),
            "avg_triad_composite": avg_composite,
            "avg_triad_faithfulness": avg_faithfulness,
            "rag_triad_by_model": rag_triad_by_model,
            "error_spans": len(error_spans),
        }




tracer = ObservabilityTracer()

