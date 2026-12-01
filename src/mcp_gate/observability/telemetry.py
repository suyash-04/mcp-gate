"""OpenTelemetry tracer setup and redacted MCP-Gate intercept span helpers."""

from __future__ import annotations

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    ConsoleSpanExporter,
    SimpleSpanProcessor,
    SpanProcessor,
)
from opentelemetry.trace import Tracer

from mcp_gate.config import Settings
from mcp_gate.observability.metrics import record_intercept_metrics

SPAN_NAME_INTERCEPT = "mcp_gate.intercept"


def configure_telemetry(
    settings: Settings,
    *,
    span_processor: SpanProcessor | None = None,
) -> tuple[Tracer, TracerProvider]:
    """Configure an isolated OpenTelemetry TracerProvider and return (tracer, provider)."""
    resource = Resource.create({"service.name": settings.otel_service_name})
    provider = TracerProvider(resource=resource)

    if span_processor is not None:
        provider.add_span_processor(span_processor)
    elif settings.otel_exporter == "console":
        provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))
    elif settings.otel_exporter == "otlp":
        exporter = (
            OTLPSpanExporter(endpoint=settings.otel_endpoint)
            if settings.otel_endpoint
            else OTLPSpanExporter()
        )
        provider.add_span_processor(BatchSpanProcessor(exporter))

    tracer = provider.get_tracer("mcp_gate")
    return tracer, provider


def emit_intercept_span(
    tracer: Tracer | None,
    *,
    method: str,
    server_id: str,
    decision: str,
    latency_ms: float,
    tool_name: str | None = None,
    session_id: str | None = None,
    detector_score: float | None = None,
    session_tainted: bool = False,
) -> None:
    """Emit an mcp_gate.intercept span and update Prometheus metrics."""
    record_intercept_metrics(
        server_id=server_id,
        method=method,
        decision=decision,
        latency_ms=latency_ms,
    )
    active_tracer = tracer or trace.get_tracer("mcp_gate")
    with active_tracer.start_as_current_span(SPAN_NAME_INTERCEPT) as span:
        span.set_attribute("mcp.method", method)
        span.set_attribute("mcp.server_id", server_id)
        if tool_name is not None:
            span.set_attribute("mcp.tool_name", tool_name)
        if session_id is not None:
            span.set_attribute("mcp.session_id", session_id)
        span.set_attribute("mcpgate.decision", decision)
        span.set_attribute("mcpgate.latency_ms", round(latency_ms, 3))
        if detector_score is not None:
            span.set_attribute("mcpgate.detector_score", round(detector_score, 4))
        span.set_attribute("mcpgate.session_tainted", session_tainted)
