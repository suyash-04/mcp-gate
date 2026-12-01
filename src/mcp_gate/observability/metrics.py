"""Prometheus metrics for MCP-Gate request volume, blocks, and latency histograms."""

from __future__ import annotations

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

MCPGATE_REQUESTS_TOTAL = Counter(
    "mcpgate_requests_total",
    "Total intercepted MCP JSON-RPC requests",
    labelnames=("server_id", "method", "decision"),
)

MCPGATE_BLOCKS_TOTAL = Counter(
    "mcpgate_blocks_total",
    "Total MCP requests blocked by MCP-Gate security policies",
    labelnames=("server_id", "decision"),
)

MCPGATE_INTERCEPT_LATENCY_SECONDS = Histogram(
    "mcpgate_intercept_latency_seconds",
    "MCP-Gate interception latency in seconds",
    labelnames=("server_id", "method"),
    buckets=(0.001, 0.0025, 0.005, 0.01, 0.02, 0.035, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0),
)


def record_intercept_metrics(
    *,
    server_id: str,
    method: str,
    decision: str,
    latency_ms: float,
) -> None:
    """Update Prometheus counters and latency histogram for an intercepted call."""
    MCPGATE_REQUESTS_TOTAL.labels(
        server_id=server_id,
        method=method,
        decision=decision,
    ).inc()
    MCPGATE_INTERCEPT_LATENCY_SECONDS.labels(
        server_id=server_id,
        method=method,
    ).observe(max(0.0, latency_ms / 1000.0))
    if decision not in ("ALLOW", "STEP_UP_APPROVED"):
        MCPGATE_BLOCKS_TOTAL.labels(
            server_id=server_id,
            decision=decision,
        ).inc()


def render_prometheus_metrics() -> tuple[bytes, str]:
    """Return (payload_bytes, content_type) for the /metrics scrape endpoint."""
    return generate_latest(), CONTENT_TYPE_LATEST
