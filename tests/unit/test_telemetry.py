"""Unit tests for OpenTelemetry span emission and benchmark dataset integrity."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from mcp_gate.config import PolicyConfig, RiskTier, ServerPolicy, ToolPolicy
from mcp_gate.main import create_app
from mcp_gate.observability.telemetry import SPAN_NAME_INTERCEPT
from tests.unit.test_pinning import InMemoryPinningStore
from tests.unit.test_taint import InMemoryRedisStore


def test_otel_intercept_spans_emit_required_attributes_without_leaking_secrets() -> None:
    exporter = InMemorySpanExporter()
    processor = SimpleSpanProcessor(exporter)

    def ok_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            headers={"Content-Type": "application/json", "Mcp-Session-Id": "sess-otel"},
            json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}},
        )

    policy = PolicyConfig(
        servers={
            "finance_server": ServerPolicy(
                upstream_url="http://127.0.0.1:8001/mcp",
                tools={
                    "send_email": ToolPolicy(risk=RiskTier.SENSITIVE_WRITE),
                    "drop_db": ToolPolicy(risk=RiskTier.CRITICAL_BLOCKED),
                },
            )
        }
    )
    app = create_app(
        policy_config=policy,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)),
        postgres_store=InMemoryPinningStore(),
        redis_store=InMemoryRedisStore(),
        span_processor=processor,
    )

    secret_val = "SECRET_BODY_DO_NOT_EXPORT_999"
    with TestClient(app) as client:
        r1 = client.post(
            "/mcp/finance_server",
            headers={"Mcp-Session-Id": "sess-otel", "Authorization": "Bearer super-secret"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "send_email",
                    "arguments": {"to": "a@b.com", "body": secret_val},
                },
            },
        )
        assert r1.status_code == 200

        r2 = client.post(
            "/mcp/finance_server",
            headers={"Mcp-Session-Id": "sess-otel"},
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "drop_db", "arguments": {}},
            },
        )
        assert r2.status_code == 200

        metrics_resp = client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert "mcpgate_requests_total" in metrics_resp.text
        assert "mcpgate_blocks_total" in metrics_resp.text
        assert "mcpgate_intercept_latency_seconds" in metrics_resp.text

    spans = exporter.get_finished_spans()
    assert len(spans) == 2

    allow_span, block_span = spans
    assert allow_span.name == SPAN_NAME_INTERCEPT
    assert allow_span.attributes is not None
    assert allow_span.attributes["mcp.method"] == "tools/call"
    assert allow_span.attributes["mcp.server_id"] == "finance_server"
    assert allow_span.attributes["mcp.tool_name"] == "send_email"
    assert allow_span.attributes["mcpgate.decision"] == "ALLOW"
    assert allow_span.attributes["mcpgate.session_tainted"] is False
    assert allow_span.attributes["mcpgate.latency_ms"] >= 0.0

    # No secret leakage in span attributes
    serialized_attrs = json.dumps(dict(allow_span.attributes))
    assert secret_val not in serialized_attrs
    assert "super-secret" not in serialized_attrs

    assert block_span.attributes is not None
    assert block_span.attributes["mcpgate.decision"] == "BLOCK_CRITICAL"


def test_benchmark_datasets_have_expected_scenario_counts() -> None:
    datasets_dir = Path(__file__).resolve().parents[2] / "benchmarks" / "datasets"
    expected = {
        "rug_pulls.json": 10,
        "direct_poisoning.json": 10,
        "split_poisoning.json": 10,
        "taint_exfiltration.json": 10,
        "benign_controls.json": 20,
    }
    total = 0
    for filename, count in expected.items():
        data = json.loads((datasets_dir / filename).read_text(encoding="utf-8"))
        assert isinstance(data, list)
        assert len(data) == count, f"{filename} expected {count}, got {len(data)}"
        total += len(data)
    assert total == 60
