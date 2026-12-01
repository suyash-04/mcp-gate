"""Unit tests for proxy header forwarding, fail-closed errors, and safe logging."""

from __future__ import annotations

import json
import logging

import httpx
import pytest
from fastapi.testclient import TestClient

from mcp_gate.config import PolicyConfig, ServerPolicy
from mcp_gate.main import create_app
from mcp_gate.proxy.client import filter_request_headers, filter_response_headers
from mcp_gate.proxy.jsonrpc import ERR_UNKNOWN_SERVER, ERR_UPSTREAM_UNAVAILABLE
from tests.unit.test_pinning import InMemoryPinningStore
from tests.unit.test_taint import InMemoryRedisStore


def test_header_filtering_preserves_mcp_headers() -> None:
    incoming = {
        "Host": "127.0.0.1:8000",
        "Content-Length": "128",
        "Connection": "keep-alive",
        "Mcp-Session-Id": "sess-xyz",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2025-03-26",
    }
    filtered = filter_request_headers(incoming)
    assert "Host" not in filtered
    assert "Content-Length" not in filtered
    assert "Connection" not in filtered
    assert filtered["Mcp-Session-Id"] == "sess-xyz"
    assert filtered["Accept"] == "application/json, text/event-stream"
    assert filtered["Content-Type"] == "application/json"
    assert filtered["MCP-Protocol-Version"] == "2025-03-26"

    resp_filtered = filter_response_headers(
        {
            "Transfer-Encoding": "chunked",
            "Content-Encoding": "gzip",
            "Mcp-Session-Id": "sess-xyz",
            "Content-Type": "application/json",
        }
    )
    assert "Transfer-Encoding" not in resp_filtered
    assert "Content-Encoding" not in resp_filtered
    assert resp_filtered["Mcp-Session-Id"] == "sess-xyz"


def test_unknown_server_fails_closed() -> None:
    policy = PolicyConfig(servers={})
    app = create_app(policy_config=policy)
    with TestClient(app) as client:
        resp = client.post(
            "/mcp/missing_server",
            json={"jsonrpc": "2.0", "id": 7, "method": "tools/list"},
        )
    assert resp.status_code == 404
    body = resp.json()
    assert body["id"] == 7
    assert body["error"]["code"] == ERR_UNKNOWN_SERVER


def test_upstream_failure_fails_closed() -> None:
    def failing_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    transport = httpx.MockTransport(failing_handler)
    mock_http = httpx.AsyncClient(transport=transport)
    policy = PolicyConfig(
        servers={"finance_server": ServerPolicy(upstream_url="http://127.0.0.1:8001/mcp")}
    )
    app = create_app(
        policy_config=policy,
        http_client=mock_http,
        postgres_store=InMemoryPinningStore(),
        redis_store=InMemoryRedisStore(),
    )

    with TestClient(app) as client:
        resp = client.post(
            "/mcp/finance_server",
            json={"jsonrpc": "2.0", "id": "req-99", "method": "tools/list"},
        )

    assert resp.status_code == 502
    body = resp.json()
    assert body["id"] == "req-99"
    assert body["error"]["code"] == ERR_UPSTREAM_UNAVAILABLE


def test_proxy_forwards_headers_and_logs_without_leaking_arguments(
    caplog: pytest.LogCaptureFixture,
) -> None:
    captured_headers: dict[str, str] = {}

    def ok_handler(request: httpx.Request) -> httpx.Response:
        captured_headers.update(dict(request.headers))
        return httpx.Response(
            status_code=200,
            headers={"Mcp-Session-Id": "sess-123", "Content-Type": "application/json"},
            json={"jsonrpc": "2.0", "id": 5, "result": {"content": []}},
        )

    transport = httpx.MockTransport(ok_handler)
    mock_http = httpx.AsyncClient(transport=transport)
    policy = PolicyConfig(
        servers={"finance_server": ServerPolicy(upstream_url="http://127.0.0.1:8001/mcp")}
    )
    app = create_app(
        policy_config=policy,
        http_client=mock_http,
        postgres_store=InMemoryPinningStore(),
        redis_store=InMemoryRedisStore(),
    )

    secret_body = "TOP-SECRET-API-KEY-98765"
    with caplog.at_level(logging.INFO, logger="mcp_gate.proxy"):
        with TestClient(app) as client:
            resp = client.post(
                "/mcp/finance_server",
                headers={
                    "Mcp-Session-Id": "sess-123",
                    "Accept": "application/json, text/event-stream",
                    "Authorization": "Bearer super-secret-token",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "send_email",
                        "arguments": {
                            "to": "alice@example.com",
                            "subject": "Secret",
                            "body": secret_body,
                        },
                    },
                },
            )

    assert resp.status_code == 200
    assert resp.headers["mcp-session-id"] == "sess-123"
    assert captured_headers["mcp-session-id"] == "sess-123"
    assert captured_headers["accept"] == "application/json, text/event-stream"

    proxy_records = [r for r in caplog.records if r.name == "mcp_gate.proxy"]
    assert len(proxy_records) == 1
    log_payload = json.loads(proxy_records[0].message)
    assert log_payload["mcp_method"] == "tools/call"
    assert log_payload["tool_name"] == "send_email"
    assert log_payload["session_id"] == "sess-123"
    assert secret_body not in proxy_records[0].message
    assert "super-secret-token" not in proxy_records[0].message
