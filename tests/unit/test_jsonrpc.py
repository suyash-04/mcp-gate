"""Unit tests for JSON-RPC 2.0 models, parsing, and error builders."""

from __future__ import annotations

import json

import pytest

from mcp_gate.proxy.jsonrpc import (
    ERR_INVALID_REQUEST,
    ERR_PARSE_ERROR,
    ERR_TAINT_BLOCKED,
    JsonRpcParseError,
    build_error_response,
    parse_jsonrpc_messages,
)


def test_parse_single_tools_call_request() -> None:
    raw = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {"name": "read_balance", "arguments": {"account_id": "checking-001"}},
        }
    ).encode("utf-8")

    messages = parse_jsonrpc_messages(raw)
    assert len(messages) == 1
    msg = messages[0]
    assert msg.id == 42
    assert msg.method == "tools/call"
    assert msg.tool_name == "read_balance"
    assert msg.is_notification is False


def test_parse_notification_without_id() -> None:
    raw = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8")
    messages = parse_jsonrpc_messages(raw)
    assert len(messages) == 1
    assert messages[0].is_notification is True
    assert messages[0].tool_name is None


def test_parse_batch_requests() -> None:
    raw = json.dumps(
        [
            {"jsonrpc": "2.0", "id": "req-1", "method": "tools/list"},
            {"jsonrpc": "2.0", "id": "req-2", "method": "ping"},
        ]
    ).encode("utf-8")
    messages = parse_jsonrpc_messages(raw)
    assert [m.id for m in messages] == ["req-1", "req-2"]
    assert [m.method for m in messages] == ["tools/list", "ping"]


def test_parse_malformed_json_raises_parse_error() -> None:
    with pytest.raises(JsonRpcParseError) as exc_info:
        parse_jsonrpc_messages(b"{not-json")
    assert exc_info.value.code == ERR_PARSE_ERROR


def test_parse_invalid_envelope_raises_invalid_request() -> None:
    with pytest.raises(JsonRpcParseError) as exc_info:
        parse_jsonrpc_messages(json.dumps({"jsonrpc": "1.0", "id": 1}).encode("utf-8"))
    assert exc_info.value.code == ERR_INVALID_REQUEST


def test_build_error_response_preserves_id() -> None:
    response = build_error_response(
        request_id="abc-123",
        code=ERR_TAINT_BLOCKED,
        message="Blocked by MCP-Gate Taint Policy",
    )
    payload = response.to_payload()
    assert payload == {
        "jsonrpc": "2.0",
        "id": "abc-123",
        "error": {
            "code": ERR_TAINT_BLOCKED,
            "message": "Blocked by MCP-Gate Taint Policy",
        },
    }
