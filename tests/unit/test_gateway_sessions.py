"""Unit tests for HMAC-signed gateway sessions and tool namespacing."""

from __future__ import annotations

from fastapi.testclient import TestClient

from mcp_gate.config import PolicyConfig, Settings
from mcp_gate.main import create_app
from mcp_gate.proxy.gateway import (
    SessionSigner,
    namespace_tool_name,
    split_namespaced_tool_name,
)
from mcp_gate.proxy.jsonrpc import ERR_POLICY_VIOLATION
from tests.unit.test_pinning import InMemoryPinningStore
from tests.unit.test_taint import InMemoryRedisStore


def test_session_signer_issues_and_verifies_hmac_tokens() -> None:
    signer = SessionSigner("unit-test-secret-key")
    token = signer.issue()
    assert signer.verify(token) is True
    assert signer.verify(token + "x") is False
    assert signer.verify("forged-session-id") is False
    assert signer.verify("uuid.invalidsignature") is False
    assert signer.verify(None) is False

    other_signer = SessionSigner("different-secret")
    assert other_signer.verify(token) is False


def test_tool_namespace_roundtrip() -> None:
    qualified = namespace_tool_name("finance_server", "read_balance")
    assert qualified == "finance_server__read_balance"
    assert split_namespaced_tool_name(qualified) == ("finance_server", "read_balance")
    assert split_namespaced_tool_name("no_separator") is None
    assert split_namespaced_tool_name("__missing_server") is None


def test_gateway_rejects_unsigned_or_forged_session_id() -> None:
    settings = Settings(session_signing_secret="fixed-test-secret")
    app = create_app(
        settings=settings,
        policy_config=PolicyConfig(servers={}),
        postgres_store=InMemoryPinningStore(),
        redis_store=InMemoryRedisStore(),
    )

    with TestClient(app) as client:
        # Forged session ID is rejected with -32006
        forged_resp = client.post(
            "/mcp/gateway",
            headers={"Mcp-Session-Id": "attacker-chosen-session"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert forged_resp.status_code == 400
        assert forged_resp.json()["error"]["code"] == ERR_POLICY_VIOLATION

        # Initialize issues a valid proxy-signed session ID
        init_resp = client.post(
            "/mcp/gateway",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        assert init_resp.status_code == 200
        signed_sid = init_resp.headers["mcp-session-id"]
        assert SessionSigner("fixed-test-secret").verify(signed_sid)

        # Signed session ID works on ping
        ping_resp = client.post(
            "/mcp/gateway",
            headers={"Mcp-Session-Id": signed_sid},
            json={"jsonrpc": "2.0", "id": 2, "method": "ping"},
        )
        assert ping_resp.status_code == 200
        assert ping_resp.json()["result"] == {}
