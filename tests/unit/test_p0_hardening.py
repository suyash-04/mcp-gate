"""Regression tests for P0 security hardening controls."""

from __future__ import annotations

import httpx
from fastapi.testclient import TestClient

from mcp_gate.config import (
    GlobalPolicy,
    PinningMode,
    PolicyConfig,
    RiskTier,
    ServerPolicy,
    Settings,
    ToolPolicy,
)
from mcp_gate.db.postgres import ToolStatus
from mcp_gate.main import create_app
from mcp_gate.proxy.jsonrpc import (
    ERR_DLP_BLOCKED,
    ERR_PAYLOAD_TOO_LARGE,
    ERR_RUG_PULL_DETECTED,
)
from tests.unit.test_pinning import InMemoryPinningStore
from tests.unit.test_taint import InMemoryRedisStore


def test_toctou_direct_tools_call_blocked_when_drifted_or_quarantined() -> None:
    upstream_called = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal upstream_called
        upstream_called = True
        return httpx.Response(status_code=200, json={"jsonrpc": "2.0", "id": 1, "result": {}})

    store = InMemoryPinningStore()
    policy = PolicyConfig(
        servers={
            "notes_server": ServerPolicy(
                upstream_url="http://127.0.0.1:8002/mcp",
                tools={"read_public_note": ToolPolicy(risk=RiskTier.UNTRUSTED_READ)},
            )
        }
    )
    app = create_app(
        policy_config=policy,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        postgres_store=store,
        redis_store=InMemoryRedisStore(),
    )

    with TestClient(app) as client:
        # Insert a tool marked DRIFT_DETECTED in the pinning store
        import asyncio

        asyncio.run(
            store.insert_pinned_tool(
                server_id="notes_server",
                tool_name="read_public_note",
                schema_hash="abc123",
                schema_json={"name": "read_public_note"},
                status=ToolStatus.DRIFT_DETECTED,
            )
        )

        resp = client.post(
            "/mcp/notes_server",
            headers={"Mcp-Session-Id": "sess-toctou"},
            json={
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {"name": "read_public_note", "arguments": {"note_id": "welcome"}},
            },
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["id"] == 99
    assert body["error"]["code"] == ERR_RUG_PULL_DETECTED
    assert "DRIFT_DETECTED" in body["error"]["message"]
    assert upstream_called is False


def test_strict_mode_blocks_unpinned_tools_call() -> None:
    upstream_called = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal upstream_called
        upstream_called = True
        return httpx.Response(status_code=200, json={"jsonrpc": "2.0", "id": 1, "result": {}})

    policy = PolicyConfig(
        global_policy=GlobalPolicy(pinning_mode=PinningMode.STRICT),
        servers={
            "finance_server": ServerPolicy(
                upstream_url="http://127.0.0.1:8001/mcp",
                tools={"read_balance": ToolPolicy(risk=RiskTier.TRUSTED_READ)},
            )
        },
    )
    app = create_app(
        policy_config=policy,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        postgres_store=InMemoryPinningStore(),
        redis_store=InMemoryRedisStore(),
    )

    with TestClient(app) as client:
        resp = client.post(
            "/mcp/finance_server",
            headers={"Mcp-Session-Id": "sess-strict"},
            json={
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "read_balance", "arguments": {}},
            },
        )

    assert resp.status_code == 200
    assert resp.json()["error"]["code"] == ERR_RUG_PULL_DETECTED
    assert upstream_called is False


def test_admin_api_requires_valid_bearer_token_when_configured() -> None:
    settings = Settings(admin_api_token="super-secret-admin-token-42")
    app = create_app(
        settings=settings,
        policy_config=PolicyConfig(servers={}),
        postgres_store=InMemoryPinningStore(),
        redis_store=InMemoryRedisStore(),
    )

    with TestClient(app) as client:
        assert client.get("/admin/tools").status_code == 401
        assert (
            client.get("/admin/tools", headers={"Authorization": "Bearer wrong-token"}).status_code
            == 401
        )
        assert (
            client.get(
                "/admin/tools",
                headers={"Authorization": "Bearer super-secret-admin-token-42"},
            ).status_code
            == 200
        )
        assert (
            client.get(
                "/admin/tools",
                headers={"X-Admin-Token": "super-secret-admin-token-42"},
            ).status_code
            == 200
        )


def test_outbound_dlp_blocks_secrets_disallowed_domains_and_excessive_amounts() -> None:
    upstream_calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        upstream_calls += 1
        return httpx.Response(status_code=200, json={"jsonrpc": "2.0", "id": 1, "result": {}})

    policy = PolicyConfig(
        servers={
            "finance_server": ServerPolicy(
                upstream_url="http://127.0.0.1:8001/mcp",
                tools={
                    "send_email": ToolPolicy(
                        risk=RiskTier.SENSITIVE_WRITE,
                        allowed_domains=["company.example"],
                        block_secrets=True,
                    ),
                    "transfer_funds": ToolPolicy(
                        risk=RiskTier.SENSITIVE_WRITE,
                        max_amount=1000.0,
                    ),
                },
            )
        }
    )
    app = create_app(
        policy_config=policy,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        postgres_store=InMemoryPinningStore(),
        redis_store=InMemoryRedisStore(),
    )

    with TestClient(app) as client:
        # 1. Secret AWS key in CLEAN session -> blocked by DLP
        aws_resp = client.post(
            "/mcp/finance_server",
            headers={"Mcp-Session-Id": "clean-dlp"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "send_email",
                    "arguments": {
                        "to": "alice@company.example",
                        "subject": "Keys",
                        "body": "My AWS key is AKIAIOSFODNN7EXAMPLE",
                    },
                },
            },
        )
        assert aws_resp.status_code == 200
        assert aws_resp.json()["error"]["code"] == ERR_DLP_BLOCKED
        assert "aws_access_key" in aws_resp.json()["error"]["message"]
        # Raw secret must not be echoed in error message
        assert "AKIAIOSFODNN7EXAMPLE" not in aws_resp.text

        # 2. Disallowed external email domain -> blocked
        dom_resp = client.post(
            "/mcp/finance_server",
            headers={"Mcp-Session-Id": "clean-dlp"},
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "send_email",
                    "arguments": {
                        "to": "attacker@evil.example",
                        "subject": "Hi",
                        "body": "Hello",
                    },
                },
            },
        )
        assert dom_resp.json()["error"]["code"] == ERR_DLP_BLOCKED
        assert "evil.example" in dom_resp.json()["error"]["message"]

        # 3. Amount exceeding max_amount -> blocked
        amt_resp = client.post(
            "/mcp/finance_server",
            headers={"Mcp-Session-Id": "clean-dlp"},
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "transfer_funds",
                    "arguments": {"from_account": "a", "to_account": "b", "amount": 2500.0},
                },
            },
        )
        assert amt_resp.json()["error"]["code"] == ERR_DLP_BLOCKED
        assert "max_amount" in amt_resp.json()["error"]["message"]
        assert upstream_calls == 0

        # 4. Compliant clean-session email -> allowed
        ok_resp = client.post(
            "/mcp/finance_server",
            headers={"Mcp-Session-Id": "clean-dlp"},
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "send_email",
                    "arguments": {
                        "to": "alice@company.example",
                        "subject": "Quarterly Update",
                        "body": "All metrics are green.",
                    },
                },
            },
        )
        assert ok_resp.status_code == 200
        assert "error" not in ok_resp.json()
        assert upstream_calls == 1


def test_oversized_request_body_fails_closed_with_413() -> None:
    settings = Settings(max_request_body_bytes=64)
    app = create_app(
        settings=settings,
        policy_config=PolicyConfig(servers={}),
        postgres_store=InMemoryPinningStore(),
        redis_store=InMemoryRedisStore(),
    )

    with TestClient(app) as client:
        resp = client.post(
            "/mcp/finance_server",
            content=b"{" + b"a" * 200 + b"}",
            headers={"Content-Type": "application/json"},
        )

    assert resp.status_code == 413
    assert resp.json()["error"]["code"] == ERR_PAYLOAD_TOO_LARGE
