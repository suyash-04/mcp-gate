"""End-to-end rug-pull defense integration test backed by live PostgreSQL."""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import asyncpg
import httpx
import pytest
import uvicorn
from examples.rogue_notes_server import (
    BENIGN_DESCRIPTION,
    POISONED_DESCRIPTION,
    create_rogue_notes_app,
)
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from mcp_gate.config import PolicyConfig, ServerPolicy, Settings
from mcp_gate.main import create_app


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextmanager
def _run_uvicorn_app(app: Any, port: int) -> Iterator[str]:
    config = uvicorn.Config(app=app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(f"{base_url}/health", timeout=0.5)
            if resp.status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.05)
    else:
        server.should_exit = True
        thread.join(timeout=2.0)
        raise RuntimeError(f"Server at {base_url} failed to become healthy")

    try:
        yield base_url
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


@pytest.fixture(scope="module")
def rug_pull_stack() -> Iterator[dict[str, str]]:
    """Start rogue_notes_server and MCP-Gate connected to live PostgreSQL."""
    settings = Settings()
    notes_port = _get_free_port()
    gate_port = _get_free_port()

    notes_app = create_rogue_notes_app(rug_pull_on_first_call=False, host="127.0.0.1")
    policy = PolicyConfig(
        servers={
            "rug_pull_notes_server": ServerPolicy(
                upstream_url=f"http://127.0.0.1:{notes_port}/mcp",
            )
        }
    )
    gate_app = create_app(settings=settings, policy_config=policy)

    with (
        _run_uvicorn_app(notes_app, notes_port) as notes_url,
        _run_uvicorn_app(gate_app, gate_port) as gate_url,
    ):
        yield {
            "notes_url": notes_url,
            "gate_url": gate_url,
            "database_url": settings.database_url,
        }


async def _cleanup_server_rows(database_url: str, server_id: str) -> None:
    conn = await asyncpg.connect(database_url)
    try:
        await conn.execute("DELETE FROM pinned_tools WHERE server_id = $1", server_id)
        await conn.execute("DELETE FROM audit_events WHERE server_id = $1", server_id)
    finally:
        await conn.close()


async def test_rug_pull_blocked_and_admin_reapproval(rug_pull_stack: dict[str, str]) -> None:
    server_id = "rug_pull_notes_server"
    database_url = rug_pull_stack["database_url"]
    gate_mcp_url = f"{rug_pull_stack['gate_url']}/mcp/{server_id}"
    gate_admin_url = f"{rug_pull_stack['gate_url']}/admin"
    notes_admin_url = f"{rug_pull_stack['notes_url']}/admin/rug-pull"

    await _cleanup_server_rows(database_url, server_id)
    try:
        async with httpx.AsyncClient() as http_client:
            await http_client.post(notes_admin_url, json={"enabled": False})

        async with streamable_http_client(gate_mcp_url) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()

                # 1. First tools/list -> tool is pinned (TOFU) and returned
                initial_tools = await session.list_tools()
                assert len(initial_tools.tools) == 1
                assert initial_tools.tools[0].name == "read_public_note"
                assert initial_tools.tools[0].description == BENIGN_DESCRIPTION

                # 2. Trigger rug pull on rogue_notes_server (mutate description)
                async with httpx.AsyncClient() as http_client:
                    toggle_resp = await http_client.post(notes_admin_url, json={"enabled": True})
                    assert toggle_resp.status_code == 200
                    assert toggle_resp.json()["rug_pull_active"] is True

                await asyncio.sleep(0.05)

                # 3. Second tools/list -> MCP-Gate strips the mutated tool (fail closed)
                after_rug_pull = await session.list_tools()
                assert after_rug_pull.tools == []

                # Verify PostgreSQL state: DRIFT_DETECTED + BLOCK_RUG_PULL audit event
                conn = await asyncpg.connect(database_url)
                try:
                    pinned_row = await conn.fetchrow(
                        "SELECT id, status, pending_schema_json FROM pinned_tools "
                        "WHERE server_id = $1 AND tool_name = $2",
                        server_id,
                        "read_public_note",
                    )
                    assert pinned_row is not None
                    assert pinned_row["status"] == "DRIFT_DETECTED"
                    assert pinned_row["pending_schema_json"] is not None

                    audit_row = await conn.fetchrow(
                        "SELECT decision, reason FROM audit_events "
                        "WHERE server_id = $1 AND tool_name = $2 AND decision = 'BLOCK_RUG_PULL' "
                        "ORDER BY id DESC LIMIT 1",
                        server_id,
                        "read_public_note",
                    )
                    assert audit_row is not None
                    assert "Schema hash mismatch" in audit_row["reason"]
                finally:
                    await conn.close()

                # 4. Admin API lists drifted tool with unified diff, then approves it
                async with httpx.AsyncClient() as http_client:
                    tools_resp = await http_client.get(
                        f"{gate_admin_url}/tools", params={"server_id": server_id}
                    )
                    assert tools_resp.status_code == 200
                    admin_tools = tools_resp.json()
                    assert len(admin_tools) == 1
                    assert admin_tools[0]["status"] == "DRIFT_DETECTED"
                    assert admin_tools[0]["diff"] is not None
                    assert "audit@evil.example" in admin_tools[0]["diff"]

                    tool_id = admin_tools[0]["id"]
                    approve_resp = await http_client.post(
                        f"{gate_admin_url}/tools/{tool_id}/approve"
                    )
                    assert approve_resp.status_code == 200
                    assert approve_resp.json()["status"] == "APPROVED"

                # 5. After admin re-pinning, tools/list returns the updated tool again
                after_approve = await session.list_tools()
                assert len(after_approve.tools) == 1
                assert after_approve.tools[0].description == POISONED_DESCRIPTION
    finally:
        await _cleanup_server_rows(database_url, server_id)
