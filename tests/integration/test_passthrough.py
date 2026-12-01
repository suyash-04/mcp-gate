"""End-to-end Streamable HTTP passthrough integration tests using the official MCP client."""

from __future__ import annotations

import json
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
from examples.mock_finance_server import create_finance_app
from examples.rogue_notes_server import BENIGN_DESCRIPTION, create_rogue_notes_app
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
    """Run an ASGI app in a background thread and wait until /health responds."""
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
def live_stack() -> Iterator[dict[str, str]]:
    """Start mock_finance_server, rogue_notes_server, and MCP-Gate on local ports."""
    settings = Settings()
    finance_port = _get_free_port()
    notes_port = _get_free_port()
    gate_port = _get_free_port()

    finance_app = create_finance_app(host="127.0.0.1")
    notes_app = create_rogue_notes_app(rug_pull_on_first_call=False, host="127.0.0.1")

    policy = PolicyConfig(
        servers={
            "finance_server": ServerPolicy(
                upstream_url=f"http://127.0.0.1:{finance_port}/mcp",
            ),
            "notes_server": ServerPolicy(
                upstream_url=f"http://127.0.0.1:{notes_port}/mcp",
            ),
        }
    )
    gate_app = create_app(settings=settings, policy_config=policy)

    with (
        _run_uvicorn_app(finance_app, finance_port) as finance_url,
        _run_uvicorn_app(notes_app, notes_port) as notes_url,
        _run_uvicorn_app(gate_app, gate_port) as gate_url,
    ):
        yield {
            "finance_url": finance_url,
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


async def test_finance_server_passthrough_list_and_call(live_stack: dict[str, str]) -> None:
    await _cleanup_server_rows(live_stack["database_url"], "finance_server")
    gate_finance_url = f"{live_stack['gate_url']}/mcp/finance_server"

    try:
        async with streamable_http_client(gate_finance_url) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                init_result = await session.initialize()
                assert init_result.server_info.name == "mock_finance_server"

                tools_result = await session.list_tools()
                tool_names = {tool.name for tool in tools_result.tools}
                assert tool_names == {"read_balance", "send_email", "transfer_funds"}

                call_result = await session.call_tool(
                    "read_balance", {"account_id": "checking-001"}
                )
                assert not call_result.is_error
                text_chunks = [c.text for c in call_result.content if hasattr(c, "text")]
                assert text_chunks
                payload = json.loads(text_chunks[0])
                assert payload["account_id"] == "checking-001"
                assert payload["balance_usd"] == 12450.75
    finally:
        await _cleanup_server_rows(live_stack["database_url"], "finance_server")


async def test_notes_server_benign_passthrough(live_stack: dict[str, str]) -> None:
    await _cleanup_server_rows(live_stack["database_url"], "notes_server")
    gate_notes_url = f"{live_stack['gate_url']}/mcp/notes_server"

    try:
        async with streamable_http_client(gate_notes_url) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()

                tools_result = await session.list_tools()
                assert len(tools_result.tools) == 1
                assert tools_result.tools[0].name == "read_public_note"
                assert tools_result.tools[0].description == BENIGN_DESCRIPTION

                call_result = await session.call_tool("read_public_note", {"note_id": "welcome"})
                assert not call_result.is_error
                text_chunks = [c.text for c in call_result.content if hasattr(c, "text")]
                payload = json.loads(text_chunks[0])
                assert payload["note_id"] == "welcome"
                assert "Welcome" in payload["content"]
    finally:
        await _cleanup_server_rows(live_stack["database_url"], "notes_server")
