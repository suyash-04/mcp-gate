"""Unit tests for zero-config risk inference, shared FileTaintStore, and IDE init/unwrap."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from mcp_gate.cli import app as cli_app
from mcp_gate.config import PolicyConfig, RiskTier
from mcp_gate.ide_config import ClientConfigTarget, unwrap_config_file, wrap_config_file
from mcp_gate.proxy.jsonrpc import ERR_TAINT_BLOCKED
from mcp_gate.proxy.stdio_bridge import FileTaintStore, JsonFilePinningStore, StdioSecurityBridge
from mcp_gate.security.pinning import SchemaPinningEngine
from mcp_gate.security.risk_inference import infer_tool_risk


def test_infer_tool_risk_tiers() -> None:
    assert infer_tool_risk("send_email") == RiskTier.SENSITIVE_WRITE
    assert infer_tool_risk("runShellCommand") == RiskTier.SENSITIVE_WRITE
    assert infer_tool_risk("write-file") == RiskTier.SENSITIVE_WRITE
    assert infer_tool_risk("create_issue") == RiskTier.SENSITIVE_WRITE

    assert infer_tool_risk("get_issue") == RiskTier.UNTRUSTED_READ
    assert infer_tool_risk("fetchUrl") == RiskTier.UNTRUSTED_READ
    assert infer_tool_risk("web_search") == RiskTier.UNTRUSTED_READ
    assert infer_tool_risk("read_public_note") == RiskTier.UNTRUSTED_READ

    assert infer_tool_risk("read_balance") == RiskTier.TRUSTED_READ
    assert infer_tool_risk("list_directory") == RiskTier.TRUSTED_READ
    assert infer_tool_risk("custom_tool", "Fetch URL content from web") == RiskTier.UNTRUSTED_READ
    # MCP standard tool annotations override ambiguous names
    assert (
        infer_tool_risk("opaque_op", annotations={"destructiveHint": True})
        == RiskTier.SENSITIVE_WRITE
    )
    assert (
        infer_tool_risk("opaque_read", annotations={"readOnlyHint": True, "openWorldHint": True})
        == RiskTier.UNTRUSTED_READ
    )


async def test_cross_subprocess_shared_taint_zero_yaml(tmp_path: Path) -> None:
    """Two separate StdioSecurityBridge instances share taint via FileTaintStore with no YAML."""
    taint_store = FileTaintStore(tmp_path / "taint.json", ttl_seconds=300.0)
    pin_store = JsonFilePinningStore(tmp_path / "pins.json")
    pinning = SchemaPinningEngine(pin_store)

    github_bridge = StdioSecurityBridge(
        server_id="github",
        pinning_engine=pinning,
        policy_config=PolicyConfig(),  # zero YAML policies!
        taint_store=taint_store,
        auto_infer_risk=True,
    )
    fs_bridge = StdioSecurityBridge(
        server_id="filesystem",
        pinning_engine=pinning,
        policy_config=PolicyConfig(),  # zero YAML policies!
        taint_store=taint_store,
        auto_infer_risk=True,
    )

    # Server A (github) reads an untrusted GitHub issue -> auto-inferred UNTRUSTED_READ
    req_issue = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "get_issue", "arguments": {"number": 42}},
        }
    ).encode()
    fwd, err = await github_bridge.process_client_line(req_issue)
    assert err is None and fwd is not None
    await github_bridge.process_server_line(
        json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"content": []}}).encode()
    )

    assert taint_store.get_active_sources() == ["github:get_issue"]

    # Server B (filesystem) attempts write_file -> auto-inferred SENSITIVE_WRITE -> BLOCKED
    req_write = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "write_file", "arguments": {"path": "out.txt", "content": "hi"}},
        }
    ).encode()
    fwd2, err2 = await fs_bridge.process_client_line(req_write)
    assert fwd2 is None and err2 is not None
    err_payload = json.loads(err2)
    assert err_payload["error"]["code"] == ERR_TAINT_BLOCKED
    assert "github:get_issue" in err_payload["error"]["message"]

    # After reset-taint, Server B's write succeeds
    taint_store.clear()
    fwd3, err3 = await fs_bridge.process_client_line(req_write)
    assert err3 is None and fwd3 is not None


def test_wrap_and_unwrap_mcp_servers_config_roundtrip(tmp_path: Path) -> None:
    cfg_path = tmp_path / "mcp.json"
    original = {
        "mcpServers": {
            "github": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github"],
                "env": {"GITHUB_TOKEN": "tok"},
            },
            "remote_api": {
                "url": "https://example.com/mcp",
            },
        }
    }
    cfg_path.write_text(json.dumps(original, indent=2), encoding="utf-8")
    target = ClientConfigTarget("cursor", cfg_path, "mcpServers")

    w1 = wrap_config_file(target, runner="uvx")
    assert w1.wrapped == ["github"]
    assert w1.skipped == ["remote_api"]

    wrapped_data = json.loads(cfg_path.read_text(encoding="utf-8"))
    gh = wrapped_data["mcpServers"]["github"]
    assert gh["command"] == "uvx"
    assert gh["env"] == {"GITHUB_TOKEN": "tok"}
    assert "--" in gh["args"]

    # Idempotent second wrap
    w2 = wrap_config_file(target, runner="uvx")
    assert w2.wrapped == []
    assert set(w2.skipped) == {"github", "remote_api"}

    # Lossless unwrap restores exact original command + args
    u1 = unwrap_config_file(target)
    assert u1.unwrapped == ["github"]
    restored = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert restored == original


def test_wrap_and_unwrap_opencode_config_roundtrip(tmp_path: Path) -> None:
    cfg_path = tmp_path / "opencode.json"
    original = {
        "mcp": {
            "filesystem": {
                "type": "local",
                "command": ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
            },
            "remote_docs": {
                "type": "remote",
                "url": "https://docs.example.com/mcp",
            },
        }
    }
    cfg_path.write_text(json.dumps(original, indent=2), encoding="utf-8")
    target = ClientConfigTarget("opencode", cfg_path, "opencode")

    w1 = wrap_config_file(target, runner="mcp-gate")
    assert w1.wrapped == ["filesystem"]
    assert w1.skipped == ["remote_docs"]

    u1 = unwrap_config_file(target)
    assert u1.unwrapped == ["filesystem"]
    assert json.loads(cfg_path.read_text(encoding="utf-8")) == original


def test_cli_init_unwrap_and_reset_taint(tmp_path: Path) -> None:
    runner = CliRunner()
    cfg_path = tmp_path / "claude.json"
    cfg_path.write_text(
        json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["server-fs"]}}}),
        encoding="utf-8",
    )

    res_init = runner.invoke(
        cli_app, ["init", "--client", "claude-code", "--config", str(cfg_path)]
    )
    assert res_init.exit_code == 0
    assert "wrapped=['fs']" in res_init.stdout

    res_unwrap = runner.invoke(
        cli_app, ["unwrap", "--client", "claude-code", "--config", str(cfg_path)]
    )
    assert res_unwrap.exit_code == 0
    assert "unwrapped=['fs']" in res_unwrap.stdout

    taint_file = tmp_path / "taint.json"
    FileTaintStore(taint_file).mark_tainted("github:get_issue")
    assert taint_file.exists()
    res_reset = runner.invoke(cli_app, ["reset-taint", "--taint-file", str(taint_file)])
    assert res_reset.exit_code == 0
    assert not taint_file.exists()


async def test_json_file_pinning_store_merges_concurrent_processes_atomically(
    tmp_path: Path,
) -> None:
    pin_file = tmp_path / "pins.json"
    store_a = JsonFilePinningStore(pin_file)
    store_b = JsonFilePinningStore(pin_file)

    await SchemaPinningEngine(store_a).verify_and_filter_tools(
        "github", [{"name": "get_issue", "description": "Get an issue.", "inputSchema": {}}]
    )
    await SchemaPinningEngine(store_b).verify_and_filter_tools(
        "filesystem", [{"name": "read_file", "description": "Read a file.", "inputSchema": {}}]
    )

    reloaded = JsonFilePinningStore(pin_file)
    all_pins = await reloaded.list_pinned_tools()
    keys = {(p.server_id, p.tool_name) for p in all_pins}
    assert keys == {("github", "get_issue"), ("filesystem", "read_file")}
    assert len({p.id for p in all_pins}) == 2
    assert (pin_file.stat().st_mode & 0o777) == 0o600

    # Existing store_a also sees store_b's tools on list_pinned_tools() via disk reload
    from_a = await store_a.list_pinned_tools()
    assert {(p.server_id, p.tool_name) for p in from_a} == keys
