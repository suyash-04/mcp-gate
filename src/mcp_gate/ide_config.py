"""Auto-discovery and reversible wrapping of MCP configs for popular coding agents."""

from __future__ import annotations

import json
import platform
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_GIT_SOURCE = "git+https://github.com/suyash-04/mcp-gate.git"


@dataclass(slots=True)
class ClientConfigTarget:
    client: str
    path: Path
    schema: str  # "mcpServers" or "opencode"


@dataclass(slots=True)
class WrapSummary:
    path: Path
    client: str
    wrapped: list[str] = field(default_factory=list)
    unwrapped: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def default_client_targets(home: Path | None = None) -> dict[str, ClientConfigTarget]:
    """Return known MCP config paths for Claude Code, Cursor, OpenCode, Antigravity, Claude."""
    h = home or Path.home()
    claude_desktop = (
        h / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
        if platform.system() == "Darwin"
        else h / ".config" / "Claude" / "claude_desktop_config.json"
    )
    return {
        "claude-code": ClientConfigTarget("claude-code", h / ".claude.json", "mcpServers"),
        "claude-desktop": ClientConfigTarget("claude-desktop", claude_desktop, "mcpServers"),
        "cursor": ClientConfigTarget("cursor", h / ".cursor" / "mcp.json", "mcpServers"),
        "antigravity": ClientConfigTarget(
            "antigravity", h / ".gemini" / "antigravity" / "mcp_config.json", "mcpServers"
        ),
        "opencode": ClientConfigTarget(
            "opencode", h / ".config" / "opencode" / "opencode.json", "opencode"
        ),
    }


def _is_wrapped_argv(argv: list[str]) -> bool:
    return "wrap" in argv and "--" in argv and any("mcp-gate" in tok for tok in argv)


def _unwrap_argv(argv: list[str]) -> list[str] | None:
    if not _is_wrapped_argv(argv):
        return None
    sep_idx = argv.index("--")
    rest = argv[sep_idx + 1 :]
    return rest if rest else None


def _build_wrap_prefix(
    *,
    server_id: str,
    runner: str = "mcp-gate",
    mode: str = "enforce",
) -> list[str]:
    base = ["wrap", "--server-id", server_id]
    if mode != "enforce":
        base.extend(["--mode", mode])
    base.append("--")
    if runner == "uvx":
        return ["uvx", "--from", DEFAULT_GIT_SOURCE, "mcp-gate", *base]
    return ["mcp-gate", *base]


def wrap_config_file(
    target: ClientConfigTarget,
    *,
    runner: str = "mcp-gate",
    mode: str = "enforce",
    dry_run: bool = False,
) -> WrapSummary:
    """Wrap all local stdio MCP servers in the given agent config file with `mcp-gate wrap`."""
    summary = WrapSummary(path=target.path, client=target.client)
    if not target.path.exists():
        return summary

    data: dict[str, Any] = json.loads(target.path.read_text(encoding="utf-8"))
    changed = False

    if target.schema == "opencode":
        servers = data.get("mcp")
        if isinstance(servers, dict):
            for server_id, cfg in servers.items():
                if not isinstance(cfg, dict):
                    continue
                cmd_list = cfg.get("command")
                if cfg.get("type") != "local" or not isinstance(cmd_list, list) or not cmd_list:
                    summary.skipped.append(server_id)
                    continue
                str_cmd = [str(c) for c in cmd_list]
                if _is_wrapped_argv(str_cmd):
                    summary.skipped.append(server_id)
                    continue
                prefix = _build_wrap_prefix(server_id=server_id, runner=runner, mode=mode)
                cfg["command"] = [*prefix, *str_cmd]
                summary.wrapped.append(server_id)
                changed = True
    else:
        servers = data.get("mcpServers")
        if isinstance(servers, dict):
            for server_id, cfg in servers.items():
                if not isinstance(cfg, dict):
                    continue
                cmd = cfg.get("command")
                if not isinstance(cmd, str) or not cmd.strip():
                    summary.skipped.append(server_id)
                    continue
                raw_args = cfg.get("args") or []
                args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
                full_argv = [cmd, *args]
                if _is_wrapped_argv(full_argv):
                    summary.skipped.append(server_id)
                    continue
                prefix = _build_wrap_prefix(server_id=server_id, runner=runner, mode=mode)
                cfg["command"] = prefix[0]
                cfg["args"] = [*prefix[1:], *full_argv]
                summary.wrapped.append(server_id)
                changed = True

    if changed and not dry_run:
        target.path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    return summary


def unwrap_config_file(
    target: ClientConfigTarget,
    *,
    dry_run: bool = False,
) -> WrapSummary:
    """Restore original MCP server commands wrapped by `mcp-gate init`."""
    summary = WrapSummary(path=target.path, client=target.client)
    if not target.path.exists():
        return summary

    data: dict[str, Any] = json.loads(target.path.read_text(encoding="utf-8"))
    changed = False

    if target.schema == "opencode":
        servers = data.get("mcp")
        if isinstance(servers, dict):
            for server_id, cfg in servers.items():
                if not isinstance(cfg, dict):
                    continue
                cmd_list = cfg.get("command")
                if not isinstance(cmd_list, list):
                    continue
                restored = _unwrap_argv([str(c) for c in cmd_list])
                if restored is None:
                    summary.skipped.append(server_id)
                    continue
                cfg["command"] = restored
                summary.unwrapped.append(server_id)
                changed = True
    else:
        servers = data.get("mcpServers")
        if isinstance(servers, dict):
            for server_id, cfg in servers.items():
                if not isinstance(cfg, dict):
                    continue
                cmd = cfg.get("command")
                if not isinstance(cmd, str):
                    continue
                raw_args = cfg.get("args") or []
                args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
                restored = _unwrap_argv([cmd, *args])
                if restored is None:
                    summary.skipped.append(server_id)
                    continue
                cfg["command"] = restored[0]
                cfg["args"] = restored[1:]
                summary.unwrapped.append(server_id)
                changed = True

    if changed and not dry_run:
        target.path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    return summary
