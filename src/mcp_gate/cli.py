"""MCP-Gate command-line interface (serve, wrap, verify-audit)."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Annotated

import httpx
import typer

from mcp_gate.config import EnforcementMode, PolicyConfig, Settings, load_policy_config
from mcp_gate.db.postgres import ToolStatus
from mcp_gate.ide_config import (
    ClientConfigTarget,
    default_client_targets,
    unwrap_config_file,
    wrap_config_file,
)
from mcp_gate.proxy.stdio_bridge import (
    FileTaintStore,
    JsonFilePinningStore,
    JsonlAuditLogger,
    StdioSecurityBridge,
)
from mcp_gate.security.classifier import CombinedContextDetector, get_cached_onnx_classifier
from mcp_gate.security.pinning import (
    SchemaPinningEngine,
    compute_schema_hash,
    generate_schema_diff,
)

app = typer.Typer(
    name="mcp-gate",
    help="Zero-trust protocol-layer security reverse proxy & stdio sidecar for MCP.",
    no_args_is_help=True,
)


@app.command()
def serve(
    host: Annotated[str, typer.Option(help="Bind host address.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Bind port.")] = 8000,
) -> None:
    """Run the MCP-Gate Streamable HTTP reverse proxy & gateway."""
    try:
        import uvicorn
    except ImportError as exc:
        typer.echo(
            "Error: proxy dependencies are not installed. "
            "Install with: pip install 'mcp-gate-proxy[proxy]'",
            err=True,
        )
        raise typer.Exit(code=1) from exc
    uvicorn.run("mcp_gate.main:app", host=host, port=port)


@app.command(
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def wrap(
    ctx: typer.Context,
    server_id: Annotated[
        str, typer.Option(help="Logical server ID for pinning & policies.")
    ] = "local_stdio",
    mode: Annotated[
        EnforcementMode,
        typer.Option(help="Enforcement mode: 'enforce' (block) or 'shadow' (audit-only)."),
    ] = EnforcementMode.ENFORCE,
    pin_file: Annotated[
        Path | None,
        typer.Option(help="Local JSON file storing cryptographic tool schema pins."),
    ] = None,
    taint_file: Annotated[
        Path | None,
        typer.Option(help="Shared local JSON file for cross-server session taint state."),
    ] = None,
    taint_ttl: Annotated[
        float,
        typer.Option(help="TTL in seconds for shared local session taint."),
    ] = 900.0,
    workspace: Annotated[
        Path | None,
        typer.Option(
            help="Workspace root where non-sensitive code edits remain allowed while tainted."
        ),
    ] = None,
    strict_taint: Annotated[
        bool,
        typer.Option(
            "--strict-taint",
            help=(
                "Disable workspace-safe allowlisting and block all SENSITIVE_WRITE calls "
                "when tainted."
            ),
        ),
    ] = False,
    audit_file: Annotated[
        Path | None,
        typer.Option(help="Local redacted JSONL audit log file."),
    ] = None,
    enable_ml: Annotated[
        bool,
        typer.Option(
            "--enable-ml",
            help="Enable optional Stage-B INT8 ONNX classifier (requires mcp-gate-proxy[ml]).",
        ),
    ] = False,
    policies: Annotated[
        Path | None,
        typer.Option(help="Optional policies.yaml for tool risk tiers and DLP rules."),
    ] = None,
) -> None:
    """Wrap a local stdio MCP server with MCP-Gate security controls.

    Example: mcp-gate wrap -- npx @modelcontextprotocol/server-filesystem /tmp
    """
    cmd = list(ctx.args)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        typer.echo("Error: provide a child MCP server command after '--'", err=True)
        raise typer.Exit(code=2)

    effective_pin_file = pin_file or (Path.home() / ".mcp-gate" / "pins.json")
    effective_taint_file = taint_file or (Path.home() / ".mcp-gate" / "taint.json")
    effective_audit_file = audit_file or (Path.home() / ".mcp-gate" / "audit.jsonl")
    effective_workspace = None if strict_taint else (workspace or Path.cwd())
    effective_policies = policies or Path("policies.yaml")

    settings = Settings()
    policy_config = (
        load_policy_config(effective_policies) if effective_policies.exists() else PolicyConfig()
    )

    classifier = None
    if enable_ml and settings.onnx_model_path.exists() and settings.onnx_tokenizer_path.exists():
        try:
            classifier = get_cached_onnx_classifier(
                model_path=settings.onnx_model_path,
                tokenizer_path=settings.onnx_tokenizer_path,
                max_tokens=settings.onnx_max_tokens,
                stride_overlap=settings.onnx_stride_overlap,
                intra_op_threads=settings.onnx_intra_op_threads,
                max_chunks=settings.onnx_max_chunks,
            )
        except RuntimeError as exc:
            typer.echo(f"Warning: {exc}; falling back to Stage A heuristics.", err=True)

    detector = CombinedContextDetector(
        classifier=classifier,
        threshold=policy_config.global_policy.injection_threshold,
    )
    pin_store = JsonFilePinningStore(effective_pin_file)
    pinning_engine = SchemaPinningEngine(
        pin_store,
        default_mode=policy_config.global_policy.pinning_mode,
        detector=detector,
    )
    taint_store = FileTaintStore(effective_taint_file, ttl_seconds=taint_ttl)
    audit_logger = JsonlAuditLogger(effective_audit_file)
    bridge = StdioSecurityBridge(
        server_id=server_id,
        pinning_engine=pinning_engine,
        policy_config=policy_config,
        detector=detector,
        enforcement_mode=mode,
        taint_store=taint_store,
        auto_infer_risk=True,
        workspace_root=effective_workspace,
        audit_logger=audit_logger,
    )
    exit_code = asyncio.run(bridge.run_subprocess(cmd))
    sys.exit(exit_code)


def _resolve_targets(
    client: str,
    config_path: Path | None,
) -> list[ClientConfigTarget]:
    if config_path is not None:
        schema = "opencode" if client == "opencode" else "mcpServers"
        return [ClientConfigTarget(client=client, path=config_path, schema=schema)]
    all_targets = default_client_targets()
    if client == "all":
        return [t for t in all_targets.values() if t.path.exists()]
    if client not in all_targets:
        valid = ", ".join(["all", *all_targets.keys()])
        typer.echo(f"Error: unknown client '{client}'. Choose from: {valid}", err=True)
        raise typer.Exit(code=2)
    return [all_targets[client]]


@app.command("init")
def init_ide(
    client: Annotated[
        str,
        typer.Option(
            help="Target agent: all, claude-code, claude-desktop, cursor, antigravity, opencode."
        ),
    ] = "all",
    config: Annotated[
        Path | None,
        typer.Option(help="Explicit path to an MCP JSON config file to wrap."),
    ] = None,
    runner: Annotated[
        str,
        typer.Option(help="Command runner to emit: 'mcp-gate' or 'uvx'."),
    ] = "mcp-gate",
    mode: Annotated[
        EnforcementMode,
        typer.Option(help="Enforcement mode for wrapped servers: 'enforce' or 'shadow'."),
    ] = EnforcementMode.ENFORCE,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Preview changes without modifying config files."),
    ] = False,
) -> None:
    """Auto-wrap local stdio MCP servers in coding agent configs with mcp-gate."""
    targets = _resolve_targets(client, config)
    if not targets:
        typer.echo("No supported MCP config files found. Pass --config <path> explicitly.")
        return

    for target in targets:
        if not target.path.exists():
            typer.echo(f"[{target.client}] Config not found: {target.path}")
            continue
        summary = wrap_config_file(target, runner=runner, mode=mode.value, dry_run=dry_run)
        prefix = "[DRY-RUN] " if dry_run else ""
        typer.echo(
            f"{prefix}[{summary.client}] {summary.path}: "
            f"wrapped={summary.wrapped} skipped={summary.skipped}"
        )


@app.command("unwrap")
def unwrap_ide(
    client: Annotated[
        str,
        typer.Option(
            help="Target agent: all, claude-code, claude-desktop, cursor, antigravity, opencode."
        ),
    ] = "all",
    config: Annotated[
        Path | None,
        typer.Option(help="Explicit path to an MCP JSON config file to unwrap."),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Preview changes without modifying config files."),
    ] = False,
) -> None:
    """Restore original MCP server commands wrapped by `mcp-gate init`."""
    targets = _resolve_targets(client, config)
    if not targets:
        typer.echo("No supported MCP config files found. Pass --config <path> explicitly.")
        return

    for target in targets:
        if not target.path.exists():
            typer.echo(f"[{target.client}] Config not found: {target.path}")
            continue
        summary = unwrap_config_file(target, dry_run=dry_run)
        prefix = "[DRY-RUN] " if dry_run else ""
        typer.echo(
            f"{prefix}[{summary.client}] {summary.path}: "
            f"unwrapped={summary.unwrapped} skipped={summary.skipped}"
        )


@app.command("reset-taint")
def reset_taint(
    taint_file: Annotated[
        Path | None,
        typer.Option(help="Path to the shared local taint file."),
    ] = None,
) -> None:
    """Clear the shared local stdio session taint state (~/.mcp-gate/taint.json)."""
    effective_taint_file = taint_file or (Path.home() / ".mcp-gate" / "taint.json")
    store = FileTaintStore(effective_taint_file)
    store.clear()
    typer.echo(f"Cleared local MCP-Gate taint state ({effective_taint_file}).")


@app.command("status")
def status(
    pin_file: Annotated[
        Path | None,
        typer.Option(help="Local JSON pin file (~/.mcp-gate/pins.json)."),
    ] = None,
    taint_file: Annotated[
        Path | None,
        typer.Option(help="Shared local taint file (~/.mcp-gate/taint.json)."),
    ] = None,
    audit_file: Annotated[
        Path | None,
        typer.Option(help="Local redacted audit log (~/.mcp-gate/audit.jsonl)."),
    ] = None,
) -> None:
    """Show local MCP-Gate taint state, pinned tool counts, and recent block summary."""
    eff_pin = pin_file or (Path.home() / ".mcp-gate" / "pins.json")
    eff_taint = taint_file or (Path.home() / ".mcp-gate" / "taint.json")
    eff_audit = audit_file or (Path.home() / ".mcp-gate" / "audit.jsonl")

    taint_state = FileTaintStore(eff_taint).get_state()
    if taint_state["tainted"]:
        level = "TAINTED (CRITICAL)" if taint_state.get("critical") else "TAINTED"
        typer.echo(
            f"Taint:  {level} (sources={taint_state['sources']}, "
            f"ttl={taint_state['remaining_seconds']}s)"
        )
    else:
        typer.echo("Taint:  CLEAN")

    pins = asyncio.run(JsonFilePinningStore(eff_pin).list_pinned_tools())
    approved = sum(1 for p in pins if p.status == ToolStatus.APPROVED)
    drifted = sum(1 for p in pins if p.status == ToolStatus.DRIFT_DETECTED)
    quarantined = sum(1 for p in pins if p.status == ToolStatus.QUARANTINED)
    typer.echo(
        f"Pins:   total={len(pins)} approved={approved} "
        f"drift={drifted} quarantined={quarantined} ({eff_pin})"
    )

    audit = JsonlAuditLogger(eff_audit)
    all_events = audit.read_recent(limit=0)
    blocked_events = audit.read_recent(limit=0, blocks_only=True)
    typer.echo(f"Audit:  events={len(all_events)} blocked={len(blocked_events)} ({eff_audit})")


@app.command("pins")
def list_pins(
    status_filter: Annotated[
        str,
        typer.Option("--status", help="Filter: all, approved, drift, quarantined."),
    ] = "all",
    diff: Annotated[
        bool,
        typer.Option("--diff", help="Show unified schema diff for drifted/quarantined tools."),
    ] = False,
    pin_file: Annotated[
        Path | None,
        typer.Option(help="Local JSON pin file (~/.mcp-gate/pins.json)."),
    ] = None,
) -> None:
    """List local cryptographic tool pins (and optional rug-pull diffs)."""
    eff_pin = pin_file or (Path.home() / ".mcp-gate" / "pins.json")
    status_map = {
        "approved": ToolStatus.APPROVED,
        "drift": ToolStatus.DRIFT_DETECTED,
        "quarantined": ToolStatus.QUARANTINED,
    }
    target_status = None if status_filter == "all" else status_map.get(status_filter.lower())
    if status_filter != "all" and target_status is None:
        typer.echo("Error: --status must be one of all, approved, drift, quarantined", err=True)
        raise typer.Exit(code=2)

    records = asyncio.run(JsonFilePinningStore(eff_pin).list_pinned_tools(status=target_status))
    if not records:
        typer.echo("No pinned tools found.")
        return

    for rec in records:
        typer.echo(
            f"[{rec.status.value:14s}] {rec.server_id}/{rec.tool_name} "
            f"sha256={rec.schema_hash[:12]}"
        )
        if diff and rec.pending_schema_json is not None:
            typer.echo(
                generate_schema_diff(
                    rec.approved_schema_json, rec.pending_schema_json, rec.tool_name
                )
            )


@app.command("approve")
def approve_pin(
    server_id: Annotated[str, typer.Argument(help="Server ID of the tool to approve.")],
    tool_name: Annotated[str, typer.Argument(help="Tool name to approve.")],
    pin_file: Annotated[
        Path | None,
        typer.Option(help="Local JSON pin file (~/.mcp-gate/pins.json)."),
    ] = None,
) -> None:
    """Approve a drifted or quarantined tool pin in ~/.mcp-gate/pins.json."""
    eff_pin = pin_file or (Path.home() / ".mcp-gate" / "pins.json")
    store = JsonFilePinningStore(eff_pin)
    rec = asyncio.run(store.get_pinned_tool(server_id, tool_name))
    if rec is None:
        typer.echo(f"Error: pin not found for {server_id}/{tool_name}", err=True)
        raise typer.Exit(code=1)

    target_schema = rec.pending_schema_json or rec.approved_schema_json
    new_hash, canonical = compute_schema_hash(target_schema)
    updated = asyncio.run(
        store.approve_tool(
            tool_id=rec.id,
            new_schema_hash=new_hash,
            new_schema_json=canonical,
        )
    )
    assert updated is not None
    typer.echo(f"Approved {server_id}/{tool_name} (sha256={updated.schema_hash[:12]}).")


@app.command("logs")
def show_logs(
    limit: Annotated[int, typer.Option(help="Number of recent audit entries to show.")] = 20,
    blocks_only: Annotated[
        bool,
        typer.Option("--blocks-only", help="Show only blocked/stripped/shadow-would-block events."),
    ] = False,
    audit_file: Annotated[
        Path | None,
        typer.Option(help="Local redacted audit log (~/.mcp-gate/audit.jsonl)."),
    ] = None,
) -> None:
    """Inspect recent redacted local MCP-Gate audit log entries."""
    eff_audit = audit_file or (Path.home() / ".mcp-gate" / "audit.jsonl")
    entries = JsonlAuditLogger(eff_audit).read_recent(limit=limit, blocks_only=blocks_only)
    if not entries:
        typer.echo("No matching audit log entries.")
        return

    for e in entries:
        ts = str(e.get("timestamp", ""))[:19]
        dec = str(e.get("decision", ""))
        srv = str(e.get("server_id", ""))
        tool = str(e.get("tool_name") or e.get("mcp_method", ""))
        reason = str(e.get("reason", ""))
        suffix = f" — {reason}" if reason else ""
        typer.echo(f"{ts} [{dec}] {srv}/{tool}{suffix}")


@app.command("verify-audit")
def verify_audit(
    url: Annotated[str, typer.Option(help="MCP-Gate base URL.")] = "http://127.0.0.1:8000",
    token: Annotated[
        str | None, typer.Option(envvar="MCP_GATE_ADMIN_TOKEN", help="Admin token.")
    ] = None,
) -> None:
    """Verify cryptographic integrity of the SHA-256 hash-chained audit ledger."""
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    resp = httpx.get(f"{url.rstrip('/')}/admin/audit/verify", headers=headers, timeout=10.0)
    resp.raise_for_status()
    data = resp.json()
    if data["valid"]:
        typer.echo(
            f"AUDIT CHAIN VALID: checked={data['checked_events']}/{data['total_events']} "
            f"head={data['head_hash'][:16]}..."
        )
    else:
        typer.echo(
            f"AUDIT CHAIN TAMPERED at event id={data['broken_at_id']} "
            f"(checked={data['checked_events']}/{data['total_events']})",
            err=True,
        )
        raise typer.Exit(code=1)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
