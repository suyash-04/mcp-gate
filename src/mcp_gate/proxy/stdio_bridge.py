"""Zero-infrastructure stdio MCP sidecar bridge (mcp-gate wrap -- <cmd>)."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

from mcp_gate.config import EnforcementMode, PolicyConfig, RiskTier
from mcp_gate.db.postgres import AuditEventCreate, PinnedToolRecord, ToolStatus
from mcp_gate.proxy.jsonrpc import (
    ERR_DLP_BLOCKED,
    ERR_RUG_PULL_DETECTED,
    ERR_TAINT_BLOCKED,
    JsonRpcParseError,
    build_error_response,
    parse_jsonrpc_messages,
)
from mcp_gate.security.classifier import CombinedContextDetector
from mcp_gate.security.dlp import evaluate_argument_policy
from mcp_gate.security.output_guard import (
    append_injection_warning,
    extract_text_from_mcp_result,
    scan_untrusted_tool_output,
)
from mcp_gate.security.pinning import SchemaPinningEngine
from mcp_gate.security.risk_inference import infer_tool_risk
from mcp_gate.security.workspace_guard import evaluate_workspace_safe_write

logger = logging.getLogger("mcp_gate.stdio")


@contextmanager
def _exclusive_file_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an advisory exclusive lock on POSIX systems to serialize multi-process writes."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as lock_fh:
        if fcntl is not None:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


class JsonFilePinningStore:
    """Lightweight JSON-file PinningRepository for zero-Docker local stdio wrapping."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._records: dict[tuple[str, str], PinnedToolRecord] = {}
        self._by_id: dict[int, PinnedToolRecord] = {}
        self._next_id = 1
        self.audit_events: list[AuditEventCreate] = []
        self._load()

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            for item in raw.get("tools", []):
                rec = PinnedToolRecord.model_validate(item)
                self._records[(rec.server_id, rec.tool_name)] = rec
                self._by_id[rec.id] = rec
                self._next_id = max(self._next_id, rec.id + 1)
        except Exception:
            logger.warning("Could not load pin file %s; starting fresh", self._path)

    def _save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self._path.with_suffix(".lock")
        with _exclusive_file_lock(lock_path):
            merged: dict[tuple[str, str], PinnedToolRecord] = {}
            next_id = self._next_id
            if self._path.exists():
                try:
                    raw = json.loads(self._path.read_text(encoding="utf-8"))
                    for item in raw.get("tools", []):
                        rec = PinnedToolRecord.model_validate(item)
                        merged[(rec.server_id, rec.tool_name)] = rec
                        next_id = max(next_id, rec.id + 1)
                except Exception:
                    logger.warning("Could not reload pin file %s during merge", self._path)

            used_ids = {r.id for key, r in merged.items() if key not in self._records}
            for key, rec in list(self._records.items()):
                if rec.id in used_ids:
                    rec = rec.model_copy(update={"id": next_id})
                    next_id += 1
                    self._records[key] = rec
                used_ids.add(rec.id)
                merged[key] = rec

            self._records = merged
            self._by_id = {r.id: r for r in merged.values()}
            self._next_id = max(next_id, max(self._by_id.keys(), default=0) + 1)

            payload = {"tools": [r.model_dump(mode="json") for r in self._by_id.values()]}
            tmp_path = self._path.with_suffix(f".tmp.{os.getpid()}")
            tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            try:
                tmp_path.chmod(0o600)
            except OSError:
                pass
            os.replace(tmp_path, self._path)

    async def get_pinned_tool(self, server_id: str, tool_name: str) -> PinnedToolRecord | None:
        return self._records.get((server_id, tool_name))

    async def get_pinned_tool_by_id(self, tool_id: int) -> PinnedToolRecord | None:
        return self._by_id.get(tool_id)

    async def list_pinned_tools(
        self,
        *,
        server_id: str | None = None,
        status: ToolStatus | None = None,
    ) -> list[PinnedToolRecord]:
        # Reload from disk so separate mcp-gate wrap subprocesses see other servers' tools
        self._load()
        items = list(self._by_id.values())
        if server_id is not None:
            items = [r for r in items if r.server_id == server_id]
        if status is not None:
            items = [r for r in items if r.status == status]
        return items

    async def insert_pinned_tool(
        self,
        *,
        server_id: str,
        tool_name: str,
        schema_hash: str,
        schema_json: dict[str, Any],
        status: ToolStatus,
    ) -> PinnedToolRecord:
        now = datetime.now(UTC)
        rec = PinnedToolRecord(
            id=self._next_id,
            server_id=server_id,
            tool_name=tool_name,
            schema_hash=schema_hash,
            approved_schema_json=schema_json,
            pending_schema_json=None,
            status=status,
            created_at=now,
            updated_at=now,
        )
        self._next_id += 1
        self._records[(server_id, tool_name)] = rec
        self._by_id[rec.id] = rec
        self._save()
        return rec

    async def mark_drift_detected(
        self,
        *,
        server_id: str,
        tool_name: str,
        pending_schema_json: dict[str, Any],
    ) -> PinnedToolRecord:
        rec = self._records[(server_id, tool_name)]
        updated = rec.model_copy(
            update={
                "pending_schema_json": pending_schema_json,
                "status": ToolStatus.DRIFT_DETECTED,
                "updated_at": datetime.now(UTC),
            }
        )
        self._records[(server_id, tool_name)] = updated
        self._by_id[updated.id] = updated
        self._save()
        return updated

    async def mark_quarantined(
        self,
        *,
        server_id: str,
        tool_name: str,
        schema_hash: str,
        schema_json: dict[str, Any],
    ) -> PinnedToolRecord:
        existing = self._records.get((server_id, tool_name))
        if existing is None:
            return await self.insert_pinned_tool(
                server_id=server_id,
                tool_name=tool_name,
                schema_hash=schema_hash,
                schema_json=schema_json,
                status=ToolStatus.QUARANTINED,
            )
        updated = existing.model_copy(
            update={
                "pending_schema_json": schema_json,
                "status": ToolStatus.QUARANTINED,
                "updated_at": datetime.now(UTC),
            }
        )
        self._records[(server_id, tool_name)] = updated
        self._by_id[updated.id] = updated
        self._save()
        return updated

    async def approve_tool(
        self,
        *,
        tool_id: int,
        new_schema_hash: str,
        new_schema_json: dict[str, Any],
    ) -> PinnedToolRecord | None:
        rec = self._by_id.get(tool_id)
        if rec is None:
            return None
        updated = rec.model_copy(
            update={
                "schema_hash": new_schema_hash,
                "approved_schema_json": new_schema_json,
                "pending_schema_json": None,
                "status": ToolStatus.APPROVED,
                "updated_at": datetime.now(UTC),
            }
        )
        self._records[(updated.server_id, updated.tool_name)] = updated
        self._by_id[updated.id] = updated
        self._save()
        return updated

    async def insert_audit_event(self, event: AuditEventCreate) -> int:
        self.audit_events.append(event)
        return len(self.audit_events)


class FileTaintStore:
    """TTL-backed JSON taint store shared across concurrent `mcp-gate wrap` subprocesses."""

    def __init__(self, path: Path, *, ttl_seconds: float = 900.0) -> None:
        self._path = path
        self._ttl_seconds = ttl_seconds

    def get_state(self) -> dict[str, Any]:
        """Return active taint state including remaining TTL seconds and severity."""
        empty = {
            "tainted": False,
            "critical": False,
            "sources": [],
            "remaining_seconds": 0.0,
        }
        if not self._path.exists():
            return empty
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except Exception:
            return empty
        if not isinstance(raw, dict):
            return empty
        expires_at = float(raw.get("expires_at", 0.0))
        remaining = max(0.0, expires_at - time.time())
        if remaining <= 0.0:
            return empty
        sources = raw.get("sources", [])
        clean_sources = [str(s) for s in sources] if isinstance(sources, list) else []
        return {
            "tainted": bool(clean_sources),
            "critical": bool(raw.get("critical", False)) and bool(clean_sources),
            "sources": clean_sources,
            "remaining_seconds": round(remaining, 1),
        }

    def get_active_sources(self) -> list[str]:
        return list(self.get_state()["sources"])

    def mark_tainted(self, source: str, *, critical: bool = False) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self._path.with_suffix(".lock")
        with _exclusive_file_lock(lock_path):
            state = self.get_state()
            sources = list(state["sources"])
            if source not in sources:
                sources.append(source)
            is_critical = bool(state["critical"]) or critical
            now = time.time()
            payload = {
                "tainted_at": now,
                "expires_at": now + self._ttl_seconds,
                "critical": is_critical,
                "sources": sources,
            }
            tmp_path = self._path.with_suffix(f".tmp.{os.getpid()}")
            tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            try:
                tmp_path.chmod(0o600)
            except OSError:
                pass
            os.replace(tmp_path, self._path)

    def clear(self) -> None:
        if self._path.exists():
            self._path.unlink()


class JsonlAuditLogger:
    """Append-only redacted JSONL audit log for zero-Docker local stdio sessions."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def record(
        self,
        *,
        server_id: str,
        mcp_method: str,
        tool_name: str | None,
        decision: str,
        reason: str = "",
        tainted: bool = False,
        mode: str = "enforce",
    ) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "timestamp": datetime.now(UTC).isoformat(),
            "server_id": server_id,
            "mcp_method": mcp_method,
            "tool_name": tool_name,
            "decision": decision,
            "reason": reason,
            "tainted": tainted,
            "mode": mode,
        }
        is_new = not self._path.exists()
        with self._path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, separators=(",", ":")) + "\n")
        if is_new:
            try:
                self._path.chmod(0o600)
            except OSError:
                pass

    def read_recent(self, *, limit: int = 20, blocks_only: bool = False) -> list[dict[str, Any]]:
        if not self._path.exists():
            return []
        entries: list[dict[str, Any]] = []
        for line in self._path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            if blocks_only:
                dec = str(obj.get("decision", ""))
                if not (
                    dec.startswith("BLOCK")
                    or dec.startswith("STRIP")
                    or dec.startswith("OUTPUT_INJECTION")
                    or "WOULD_" in dec
                ):
                    continue
            entries.append(obj)
        return entries[-limit:] if limit > 0 else entries


class StdioSecurityBridge:
    """Intercepts newline-delimited JSON-RPC 2.0 traffic for local stdio MCP servers."""

    def __init__(
        self,
        *,
        server_id: str,
        pinning_engine: SchemaPinningEngine,
        policy_config: PolicyConfig,
        detector: CombinedContextDetector | None = None,
        enforcement_mode: EnforcementMode = EnforcementMode.ENFORCE,
        taint_store: FileTaintStore | None = None,
        auto_infer_risk: bool = True,
        workspace_root: Path | None = None,
        audit_logger: JsonlAuditLogger | None = None,
    ) -> None:
        self._server_id = server_id
        self._pinning_engine = pinning_engine
        self._policy_config = policy_config
        self._detector = detector
        self._enforcement_mode = enforcement_mode
        self._taint_store = taint_store
        self._auto_infer_risk = auto_infer_risk
        self._workspace_root = workspace_root
        self._audit_logger = audit_logger
        self._pending: dict[int | str, tuple[str, str | None]] = {}
        self._tool_descriptions: dict[str, str] = {}
        self._tool_annotations: dict[str, dict[str, Any]] = {}
        self._tainted = False
        self._critical_taint = False
        self._taint_sources: list[str] = []
        self.shadow_events: list[str] = []

    def _is_critical_taint(self) -> bool:
        if self._critical_taint:
            return True
        if self._taint_store is not None:
            return bool(self._taint_store.get_state().get("critical", False))
        return False

    def _audit(
        self,
        *,
        mcp_method: str,
        tool_name: str | None,
        decision: str,
        reason: str = "",
        tainted: bool = False,
    ) -> None:
        if self._audit_logger is not None:
            self._audit_logger.record(
                server_id=self._server_id,
                mcp_method=mcp_method,
                tool_name=tool_name,
                decision=decision,
                reason=reason,
                tainted=tainted,
                mode=self._enforcement_mode.value,
            )

    def _resolve_risk(self, tool_name: str) -> RiskTier:
        server_policy = self._policy_config.get_server(self._server_id)
        tool_policy = server_policy.tools.get(tool_name) if server_policy is not None else None
        if tool_policy is not None:
            return tool_policy.risk
        if self._auto_infer_risk:
            return infer_tool_risk(
                tool_name,
                self._tool_descriptions.get(tool_name, ""),
                self._tool_annotations.get(tool_name),
            )
        return RiskTier.TRUSTED_READ

    def _active_taint_sources(self) -> list[str]:
        sources: list[str] = list(self._taint_sources) if self._tainted else []
        if self._taint_store is not None:
            sources.extend(self._taint_store.get_active_sources())
        return sorted(set(sources))

    def _error_line(self, request_id: int | str | None, code: int, message: str) -> bytes:
        env = build_error_response(request_id=request_id, code=code, message=message)
        return (json.dumps(env.to_payload(), separators=(",", ":")) + "\n").encode("utf-8")

    async def process_client_line(self, line: bytes) -> tuple[bytes | None, bytes | None]:
        """Inspect a client -> server JSON-RPC line.

        Returns (forward_to_child, direct_error_to_client).
        """
        if not line.strip():
            return line, None

        try:
            messages = parse_jsonrpc_messages(line)
        except JsonRpcParseError:
            return line, None

        msg = messages[0]
        if msg.id is not None:
            self._pending[msg.id] = (msg.method, msg.tool_name)

        if msg.method == "tools/call" and msg.tool_name:
            tool_name = msg.tool_name
            server_policy = self._policy_config.get_server(self._server_id)
            tool_policy = server_policy.tools.get(tool_name) if server_policy is not None else None
            args = (
                msg.params.get("arguments", {})
                if isinstance(msg.params, dict) and isinstance(msg.params.get("arguments"), dict)
                else {}
            )

            # 1. Pin status enforcement
            pin_ok, pin_reason = await self._pinning_engine.verify_tool_call_allowed(
                self._server_id,
                tool_name,
                session_id="stdio",
            )
            if not pin_ok:
                if self._enforcement_mode == EnforcementMode.SHADOW:
                    self.shadow_events.append(f"WOULD_BLOCK_UNAPPROVED_TOOL:{tool_name}")
                    self._audit(
                        mcp_method="tools/call",
                        tool_name=tool_name,
                        decision="WOULD_BLOCK_PIN",
                        reason=pin_reason,
                    )
                    logger.warning("[SHADOW] %s", pin_reason)
                else:
                    self._audit(
                        mcp_method="tools/call",
                        tool_name=tool_name,
                        decision="BLOCK_PIN",
                        reason=pin_reason,
                    )
                    return None, self._error_line(
                        msg.id,
                        ERR_RUG_PULL_DETECTED,
                        f"Blocked by MCP-Gate Pinning Policy ({pin_reason})",
                    )

            # 2. Outbound DLP & argument rules
            dlp_verdict = evaluate_argument_policy(args, tool_policy)
            if dlp_verdict.blocked:
                reason = "; ".join(dlp_verdict.reasons)
                if self._enforcement_mode == EnforcementMode.SHADOW:
                    self.shadow_events.append(f"WOULD_BLOCK_DLP:{tool_name}")
                    self._audit(
                        mcp_method="tools/call",
                        tool_name=tool_name,
                        decision="WOULD_BLOCK_DLP",
                        reason=reason,
                    )
                    logger.warning("[SHADOW] DLP violation on %s: %s", tool_name, reason)
                else:
                    self._audit(
                        mcp_method="tools/call",
                        tool_name=tool_name,
                        decision="BLOCK_DLP",
                        reason=reason,
                    )
                    return None, self._error_line(
                        msg.id,
                        ERR_DLP_BLOCKED,
                        f"Blocked by MCP-Gate DLP Policy ({reason})",
                    )

            # 3. Session taint enforcement (local + cross-subprocess shared taint)
            active_sources = self._active_taint_sources()
            if active_sources and self._resolve_risk(tool_name) == RiskTier.SENSITIVE_WRITE:
                sources = ", ".join(active_sources)
                guard_reason = ""
                if self._is_critical_taint():
                    guard_reason = "; CRITICAL indirect injection detected in session"
                elif self._workspace_root is not None:
                    guard = evaluate_workspace_safe_write(tool_name, args, self._workspace_root)
                    if guard.allowed:
                        self._audit(
                            mcp_method="tools/call",
                            tool_name=tool_name,
                            decision="ALLOW_TAINTED_WORKSPACE_WRITE",
                            reason=guard.reason,
                            tainted=True,
                        )
                        return line, None
                    guard_reason = f"; {guard.reason}"

                if self._enforcement_mode == EnforcementMode.SHADOW:
                    self.shadow_events.append(f"WOULD_BLOCK_TAINT:{tool_name}")
                    self._audit(
                        mcp_method="tools/call",
                        tool_name=tool_name,
                        decision="WOULD_BLOCK_TAINT",
                        reason=f"tainted by [{sources}]{guard_reason}",
                        tainted=True,
                    )
                    logger.warning(
                        "[SHADOW] Tainted call to %s (tainted by %s)", tool_name, sources
                    )
                else:
                    self._audit(
                        mcp_method="tools/call",
                        tool_name=tool_name,
                        decision="BLOCK_TAINT",
                        reason=f"tainted by [{sources}]{guard_reason}",
                        tainted=True,
                    )
                    return None, self._error_line(
                        msg.id,
                        ERR_TAINT_BLOCKED,
                        f"Blocked by MCP-Gate Taint Policy (Session tainted by [{sources}]"
                        f"{guard_reason}; run 'mcp-gate reset-taint' to clear)",
                    )

            self._audit(
                mcp_method="tools/call",
                tool_name=tool_name,
                decision="ALLOW",
                tainted=bool(active_sources),
            )

        return line, None

    async def process_server_line(self, line: bytes) -> bytes:
        """Inspect a server -> client JSON-RPC line (tools/list pinning & untrusted read taint)."""
        if not line.strip():
            return line
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            return line
        if not isinstance(payload, dict):
            return line

        req_id = payload.get("id")
        pending = self._pending.pop(req_id, None) if req_id is not None else None
        method, tool_name = pending if pending is not None else (None, None)

        if (
            method == "tools/list"
            and isinstance(payload.get("result"), dict)
            and isinstance(payload["result"].get("tools"), list)
        ):
            for t in payload["result"]["tools"]:
                if isinstance(t, dict) and isinstance(t.get("name"), str):
                    self._tool_descriptions[t["name"]] = str(t.get("description") or "")
                    if isinstance(t.get("annotations"), dict):
                        self._tool_annotations[t["name"]] = t["annotations"]
            pin_res = await self._pinning_engine.verify_and_filter_tools(
                server_id=self._server_id,
                tools_list=payload["result"]["tools"],
                session_id="stdio",
            )
            if pin_res.blocked_tools:
                if self._enforcement_mode == EnforcementMode.SHADOW:
                    self.shadow_events.append(
                        f"WOULD_STRIP_TOOLS:{','.join(pin_res.blocked_tools)}"
                    )
                    self._audit(
                        mcp_method="tools/list",
                        tool_name=",".join(pin_res.blocked_tools),
                        decision="WOULD_STRIP_TOOLS",
                        reason="drifted or poisoned tool schema",
                    )
                    logger.warning(
                        "[SHADOW] Would strip tools %s on %s",
                        pin_res.blocked_tools,
                        self._server_id,
                    )
                    return line
                self._audit(
                    mcp_method="tools/list",
                    tool_name=",".join(pin_res.blocked_tools),
                    decision="STRIP_TOOLS",
                    reason="drifted or poisoned tool schema",
                )
                updated = dict(payload)
                updated["result"] = {**payload["result"], "tools": pin_res.allowed_tools}
                return (
                    json.dumps(updated, separators=(",", ":"), ensure_ascii=False) + "\n"
                ).encode("utf-8")

        is_untrusted_tool = (
            method == "tools/call"
            and bool(tool_name)
            and self._resolve_risk(str(tool_name)) == RiskTier.UNTRUSTED_READ
        )
        is_untrusted_channel = method in ("resources/read", "prompts/get")

        if is_untrusted_tool or is_untrusted_channel:
            source_label = str(tool_name) if is_untrusted_tool else str(method)
            output_text = (
                extract_text_from_mcp_result(payload["result"])
                if isinstance(payload.get("result"), dict)
                else ""
            )
            verdict = await scan_untrusted_tool_output(
                output_text,
                detector=self._detector,
                threshold=self._policy_config.global_policy.injection_threshold,
            )
            self._tainted = True
            if verdict.flagged:
                self._critical_taint = True
            self._taint_sources.append(source_label)
            if self._taint_store is not None:
                self._taint_store.mark_tainted(
                    f"{self._server_id}:{source_label}",
                    critical=verdict.flagged,
                )

            if verdict.flagged:
                reason = "; ".join(verdict.reasons) or f"score={verdict.score:.2f}"
                if self._enforcement_mode == EnforcementMode.SHADOW:
                    self.shadow_events.append(f"WOULD_FLAG_OUTPUT_INJECTION:{source_label}")
                    self._audit(
                        mcp_method=str(method),
                        tool_name=source_label,
                        decision="WOULD_FLAG_OUTPUT_INJECTION",
                        reason=f"score={verdict.score:.2f}; {reason}",
                        tainted=True,
                    )
                    return line
                self._audit(
                    mcp_method=str(method),
                    tool_name=source_label,
                    decision="OUTPUT_INJECTION_DETECTED",
                    reason=f"score={verdict.score:.2f}; {reason}",
                    tainted=True,
                )
                if isinstance(payload.get("result"), dict):
                    updated = dict(payload)
                    updated["result"] = append_injection_warning(
                        payload["result"],
                        server_id=self._server_id,
                        tool_name=source_label,
                        verdict=verdict,
                    )
                    return (
                        json.dumps(updated, separators=(",", ":"), ensure_ascii=False) + "\n"
                    ).encode("utf-8")
            else:
                self._audit(
                    mcp_method=str(method),
                    tool_name=source_label,
                    decision="TAINT_MARKED",
                    reason=f"untrusted {method} tainted session",
                    tainted=True,
                )

        return line

    async def run_subprocess(self, cmd: list[str]) -> int:
        """Spawn child MCP server and bridge stdin/stdout through MCP-Gate security controls."""
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=sys.stderr,
        )
        assert proc.stdin is not None and proc.stdout is not None

        loop = asyncio.get_running_loop()
        stdin_reader = asyncio.StreamReader()
        protocol = asyncio.StreamReaderProtocol(stdin_reader)
        await loop.connect_read_pipe(lambda: protocol, sys.stdin.buffer)

        async def _pump_client_to_server() -> None:
            assert proc.stdin is not None
            try:
                while True:
                    line = await stdin_reader.readline()
                    if not line:
                        break
                    forward, err_reply = await self.process_client_line(line)
                    if err_reply is not None:
                        sys.stdout.buffer.write(err_reply)
                        sys.stdout.buffer.flush()
                    elif forward is not None:
                        proc.stdin.write(forward)
                        await proc.stdin.drain()
            finally:
                proc.stdin.close()

        async def _pump_server_to_client() -> None:
            assert proc.stdout is not None
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                filtered = await self.process_server_line(line)
                sys.stdout.buffer.write(filtered)
                sys.stdout.buffer.flush()

        await asyncio.gather(_pump_client_to_server(), _pump_server_to_client())
        return await proc.wait()
