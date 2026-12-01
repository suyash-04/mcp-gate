"""Cryptographic tool-schema pinning (SHA-256), drift detection, and poisoning quarantine."""

from __future__ import annotations

import difflib
import hashlib
import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from mcp_gate.config import PinningMode
from mcp_gate.db.postgres import (
    AuditEventCreate,
    PinnedToolRecord,
    PinningRepository,
    ToolStatus,
)
from mcp_gate.security.classifier import CombinedContextDetector

logger = logging.getLogger("mcp_gate.security.pinning")

CANONICAL_TOOL_FIELDS: tuple[str, ...] = ("name", "description", "inputSchema", "annotations")


@dataclass(slots=True)
class DriftReport:
    """Details of a single tool blocked due to schema drift."""

    server_id: str
    tool_name: str
    expected_hash: str
    observed_hash: str
    diff: str


@dataclass(slots=True)
class PinningResult:
    """Outcome of verifying a tools/list catalog against PostgreSQL pins & poisoning scans."""

    allowed_tools: list[dict[str, Any]] = field(default_factory=list)
    blocked_tools: list[str] = field(default_factory=list)
    drifts: list[DriftReport] = field(default_factory=list)
    poisoned_tools: list[str] = field(default_factory=list)


def extract_canonical_tool_schema(tool: Mapping[str, Any]) -> dict[str, Any]:
    """Extract the canonical security-relevant subset of an MCP tool definition."""
    extracted: dict[str, Any] = {}
    for key in CANONICAL_TOOL_FIELDS:
        if key in tool and tool[key] is not None:
            extracted[key] = tool[key]
    return extracted


def canonicalize_schema(schema: Mapping[str, Any]) -> str:
    """Serialize a schema mapping using RFC 8785-style deterministic JSON."""
    return json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_schema_hash(tool: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """Return (sha256_hex, canonical_schema_dict) for an MCP tool object."""
    canonical_schema = extract_canonical_tool_schema(tool)
    canonical_bytes = canonicalize_schema(canonical_schema).encode("utf-8")
    digest = hashlib.sha256(canonical_bytes).hexdigest()
    return digest, canonical_schema


def generate_schema_diff(
    approved_schema: Mapping[str, Any],
    pending_schema: Mapping[str, Any],
    tool_name: str,
) -> str:
    """Generate a unified diff between approved and newly observed tool schemas."""
    approved_lines = json.dumps(
        approved_schema, sort_keys=True, indent=2, ensure_ascii=False
    ).splitlines()
    pending_lines = json.dumps(
        pending_schema, sort_keys=True, indent=2, ensure_ascii=False
    ).splitlines()
    diff_lines = difflib.unified_diff(
        approved_lines,
        pending_lines,
        fromfile=f"approved/{tool_name}.json",
        tofile=f"pending/{tool_name}.json",
        lineterm="",
    )
    return "\n".join(diff_lines)


class SchemaPinningEngine:
    """Deterministic SHA-256 schema pinning, rug-pull defense, and poisoning quarantine."""

    def __init__(
        self,
        store: PinningRepository,
        *,
        default_mode: PinningMode = PinningMode.TOFU,
        detector: CombinedContextDetector | None = None,
        external_tool_names_by_server: Mapping[str, frozenset[str]] | None = None,
    ) -> None:
        self._store = store
        self._default_mode = default_mode
        self._detector = detector
        self._external_tools = external_tool_names_by_server or {}

    async def verify_and_filter_tools(
        self,
        server_id: str,
        tools_list: list[dict[str, Any]],
        *,
        session_id: str | None = None,
        mode: PinningMode | None = None,
    ) -> PinningResult:
        """Verify tools_list against pins and strip unapproved, drifted, or poisoned tools."""
        effective_mode = mode or self._default_mode
        result = PinningResult()
        external_tool_names = self._external_tools.get(server_id, frozenset())
        has_newly_pinned_tools = False

        for tool in tools_list:
            tool_name = tool.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                result.blocked_tools.append("<unnamed>")
                continue

            schema_hash, canonical_schema = compute_schema_hash(tool)
            existing = await self._store.get_pinned_tool(server_id, tool_name)

            if existing is None:
                if self._detector is not None:
                    verdict = await self._detector.scan_tool(
                        tool, external_tool_names=external_tool_names
                    )
                    if verdict.flagged:
                        await self._store.mark_quarantined(
                            server_id=server_id,
                            tool_name=tool_name,
                            schema_hash=schema_hash,
                            schema_json=canonical_schema,
                        )
                        await self._store.insert_audit_event(
                            AuditEventCreate(
                                session_id=session_id,
                                server_id=server_id,
                                method="tools/list",
                                tool_name=tool_name,
                                decision="BLOCK_POISONING",
                                reason="; ".join(verdict.reasons) or "Poisoned tool description",
                                detector_score=verdict.score,
                            )
                        )
                        result.blocked_tools.append(tool_name)
                        result.poisoned_tools.append(tool_name)
                        continue

                if effective_mode == PinningMode.TOFU:
                    await self._store.insert_pinned_tool(
                        server_id=server_id,
                        tool_name=tool_name,
                        schema_hash=schema_hash,
                        schema_json=canonical_schema,
                        status=ToolStatus.APPROVED,
                    )
                    result.allowed_tools.append(tool)
                    has_newly_pinned_tools = True
                else:
                    await self._store.insert_pinned_tool(
                        server_id=server_id,
                        tool_name=tool_name,
                        schema_hash=schema_hash,
                        schema_json=canonical_schema,
                        status=ToolStatus.PENDING_APPROVAL,
                    )
                    await self._store.insert_audit_event(
                        AuditEventCreate(
                            session_id=session_id,
                            server_id=server_id,
                            method="tools/list",
                            tool_name=tool_name,
                            decision="BLOCK_PENDING_APPROVAL",
                            reason=f"Strict mode quarantined new tool '{tool_name}'",
                        )
                    )
                    result.blocked_tools.append(tool_name)
                continue

            if existing.schema_hash == schema_hash:
                if existing.status == ToolStatus.APPROVED:
                    result.allowed_tools.append(tool)
                else:
                    result.blocked_tools.append(tool_name)
                continue

            # Hash mismatch: RUG PULL / DRIFT DETECTED -> fail closed
            await self._store.mark_drift_detected(
                server_id=server_id,
                tool_name=tool_name,
                pending_schema_json=canonical_schema,
            )
            diff = generate_schema_diff(
                existing.approved_schema_json,
                canonical_schema,
                tool_name,
            )
            reason = (
                f"Schema hash mismatch for '{tool_name}' "
                f"(expected {existing.schema_hash[:12]}, got {schema_hash[:12]})"
            )
            await self._store.insert_audit_event(
                AuditEventCreate(
                    session_id=session_id,
                    server_id=server_id,
                    method="tools/list",
                    tool_name=tool_name,
                    decision="BLOCK_RUG_PULL",
                    reason=reason,
                )
            )
            logger.critical(
                json.dumps(
                    {
                        "event": "rug_pull_detected",
                        "server_id": server_id,
                        "tool_name": tool_name,
                        "session_id": session_id,
                        "expected_hash": existing.schema_hash,
                        "observed_hash": schema_hash,
                    },
                    separators=(",", ":"),
                )
            )
            result.blocked_tools.append(tool_name)
            result.drifts.append(
                DriftReport(
                    server_id=server_id,
                    tool_name=tool_name,
                    expected_hash=existing.schema_hash,
                    observed_hash=schema_hash,
                    diff=diff,
                )
            )

        # Combined-context scan whenever new tools enter the active catalog
        if self._detector is not None and has_newly_pinned_tools and result.allowed_tools:
            catalog: dict[str, list[Mapping[str, Any]]] = {server_id: list(result.allowed_tools)}
            other_approved = await self._store.list_pinned_tools(status=ToolStatus.APPROVED)
            for rec in other_approved:
                if rec.server_id != server_id:
                    catalog.setdefault(rec.server_id, []).append(rec.approved_schema_json)

            combined_verdict = await self._detector.scan_combined_catalog(catalog)
            if combined_verdict.flagged:
                reason = "Combined-context split-poisoning detected: " + (
                    "; ".join(combined_verdict.reasons) or "catalog flagged"
                )
                for tool in result.allowed_tools:
                    t_name = str(tool.get("name", "<unnamed>"))
                    t_hash, t_canonical = compute_schema_hash(tool)
                    await self._store.mark_quarantined(
                        server_id=server_id,
                        tool_name=t_name,
                        schema_hash=t_hash,
                        schema_json=t_canonical,
                    )
                    await self._store.insert_audit_event(
                        AuditEventCreate(
                            session_id=session_id,
                            server_id=server_id,
                            method="tools/list",
                            tool_name=t_name,
                            decision="BLOCK_POISONING",
                            reason=reason,
                            detector_score=combined_verdict.score,
                        )
                    )
                    result.blocked_tools.append(t_name)
                    result.poisoned_tools.append(t_name)
                result.allowed_tools.clear()

        return result

    async def verify_tool_call_allowed(
        self,
        server_id: str,
        tool_name: str,
        *,
        session_id: str | None = None,
        mode: PinningMode | None = None,
    ) -> tuple[bool, str | None]:
        """Enforce pinned tool status on tools/call (closes TOCTOU bypass after rug pull)."""
        effective_mode = mode or self._default_mode
        existing = await self._store.get_pinned_tool(server_id, tool_name)

        if existing is None:
            if effective_mode == PinningMode.STRICT:
                reason = f"Strict mode blocked unpinned tool '{tool_name}' on '{server_id}'"
                await self._store.insert_audit_event(
                    AuditEventCreate(
                        session_id=session_id,
                        server_id=server_id,
                        method="tools/call",
                        tool_name=tool_name,
                        decision="BLOCK_UNAPPROVED_TOOL",
                        reason=reason,
                    )
                )
                return False, reason
            return True, None

        if existing.status != ToolStatus.APPROVED:
            reason = (
                f"Tool '{tool_name}' on '{server_id}' has status "
                f"{existing.status.value} and cannot be invoked"
            )
            await self._store.insert_audit_event(
                AuditEventCreate(
                    session_id=session_id,
                    server_id=server_id,
                    method="tools/call",
                    tool_name=tool_name,
                    decision="BLOCK_UNAPPROVED_TOOL",
                    reason=reason,
                )
            )
            return False, reason

        return True, None

    async def approve_pinned_tool(self, tool_id: int) -> PinnedToolRecord | None:
        """Approve a pending, quarantined, or drifted tool, re-pinning its latest schema hash."""
        existing = await self._store.get_pinned_tool_by_id(tool_id)
        if existing is None:
            return None

        target_schema = existing.pending_schema_json or existing.approved_schema_json
        new_hash = hashlib.sha256(canonicalize_schema(target_schema).encode("utf-8")).hexdigest()
        updated = await self._store.approve_tool(
            tool_id=tool_id,
            new_schema_hash=new_hash,
            new_schema_json=target_schema,
        )
        if updated is not None:
            await self._store.insert_audit_event(
                AuditEventCreate(
                    server_id=updated.server_id,
                    method="admin/approve",
                    tool_name=updated.tool_name,
                    decision="ADMIN_APPROVED",
                    reason=f"Re-pinned tool '{updated.tool_name}' to hash {new_hash[:12]}",
                )
            )
        return updated
