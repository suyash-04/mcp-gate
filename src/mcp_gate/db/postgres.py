"""Async PostgreSQL connection pool and CRUD operations for MCP-Gate."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID

from pydantic import BaseModel

try:
    import asyncpg
except ImportError:  # pragma: no cover - optional [proxy] extra
    asyncpg = None

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )
except ImportError:  # pragma: no cover - optional [proxy] extra
    InvalidSignature = Exception  # type: ignore[assignment,misc]
    Ed25519PrivateKey = None  # type: ignore[assignment,misc]
    Ed25519PublicKey = None  # type: ignore[assignment,misc]
    Encoding = None  # type: ignore[assignment,misc]
    NoEncryption = None  # type: ignore[assignment,misc]
    PrivateFormat = None  # type: ignore[assignment,misc]
    PublicFormat = None  # type: ignore[assignment,misc]


class ToolStatus(StrEnum):
    """Lifecycle status of a tool in the pinned_tools table."""

    APPROVED = "APPROVED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    DRIFT_DETECTED = "DRIFT_DETECTED"
    QUARANTINED = "QUARANTINED"


class ApprovalStatus(StrEnum):
    """Lifecycle status of a step-up approval request."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"


class ApprovalRequestRecord(BaseModel):
    """Row representation for approval_requests."""

    id: UUID
    session_id: str
    server_id: str
    tool_name: str
    arguments_json: dict[str, Any]
    taint_sources_json: list[dict[str, Any]]
    status: ApprovalStatus
    created_at: datetime
    resolved_at: datetime | None = None


class PinnedToolRecord(BaseModel):
    """Row representation for pinned_tools."""

    id: int
    server_id: str
    tool_name: str
    schema_hash: str
    approved_schema_json: dict[str, Any]
    pending_schema_json: dict[str, Any] | None = None
    status: ToolStatus
    created_at: datetime
    updated_at: datetime


class AuditEventCreate(BaseModel):
    """Payload for inserting a structured audit event into audit_events."""

    session_id: str | None = None
    server_id: str | None = None
    method: str | None = None
    tool_name: str | None = None
    decision: str
    reason: str | None = None
    detector_score: float | None = None
    latency_ms: float | None = None


GENESIS_HASH = "0" * 64


class AuditEventRecord(AuditEventCreate):
    """Row representation for audit_events."""

    id: int
    prev_hash: str | None = None
    row_hash: str | None = None
    signature: str | None = None
    created_at: datetime


class AuditChainVerification(BaseModel):
    """Integrity verification report for the hash-chained + Ed25519-signed audit ledger."""

    valid: bool
    total_events: int
    checked_events: int
    broken_at_id: int | None = None
    head_hash: str = GENESIS_HASH
    signature_verified: bool = True
    public_key_hex: str | None = None


class AuditSigner:
    """Ed25519 asymmetric signer for tamper-evident audit_events rows."""

    def __init__(self, private_key_hex: str | None = None) -> None:
        if private_key_hex:
            self._private_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
        else:
            self._private_key = Ed25519PrivateKey.generate()
        self._public_key: Ed25519PublicKey = self._private_key.public_key()

    @property
    def public_key_hex(self) -> str:
        return self._public_key.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    @property
    def private_key_hex(self) -> str:
        return self._private_key.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()
        ).hex()

    @classmethod
    def load_or_create(
        cls,
        *,
        private_key_hex: str | None = None,
        key_path: Path | None = None,
    ) -> AuditSigner:
        """Load Ed25519 key from env/KMS hex or persistent 0600 file; generate once if absent."""
        if private_key_hex:
            return cls(private_key_hex.strip())
        if key_path is not None and key_path.exists():
            return cls(key_path.read_text(encoding="utf-8").strip())
        signer = cls()
        if key_path is not None:
            key_path.parent.mkdir(parents=True, exist_ok=True)
            key_path.write_text(signer.private_key_hex + "\n", encoding="utf-8")
            os.chmod(key_path, 0o600)
        return signer

    def sign_hash(self, row_hash: str) -> str:
        return self._private_key.sign(row_hash.encode("utf-8")).hex()

    def verify_hash(self, row_hash: str, signature_hex: str) -> bool:
        try:
            self._public_key.verify(bytes.fromhex(signature_hex), row_hash.encode("utf-8"))
            return True
        except (InvalidSignature, ValueError):
            return False


def compute_audit_row_hash(prev_hash: str, event: AuditEventCreate) -> str:
    """Compute SHA-256 chain hash linking an audit event to prev_hash."""
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "session_id": event.session_id,
            "server_id": event.server_id,
            "method": event.method,
            "tool_name": event.tool_name,
            "decision": event.decision,
            "reason": event.reason,
            "detector_score": event.detector_score,
            "latency_ms": event.latency_ms,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class PinningRepository(Protocol):
    """Protocol implemented by PostgresStore and in-memory test fakes."""

    async def get_pinned_tool(self, server_id: str, tool_name: str) -> PinnedToolRecord | None: ...

    async def get_pinned_tool_by_id(self, tool_id: int) -> PinnedToolRecord | None: ...

    async def list_pinned_tools(
        self,
        *,
        server_id: str | None = None,
        status: ToolStatus | None = None,
    ) -> list[PinnedToolRecord]: ...

    async def insert_pinned_tool(
        self,
        *,
        server_id: str,
        tool_name: str,
        schema_hash: str,
        schema_json: dict[str, Any],
        status: ToolStatus,
    ) -> PinnedToolRecord: ...

    async def mark_drift_detected(
        self,
        *,
        server_id: str,
        tool_name: str,
        pending_schema_json: dict[str, Any],
    ) -> PinnedToolRecord: ...

    async def mark_quarantined(
        self,
        *,
        server_id: str,
        tool_name: str,
        schema_hash: str,
        schema_json: dict[str, Any],
    ) -> PinnedToolRecord: ...

    async def approve_tool(
        self,
        *,
        tool_id: int,
        new_schema_hash: str,
        new_schema_json: dict[str, Any],
    ) -> PinnedToolRecord | None: ...

    async def insert_audit_event(self, event: AuditEventCreate) -> int: ...


class ApprovalRepository(Protocol):
    """Protocol for step-up approval persistence and audit logging."""

    async def create_approval_request(
        self,
        *,
        request_id: UUID,
        session_id: str,
        server_id: str,
        tool_name: str,
        arguments_json: dict[str, Any],
        taint_sources_json: list[dict[str, Any]],
    ) -> ApprovalRequestRecord: ...

    async def get_approval_request(self, request_id: UUID) -> ApprovalRequestRecord | None: ...

    async def list_pending_approvals(self) -> list[ApprovalRequestRecord]: ...

    async def resolve_approval_request(
        self,
        *,
        request_id: UUID,
        status: ApprovalStatus,
    ) -> ApprovalRequestRecord | None: ...

    async def insert_audit_event(self, event: AuditEventCreate) -> int: ...


def _decode_jsonb_list(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if isinstance(value, str):
        parsed = json.loads(value)
        if not isinstance(parsed, list):
            raise ValueError("Expected JSONB array")
        return parsed
    if isinstance(value, list):
        return value
    raise ValueError(f"Unsupported JSONB array type: {type(value)!r}")


def _row_to_approval(row: asyncpg.Record) -> ApprovalRequestRecord:
    arguments = _decode_jsonb(row["arguments_json"]) or {}
    return ApprovalRequestRecord(
        id=row["id"] if isinstance(row["id"], UUID) else UUID(str(row["id"])),
        session_id=str(row["session_id"]),
        server_id=str(row["server_id"]),
        tool_name=str(row["tool_name"]),
        arguments_json=arguments,
        taint_sources_json=_decode_jsonb_list(row["taint_sources_json"]),
        status=ApprovalStatus(str(row["status"])),
        created_at=row["created_at"],
        resolved_at=row["resolved_at"],
    )


def _decode_jsonb(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if isinstance(value, str):
        parsed = json.loads(value)
        if not isinstance(parsed, dict):
            raise ValueError("Expected JSONB object")
        return parsed
    if isinstance(value, dict):
        return value
    raise ValueError(f"Unsupported JSONB value type: {type(value)!r}")


def _row_to_pinned_tool(row: asyncpg.Record) -> PinnedToolRecord:
    approved = _decode_jsonb(row["approved_schema_json"])
    assert approved is not None
    return PinnedToolRecord(
        id=int(row["id"]),
        server_id=str(row["server_id"]),
        tool_name=str(row["tool_name"]),
        schema_hash=str(row["schema_hash"]),
        approved_schema_json=approved,
        pending_schema_json=_decode_jsonb(row["pending_schema_json"]),
        status=ToolStatus(str(row["status"])),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


class PostgresStore:
    """Asyncpg-backed PostgreSQL repository for pinned_tools and audit_events."""

    def __init__(
        self,
        dsn: str,
        *,
        min_size: int = 1,
        max_size: int = 10,
        audit_signer: AuditSigner | None = None,
    ) -> None:
        self._dsn = dsn
        self._min_size = min_size
        self._max_size = max_size
        self._pool: asyncpg.Pool | None = None
        self._signer = audit_signer or AuditSigner()

    @property
    def audit_signer(self) -> AuditSigner:
        return self._signer

    @property
    def pool(self) -> asyncpg.Pool:
        if self._pool is None:
            raise RuntimeError("PostgresStore is not connected; call connect() first")
        return self._pool

    async def connect(self) -> None:
        if self._pool is None:
            self._pool = await asyncpg.create_pool(
                dsn=self._dsn,
                min_size=self._min_size,
                max_size=self._max_size,
            )
            async with self._pool.acquire() as conn:
                await conn.execute(
                    "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS prev_hash VARCHAR(64)"
                )
                await conn.execute(
                    "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS row_hash VARCHAR(64)"
                )
                await conn.execute(
                    "ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS signature VARCHAR(128)"
                )

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None

    async def get_pinned_tool(self, server_id: str, tool_name: str) -> PinnedToolRecord | None:
        query = """
            SELECT id, server_id, tool_name, schema_hash,
                   approved_schema_json, pending_schema_json,
                   status, created_at, updated_at
            FROM pinned_tools
            WHERE server_id = $1 AND tool_name = $2
        """
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(query, server_id, tool_name)
        return _row_to_pinned_tool(row) if row is not None else None

    async def get_pinned_tool_by_id(self, tool_id: int) -> PinnedToolRecord | None:
        query = """
            SELECT id, server_id, tool_name, schema_hash,
                   approved_schema_json, pending_schema_json,
                   status, created_at, updated_at
            FROM pinned_tools
            WHERE id = $1
        """
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(query, tool_id)
        return _row_to_pinned_tool(row) if row is not None else None

    async def list_pinned_tools(
        self,
        *,
        server_id: str | None = None,
        status: ToolStatus | None = None,
    ) -> list[PinnedToolRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if server_id is not None:
            params.append(server_id)
            clauses.append(f"server_id = ${len(params)}")
        if status is not None:
            params.append(status.value)
            clauses.append(f"status = ${len(params)}")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"""
            SELECT id, server_id, tool_name, schema_hash,
                   approved_schema_json, pending_schema_json,
                   status, created_at, updated_at
            FROM pinned_tools
            {where_sql}
            ORDER BY id ASC
        """
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(query, *params)
        return [_row_to_pinned_tool(row) for row in rows]

    async def insert_pinned_tool(
        self,
        *,
        server_id: str,
        tool_name: str,
        schema_hash: str,
        schema_json: dict[str, Any],
        status: ToolStatus,
    ) -> PinnedToolRecord:
        query = """
            INSERT INTO pinned_tools (
                server_id, tool_name, schema_hash, approved_schema_json, pending_schema_json, status
            )
            VALUES ($1, $2, $3, $4::jsonb, NULL, $5)
            ON CONFLICT (server_id, tool_name) DO UPDATE
            SET updated_at = NOW()
            RETURNING id, server_id, tool_name, schema_hash,
                      approved_schema_json, pending_schema_json,
                      status, created_at, updated_at
        """
        encoded = json.dumps(schema_json, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(query, server_id, tool_name, schema_hash, encoded, status)
        assert row is not None
        return _row_to_pinned_tool(row)

    async def mark_drift_detected(
        self,
        *,
        server_id: str,
        tool_name: str,
        pending_schema_json: dict[str, Any],
    ) -> PinnedToolRecord:
        query = """
            UPDATE pinned_tools
            SET pending_schema_json = $3::jsonb,
                status = $4,
                updated_at = NOW()
            WHERE server_id = $1 AND tool_name = $2
            RETURNING id, server_id, tool_name, schema_hash,
                      approved_schema_json, pending_schema_json,
                      status, created_at, updated_at
        """
        encoded = json.dumps(
            pending_schema_json, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                query,
                server_id,
                tool_name,
                encoded,
                ToolStatus.DRIFT_DETECTED.value,
            )
        if row is None:
            raise LookupError(f"Tool ({server_id}, {tool_name}) not found in pinned_tools")
        return _row_to_pinned_tool(row)

    async def mark_quarantined(
        self,
        *,
        server_id: str,
        tool_name: str,
        schema_hash: str,
        schema_json: dict[str, Any],
    ) -> PinnedToolRecord:
        query = """
            INSERT INTO pinned_tools (
                server_id, tool_name, schema_hash, approved_schema_json, pending_schema_json, status
            )
            VALUES ($1, $2, $3, $4::jsonb, NULL, $5)
            ON CONFLICT (server_id, tool_name) DO UPDATE
            SET pending_schema_json = $4::jsonb,
                status = $5,
                updated_at = NOW()
            RETURNING id, server_id, tool_name, schema_hash,
                      approved_schema_json, pending_schema_json,
                      status, created_at, updated_at
        """
        encoded = json.dumps(schema_json, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                query,
                server_id,
                tool_name,
                schema_hash,
                encoded,
                ToolStatus.QUARANTINED.value,
            )
        assert row is not None
        return _row_to_pinned_tool(row)

    async def approve_tool(
        self,
        *,
        tool_id: int,
        new_schema_hash: str,
        new_schema_json: dict[str, Any],
    ) -> PinnedToolRecord | None:
        query = """
            UPDATE pinned_tools
            SET schema_hash = $2,
                approved_schema_json = $3::jsonb,
                pending_schema_json = NULL,
                status = $4,
                updated_at = NOW()
            WHERE id = $1
            RETURNING id, server_id, tool_name, schema_hash,
                      approved_schema_json, pending_schema_json,
                      status, created_at, updated_at
        """
        encoded = json.dumps(
            new_schema_json, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                query,
                tool_id,
                new_schema_hash,
                encoded,
                ToolStatus.APPROVED.value,
            )
        return _row_to_pinned_tool(row) if row is not None else None

    async def insert_audit_event(self, event: AuditEventCreate) -> int:
        query = """
            INSERT INTO audit_events (
                session_id, server_id, method, tool_name,
                decision, reason, detector_score, latency_ms,
                prev_hash, row_hash, signature
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            RETURNING id
        """
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                await conn.execute("SELECT pg_advisory_xact_lock(884219)")
                prev = await conn.fetchval(
                    "SELECT row_hash FROM audit_events WHERE row_hash IS NOT NULL "
                    "ORDER BY id DESC LIMIT 1"
                )
                prev_hash = str(prev) if prev else GENESIS_HASH
                row_hash = compute_audit_row_hash(prev_hash, event)
                signature = self._signer.sign_hash(row_hash)
                event_id = await conn.fetchval(
                    query,
                    event.session_id,
                    event.server_id,
                    event.method,
                    event.tool_name,
                    event.decision,
                    event.reason,
                    event.detector_score,
                    event.latency_ms,
                    prev_hash,
                    row_hash,
                    signature,
                )
        return int(event_id)

    async def verify_audit_chain(self) -> AuditChainVerification:
        """Walk all hash-chained & Ed25519-signed audit_events rows to verify tamper-evidence."""
        query = """
            SELECT id, session_id, server_id, method, tool_name,
                   decision, reason, detector_score, latency_ms,
                   prev_hash, row_hash, signature
            FROM audit_events
            WHERE row_hash IS NOT NULL
            ORDER BY id ASC
        """
        async with self.pool.acquire() as conn:
            total = int(await conn.fetchval("SELECT COUNT(*) FROM audit_events"))
            rows = await conn.fetch(query)

        expected_prev = GENESIS_HASH
        checked = 0
        sig_ok = True
        for row in rows:
            checked += 1
            if str(row["prev_hash"]) != expected_prev:
                return AuditChainVerification(
                    valid=False,
                    total_events=total,
                    checked_events=checked,
                    broken_at_id=int(row["id"]),
                    head_hash=expected_prev,
                    signature_verified=False,
                    public_key_hex=self._signer.public_key_hex,
                )
            ev = AuditEventCreate(
                session_id=row["session_id"],
                server_id=row["server_id"],
                method=row["method"],
                tool_name=row["tool_name"],
                decision=str(row["decision"]),
                reason=row["reason"],
                detector_score=row["detector_score"],
                latency_ms=row["latency_ms"],
            )
            recomputed = compute_audit_row_hash(expected_prev, ev)
            if str(row["row_hash"]) != recomputed:
                return AuditChainVerification(
                    valid=False,
                    total_events=total,
                    checked_events=checked,
                    broken_at_id=int(row["id"]),
                    head_hash=expected_prev,
                    signature_verified=False,
                    public_key_hex=self._signer.public_key_hex,
                )
            row_sig = row["signature"]
            if row_sig is not None and not self._signer.verify_hash(recomputed, str(row_sig)):
                sig_ok = False
                return AuditChainVerification(
                    valid=False,
                    total_events=total,
                    checked_events=checked,
                    broken_at_id=int(row["id"]),
                    head_hash=expected_prev,
                    signature_verified=False,
                    public_key_hex=self._signer.public_key_hex,
                )
            expected_prev = recomputed

        return AuditChainVerification(
            valid=True,
            total_events=total,
            checked_events=checked,
            broken_at_id=None,
            head_hash=expected_prev,
            signature_verified=sig_ok,
            public_key_hex=self._signer.public_key_hex,
        )

    async def list_audit_events(self, *, limit: int = 100) -> list[AuditEventRecord]:
        query = """
            SELECT id, session_id, server_id, method, tool_name,
                   decision, reason, detector_score, latency_ms,
                   prev_hash, row_hash, signature, created_at
            FROM audit_events
            ORDER BY id DESC
            LIMIT $1
        """
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(query, limit)
        return [
            AuditEventRecord(
                id=int(row["id"]),
                session_id=row["session_id"],
                server_id=row["server_id"],
                method=row["method"],
                tool_name=row["tool_name"],
                decision=str(row["decision"]),
                reason=row["reason"],
                detector_score=row["detector_score"],
                latency_ms=row["latency_ms"],
                prev_hash=row["prev_hash"],
                row_hash=row["row_hash"],
                signature=row["signature"],
                created_at=row["created_at"],
            )
            for row in rows
        ]

    async def create_approval_request(
        self,
        *,
        request_id: UUID,
        session_id: str,
        server_id: str,
        tool_name: str,
        arguments_json: dict[str, Any],
        taint_sources_json: list[dict[str, Any]],
    ) -> ApprovalRequestRecord:
        query = """
            INSERT INTO approval_requests (
                id, session_id, server_id, tool_name,
                arguments_json, taint_sources_json, status
            )
            VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7)
            RETURNING id, session_id, server_id, tool_name,
                      arguments_json, taint_sources_json, status,
                      created_at, resolved_at
        """
        args_encoded = json.dumps(arguments_json, separators=(",", ":"), ensure_ascii=False)
        sources_encoded = json.dumps(taint_sources_json, separators=(",", ":"), ensure_ascii=False)
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                query,
                request_id,
                session_id,
                server_id,
                tool_name,
                args_encoded,
                sources_encoded,
                ApprovalStatus.PENDING.value,
            )
        assert row is not None
        return _row_to_approval(row)

    async def get_approval_request(self, request_id: UUID) -> ApprovalRequestRecord | None:
        query = """
            SELECT id, session_id, server_id, tool_name,
                   arguments_json, taint_sources_json, status,
                   created_at, resolved_at
            FROM approval_requests
            WHERE id = $1
        """
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(query, request_id)
        return _row_to_approval(row) if row is not None else None

    async def list_pending_approvals(self) -> list[ApprovalRequestRecord]:
        query = """
            SELECT id, session_id, server_id, tool_name,
                   arguments_json, taint_sources_json, status,
                   created_at, resolved_at
            FROM approval_requests
            WHERE status = $1
            ORDER BY created_at ASC
        """
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(query, ApprovalStatus.PENDING.value)
        return [_row_to_approval(row) for row in rows]

    async def resolve_approval_request(
        self,
        *,
        request_id: UUID,
        status: ApprovalStatus,
    ) -> ApprovalRequestRecord | None:
        query = """
            UPDATE approval_requests
            SET status = $2,
                resolved_at = NOW()
            WHERE id = $1
            RETURNING id, session_id, server_id, tool_name,
                      arguments_json, taint_sources_json, status,
                      created_at, resolved_at
        """
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(query, request_id, status.value)
        return _row_to_approval(row) if row is not None else None
