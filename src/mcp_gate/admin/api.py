"""Admin REST API endpoints for pinned MCP tools and step-up approvals."""

from __future__ import annotations

import hmac
from datetime import datetime
from typing import Any
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from pydantic import BaseModel

from mcp_gate.db.postgres import (
    ApprovalRepository,
    ApprovalRequestRecord,
    AuditChainVerification,
    AuditEventRecord,
    PinnedToolRecord,
    PinningRepository,
    ToolStatus,
)
from mcp_gate.security.pinning import SchemaPinningEngine, generate_schema_diff
from mcp_gate.security.step_up import APPROVALS_NEW_CHANNEL, StepUpDecision, StepUpManager


def _require_admin_auth(request: Request) -> None:
    """Require constant-time Bearer / X-Admin-Token authentication when configured."""
    settings = getattr(request.app.state, "settings", None)
    expected_token: str | None = getattr(settings, "admin_api_token", None)
    if not expected_token:
        return

    provided: str | None = None
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        provided = auth_header[7:].strip()
    elif "x-admin-token" in request.headers:
        provided = request.headers["x-admin-token"].strip()

    if not provided or not hmac.compare_digest(provided, expected_token):
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid MCP-Gate admin token",
            headers={"WWW-Authenticate": "Bearer"},
        )


router = APIRouter(
    prefix="/admin",
    tags=["admin"],
    dependencies=[Depends(_require_admin_auth)],
)


class AdminToolResponse(BaseModel):
    """Serialized pinned tool view including unified diff when drift is present."""

    id: int
    server_id: str
    tool_name: str
    schema_hash: str
    approved_schema_json: dict[str, Any]
    pending_schema_json: dict[str, Any] | None = None
    status: ToolStatus
    diff: str | None = None
    created_at: datetime
    updated_at: datetime


class ResolveApprovalBody(BaseModel):
    """Request payload for resolving a pending step-up approval."""

    decision: StepUpDecision


def _to_admin_response(record: PinnedToolRecord) -> AdminToolResponse:
    diff: str | None = None
    if record.pending_schema_json is not None:
        diff = generate_schema_diff(
            record.approved_schema_json,
            record.pending_schema_json,
            record.tool_name,
        )
    return AdminToolResponse(
        id=record.id,
        server_id=record.server_id,
        tool_name=record.tool_name,
        schema_hash=record.schema_hash,
        approved_schema_json=record.approved_schema_json,
        pending_schema_json=record.pending_schema_json,
        status=record.status,
        diff=diff,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )


@router.get("/tools", response_model=list[AdminToolResponse])
async def list_tools(
    request: Request,
    server_id: str | None = None,
    status: ToolStatus | None = None,
) -> list[AdminToolResponse]:
    """List pinned, pending, quarantined, or drifted MCP tools."""
    store: PinningRepository = request.app.state.postgres_store
    records = await store.list_pinned_tools(server_id=server_id, status=status)
    return [_to_admin_response(record) for record in records]


@router.post("/tools/{tool_id}/approve", response_model=AdminToolResponse)
async def approve_tool(tool_id: int, request: Request) -> AdminToolResponse:
    """Re-pin and approve a pending or drifted MCP tool schema."""
    pinning_engine: SchemaPinningEngine = request.app.state.pinning_engine
    updated = await pinning_engine.approve_pinned_tool(tool_id)
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Pinned tool {tool_id} not found")
    return _to_admin_response(updated)


@router.get("/approvals/pending", response_model=list[ApprovalRequestRecord])
async def list_pending_approvals(request: Request) -> list[ApprovalRequestRecord]:
    """List all currently pending step-up approval requests."""
    store: ApprovalRepository = request.app.state.postgres_store
    return await store.list_pending_approvals()


@router.post("/approvals/{approval_id}/resolve", response_model=ApprovalRequestRecord)
async def resolve_approval(
    approval_id: UUID,
    body: ResolveApprovalBody,
    request: Request,
) -> ApprovalRequestRecord:
    """Approve or deny a paused tainted tool call and wake the waiting proxy request."""
    step_up_manager: StepUpManager = request.app.state.step_up_manager
    updated = await step_up_manager.resolve_approval(
        request_id=approval_id,
        decision=body.decision,
    )
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Approval request {approval_id} not found")
    return updated


@router.get("/audit", response_model=list[AuditEventRecord])
async def list_audit_events(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
) -> list[AuditEventRecord]:
    """List recent audit events for the live Security Console feed."""
    store = request.app.state.postgres_store
    return await store.list_audit_events(limit=limit)


@router.get("/audit/verify", response_model=AuditChainVerification)
async def verify_audit_ledger(request: Request) -> AuditChainVerification:
    """Verify the cryptographic SHA-256 hash chain across all audit_events rows."""
    store = request.app.state.postgres_store
    return await store.verify_audit_chain()


@router.websocket("/ws")
async def admin_live_ws(websocket: WebSocket) -> None:
    """Push real-time approval notifications from Redis Pub/Sub to connected consoles."""
    settings = getattr(websocket.app.state, "settings", None)
    expected_token: str | None = getattr(settings, "admin_api_token", None)
    if expected_token:
        provided = websocket.query_params.get("token", "")
        if not provided or not hmac.compare_digest(provided, expected_token):
            await websocket.close(code=1008)
            return

    await websocket.accept()
    redis_store = getattr(websocket.app.state, "redis_store", None)
    if redis_store is None:
        await websocket.close(code=1011)
        return

    try:
        async with redis_store.subscribe_channel(APPROVALS_NEW_CHANNEL) as wait_for_msg:
            while True:
                msg = await wait_for_msg(5.0)
                if msg is not None:
                    await websocket.send_text(msg)
                else:
                    await websocket.send_json({"type": "heartbeat"})
    except WebSocketDisconnect:
        return
    except Exception:
        await websocket.close(code=1011)
