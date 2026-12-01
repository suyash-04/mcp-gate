"""Human-in-the-loop Step-Up Approval pause/resume gate via PostgreSQL and Redis Pub/Sub."""

from __future__ import annotations

import json
import logging
import uuid
from enum import StrEnum
from typing import Any
from uuid import UUID

from mcp_gate.db.postgres import (
    ApprovalRepository,
    ApprovalRequestRecord,
    ApprovalStatus,
    AuditEventCreate,
)
from mcp_gate.db.redis import RedisStateRepository, TaintSource

logger = logging.getLogger("mcp_gate.security.step_up")

APPROVALS_NEW_CHANNEL = "approvals:new"


class StepUpDecision(StrEnum):
    """Human operator decision for a paused tainted tool call."""

    APPROVE = "APPROVE"
    DENY = "DENY"


def approval_decision_channel(request_id: UUID) -> str:
    """Return the Redis Pub/Sub channel carrying the decision for request_id."""
    return f"approvals:decision:{request_id}"


class StepUpManager:
    """Coordinates pausing tainted SENSITIVE_WRITE calls until human resolution or timeout."""

    def __init__(
        self,
        *,
        postgres_store: ApprovalRepository,
        redis_store: RedisStateRepository,
        default_timeout_seconds: float = 60.0,
    ) -> None:
        self._postgres = postgres_store
        self._redis = redis_store
        self._default_timeout_seconds = default_timeout_seconds

    async def request_approval(
        self,
        *,
        session_id: str,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        taint_sources: list[TaintSource],
        timeout_seconds: float | None = None,
    ) -> ApprovalStatus:
        """Create a pending approval request, notify operators, and await a decision."""
        request_id = uuid.uuid4()
        effective_timeout = (
            timeout_seconds if timeout_seconds is not None else self._default_timeout_seconds
        )
        taint_sources_payload = [src.model_dump() for src in taint_sources]
        decision_channel = approval_decision_channel(request_id)

        # Subscribe BEFORE inserting/publishing to eliminate Pub/Sub race conditions
        async with self._redis.subscribe_channel(decision_channel) as wait_for_message:
            await self._postgres.create_approval_request(
                request_id=request_id,
                session_id=session_id,
                server_id=server_id,
                tool_name=tool_name,
                arguments_json=arguments,
                taint_sources_json=taint_sources_payload,
            )

            notification = json.dumps(
                {
                    "request_id": str(request_id),
                    "session_id": session_id,
                    "server_id": server_id,
                    "tool_name": tool_name,
                    "taint_sources": taint_sources_payload,
                },
                separators=(",", ":"),
            )
            await self._redis.publish(APPROVALS_NEW_CHANNEL, notification)

            raw_decision = await wait_for_message(effective_timeout)

        if raw_decision is None:
            await self._postgres.resolve_approval_request(
                request_id=request_id,
                status=ApprovalStatus.EXPIRED,
            )
            await self._postgres.insert_audit_event(
                AuditEventCreate(
                    session_id=session_id,
                    server_id=server_id,
                    method="tools/call",
                    tool_name=tool_name,
                    decision="BLOCK_TAINT",
                    reason=f"Step-up approval {request_id} timed out after {effective_timeout}s",
                )
            )
            return ApprovalStatus.EXPIRED

        decision_str = raw_decision
        try:
            decoded = json.loads(raw_decision)
            if isinstance(decoded, dict) and isinstance(decoded.get("decision"), str):
                decision_str = decoded["decision"]
        except json.JSONDecodeError:
            pass

        if decision_str.upper() == StepUpDecision.APPROVE.value:
            await self._postgres.insert_audit_event(
                AuditEventCreate(
                    session_id=session_id,
                    server_id=server_id,
                    method="tools/call",
                    tool_name=tool_name,
                    decision="STEP_UP_APPROVED",
                    reason=f"Operator approved step-up request {request_id}",
                )
            )
            return ApprovalStatus.APPROVED

        await self._postgres.insert_audit_event(
            AuditEventCreate(
                session_id=session_id,
                server_id=server_id,
                method="tools/call",
                tool_name=tool_name,
                decision="STEP_UP_DENIED",
                reason=f"Operator denied step-up request {request_id}",
            )
        )
        return ApprovalStatus.DENIED

    async def resolve_approval(
        self,
        *,
        request_id: UUID,
        decision: StepUpDecision,
    ) -> ApprovalRequestRecord | None:
        """Persist the human decision in PostgreSQL and wake the paused proxy request."""
        target_status = (
            ApprovalStatus.APPROVED if decision == StepUpDecision.APPROVE else ApprovalStatus.DENIED
        )
        updated = await self._postgres.resolve_approval_request(
            request_id=request_id,
            status=target_status,
        )
        if updated is None:
            return None

        payload = json.dumps(
            {"request_id": str(request_id), "decision": decision.value},
            separators=(",", ":"),
        )
        await self._redis.publish(approval_decision_channel(request_id), payload)
        return updated
