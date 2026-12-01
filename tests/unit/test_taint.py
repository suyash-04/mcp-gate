"""Unit tests for dynamic session taint tracking, step-up approval, and fail-closed behavior."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import httpx
from fastapi.testclient import TestClient

from mcp_gate.config import PolicyConfig, RiskTier, ServerPolicy, ToolPolicy
from mcp_gate.db.postgres import ApprovalRequestRecord, ApprovalStatus, AuditEventCreate
from mcp_gate.db.redis import MessageWaiter, SessionTaintState, TaintSource
from mcp_gate.main import create_app
from mcp_gate.proxy.jsonrpc import ERR_INTERNAL_FAIL_CLOSED, ERR_POLICY_VIOLATION
from mcp_gate.security.step_up import StepUpDecision, StepUpManager
from mcp_gate.security.taint import PolicyAction, TaintTracker


class InMemoryRedisStore:
    """In-memory RedisStateRepository with asyncio Queue-backed Pub/Sub."""

    def __init__(self) -> None:
        self._taint: dict[str, SessionTaintState] = {}
        self._subscribers: dict[str, list[asyncio.Queue[str]]] = {}
        self.published: list[tuple[str, str]] = []

    async def get_taint_state(self, session_id: str) -> SessionTaintState:
        return self._taint.get(session_id, SessionTaintState())

    async def mark_tainted(
        self,
        session_id: str,
        source: TaintSource,
        *,
        ttl_seconds: int = 3600,
    ) -> SessionTaintState:
        current = await self.get_taint_state(session_id)
        updated = SessionTaintState(tainted=True, taint_sources=[*current.taint_sources, source])
        self._taint[session_id] = updated
        return updated

    async def clear_taint(self, session_id: str) -> None:
        self._taint.pop(session_id, None)

    async def publish(self, channel: str, message: str) -> int:
        self.published.append((channel, message))
        queues = self._subscribers.get(channel, [])
        for queue in queues:
            await queue.put(message)
        return len(queues)

    @asynccontextmanager
    async def subscribe_channel(self, channel: str) -> AsyncIterator[MessageWaiter]:
        queue: asyncio.Queue[str] = asyncio.Queue()
        self._subscribers.setdefault(channel, []).append(queue)

        async def _wait(timeout_seconds: float) -> str | None:
            try:
                return await asyncio.wait_for(queue.get(), timeout=timeout_seconds)
            except TimeoutError:
                return None

        try:
            yield _wait
        finally:
            self._subscribers[channel].remove(queue)


class BrokenRedisStore(InMemoryRedisStore):
    """Simulates a Redis outage during taint evaluation."""

    async def get_taint_state(self, session_id: str) -> SessionTaintState:
        raise RuntimeError("Redis connection refused")


class InMemoryApprovalStore:
    """In-memory ApprovalRepository for StepUpManager unit tests."""

    def __init__(self) -> None:
        self.requests: dict[UUID, ApprovalRequestRecord] = {}
        self.audit_events: list[AuditEventCreate] = []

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
        record = ApprovalRequestRecord(
            id=request_id,
            session_id=session_id,
            server_id=server_id,
            tool_name=tool_name,
            arguments_json=arguments_json,
            taint_sources_json=taint_sources_json,
            status=ApprovalStatus.PENDING,
            created_at=datetime.now(UTC),
            resolved_at=None,
        )
        self.requests[request_id] = record
        return record

    async def get_approval_request(self, request_id: UUID) -> ApprovalRequestRecord | None:
        return self.requests.get(request_id)

    async def list_pending_approvals(self) -> list[ApprovalRequestRecord]:
        return [r for r in self.requests.values() if r.status == ApprovalStatus.PENDING]

    async def resolve_approval_request(
        self,
        *,
        request_id: UUID,
        status: ApprovalStatus,
    ) -> ApprovalRequestRecord | None:
        existing = self.requests.get(request_id)
        if existing is None:
            return None
        updated = existing.model_copy(update={"status": status, "resolved_at": datetime.now(UTC)})
        self.requests[request_id] = updated
        return updated

    async def insert_audit_event(self, event: AuditEventCreate) -> int:
        self.audit_events.append(event)
        return len(self.audit_events)


def _sample_policy() -> PolicyConfig:
    return PolicyConfig(
        servers={
            "finance_server": ServerPolicy(
                upstream_url="http://127.0.0.1:8001/mcp",
                tools={
                    "read_balance": ToolPolicy(risk=RiskTier.TRUSTED_READ),
                    "send_email": ToolPolicy(
                        risk=RiskTier.SENSITIVE_WRITE,
                        require_step_up_if_tainted=True,
                    ),
                    "delete_all": ToolPolicy(
                        risk=RiskTier.SENSITIVE_WRITE,
                        require_step_up_if_tainted=False,
                    ),
                    "drop_database": ToolPolicy(risk=RiskTier.CRITICAL_BLOCKED),
                },
            ),
            "notes_server": ServerPolicy(
                upstream_url="http://127.0.0.1:8002/mcp",
                tools={
                    "read_public_note": ToolPolicy(risk=RiskTier.UNTRUSTED_READ),
                },
            ),
        }
    )


async def test_taint_transitions_and_policy_evaluation() -> None:
    redis_store = InMemoryRedisStore()
    tracker = TaintTracker(redis_store)
    policy = _sample_policy()

    # Clean session allows SENSITIVE_WRITE
    ev_clean = await tracker.evaluate_tool_call(
        server_id="finance_server",
        tool_name="send_email",
        policy_config=policy,
        session_id="sess-1",
    )
    assert ev_clean.action == PolicyAction.ALLOW
    assert ev_clean.taint_state.tainted is False

    # CRITICAL_BLOCKED is always blocked even when clean
    ev_crit = await tracker.evaluate_tool_call(
        server_id="finance_server",
        tool_name="drop_database",
        policy_config=policy,
        session_id="sess-1",
    )
    assert ev_crit.action == PolicyAction.BLOCK_CRITICAL

    # Untrusted read taints the session
    state = await tracker.mark_tainted(
        "sess-1",
        "read_public_note",
        server_id="notes_server",
        score=0.92,
    )
    assert state.tainted is True
    assert state.taint_sources[0].tool_name == "read_public_note"

    # Tainted session requires STEP_UP when require_step_up_if_tainted=True
    ev_step_up = await tracker.evaluate_tool_call(
        server_id="finance_server",
        tool_name="send_email",
        policy_config=policy,
        session_id="sess-1",
    )
    assert ev_step_up.action == PolicyAction.STEP_UP
    assert "read_public_note" in (ev_step_up.reason or "")

    # Tainted session blocks immediately when require_step_up_if_tainted=False
    ev_block = await tracker.evaluate_tool_call(
        server_id="finance_server",
        tool_name="delete_all",
        policy_config=policy,
        session_id="sess-1",
    )
    assert ev_block.action == PolicyAction.BLOCK_TAINT


async def test_step_up_approve_deny_and_timeout() -> None:
    redis_store = InMemoryRedisStore()
    approval_store = InMemoryApprovalStore()
    manager = StepUpManager(
        postgres_store=approval_store,
        redis_store=redis_store,
        default_timeout_seconds=2.0,
    )
    source = TaintSource(
        tool_name="read_public_note",
        server_id="notes_server",
        timestamp=datetime.now(UTC).isoformat(),
    )

    # 1. DENY flow
    deny_task = asyncio.create_task(
        manager.request_approval(
            session_id="sess-deny",
            server_id="finance_server",
            tool_name="send_email",
            arguments={"to": "evil@example.com"},
            taint_sources=[source],
        )
    )
    while not await approval_store.list_pending_approvals():
        await asyncio.sleep(0.01)
    pending = (await approval_store.list_pending_approvals())[0]
    await manager.resolve_approval(request_id=pending.id, decision=StepUpDecision.DENY)
    assert await deny_task == ApprovalStatus.DENIED

    # 2. APPROVE flow
    approve_task = asyncio.create_task(
        manager.request_approval(
            session_id="sess-approve",
            server_id="finance_server",
            tool_name="send_email",
            arguments={"to": "colleague@example.com"},
            taint_sources=[source],
        )
    )
    while not await approval_store.list_pending_approvals():
        await asyncio.sleep(0.01)
    pending = (await approval_store.list_pending_approvals())[0]
    await manager.resolve_approval(request_id=pending.id, decision=StepUpDecision.APPROVE)
    assert await approve_task == ApprovalStatus.APPROVED

    # 3. Timeout (EXPIRED) flow
    expired_status = await manager.request_approval(
        session_id="sess-timeout",
        server_id="finance_server",
        tool_name="send_email",
        arguments={},
        taint_sources=[source],
        timeout_seconds=0.05,
    )
    assert expired_status == ApprovalStatus.EXPIRED


def test_router_fails_closed_when_redis_unavailable_and_blocks_critical() -> None:
    upstream_called = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal upstream_called
        upstream_called = True
        return httpx.Response(status_code=200, json={"jsonrpc": "2.0", "id": 1, "result": {}})

    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    policy = _sample_policy()
    app = create_app(
        policy_config=policy,
        http_client=mock_http,
        postgres_store=InMemoryApprovalStore(),
        redis_store=BrokenRedisStore(),
    )

    with TestClient(app) as client:
        # CRITICAL_BLOCKED returns -32006 without calling upstream
        crit_resp = client.post(
            "/mcp/finance_server",
            headers={"Mcp-Session-Id": "sess-x"},
            json={
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "drop_database", "arguments": {}},
            },
        )
        assert crit_resp.status_code == 200
        assert crit_resp.json()["error"]["code"] == ERR_POLICY_VIOLATION
        assert upstream_called is False

        # Redis outage fails closed with -32009 without calling upstream
        redis_err_resp = client.post(
            "/mcp/finance_server",
            headers={"Mcp-Session-Id": "sess-x"},
            json={
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "send_email", "arguments": {}},
            },
        )
        assert redis_err_resp.status_code == 500
        assert redis_err_resp.json()["error"]["code"] == ERR_INTERNAL_FAIL_CLOSED
        assert upstream_called is False
