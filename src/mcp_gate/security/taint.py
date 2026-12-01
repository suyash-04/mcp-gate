"""Dynamic session taint tracking state machine and risk-tier policy evaluator."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from mcp_gate.config import PolicyConfig, RiskTier
from mcp_gate.db.redis import RedisStateRepository, SessionTaintState, TaintSource


class PolicyAction(StrEnum):
    """Enforcement decision for an intercepted tools/call request."""

    ALLOW = "ALLOW"
    STEP_UP = "STEP_UP"
    BLOCK_TAINT = "BLOCK_TAINT"
    BLOCK_CRITICAL = "BLOCK_CRITICAL"


@dataclass(slots=True)
class TaintEvaluation:
    """Result of evaluating a tools/call against policies.yaml and session taint."""

    action: PolicyAction
    risk_tier: RiskTier | None
    taint_state: SessionTaintState
    reason: str | None = None


class TaintTracker:
    """Tracks per-session taint state in Redis and evaluates tool call policies."""

    def __init__(
        self,
        redis_store: RedisStateRepository,
        *,
        taint_ttl_seconds: int = 3600,
    ) -> None:
        self._redis = redis_store
        self._taint_ttl_seconds = taint_ttl_seconds

    async def get_taint_state(self, session_id: str) -> SessionTaintState:
        """Return the current taint state for session_id."""
        return await self._redis.get_taint_state(session_id)

    async def mark_tainted(
        self,
        session_id: str,
        tool_name: str,
        *,
        server_id: str = "",
        score: float | None = None,
    ) -> SessionTaintState:
        """Mark session_id as TAINTED and record the untrusted read source."""
        source = TaintSource(
            tool_name=tool_name,
            server_id=server_id,
            timestamp=datetime.now(UTC).isoformat(),
            injection_score=score,
        )
        return await self._redis.mark_tainted(
            session_id,
            source,
            ttl_seconds=self._taint_ttl_seconds,
        )

    async def evaluate_tool_call(
        self,
        *,
        server_id: str,
        tool_name: str,
        policy_config: PolicyConfig,
        session_id: str,
    ) -> TaintEvaluation:
        """Evaluate whether a tools/call should be allowed, paused for step-up, or blocked."""
        server_policy = policy_config.get_server(server_id)
        tool_policy = server_policy.tools.get(tool_name) if server_policy is not None else None
        risk_tier = tool_policy.risk if tool_policy is not None else None

        if risk_tier == RiskTier.CRITICAL_BLOCKED:
            return TaintEvaluation(
                action=PolicyAction.BLOCK_CRITICAL,
                risk_tier=risk_tier,
                taint_state=SessionTaintState(),
                reason=f"Tool '{tool_name}' is classified as CRITICAL_BLOCKED",
            )

        taint_state = await self.get_taint_state(session_id)

        if risk_tier == RiskTier.SENSITIVE_WRITE and taint_state.tainted:
            sources = ", ".join(sorted({src.tool_name for src in taint_state.taint_sources}))
            reason = f"Session tainted by [{sources}]"
            if tool_policy is not None and tool_policy.require_step_up_if_tainted:
                return TaintEvaluation(
                    action=PolicyAction.STEP_UP,
                    risk_tier=risk_tier,
                    taint_state=taint_state,
                    reason=reason,
                )
            return TaintEvaluation(
                action=PolicyAction.BLOCK_TAINT,
                risk_tier=risk_tier,
                taint_state=taint_state,
                reason=reason,
            )

        return TaintEvaluation(
            action=PolicyAction.ALLOW,
            risk_tier=risk_tier,
            taint_state=taint_state,
        )
