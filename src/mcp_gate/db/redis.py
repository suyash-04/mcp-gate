"""Async Redis client for session taint state and step-up approval Pub/Sub."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import Protocol

import redis.asyncio as aioredis
from pydantic import BaseModel, Field


class TaintSource(BaseModel):
    """Metadata describing an untrusted read that tainted a session."""

    tool_name: str
    server_id: str
    timestamp: str
    injection_score: float | None = None


class SessionTaintState(BaseModel):
    """Current taint status of an MCP client session."""

    tainted: bool = False
    taint_sources: list[TaintSource] = Field(default_factory=list)


MessageWaiter = Callable[[float], Awaitable[str | None]]


class RedisStateRepository(Protocol):
    """Protocol implemented by RedisStore and in-memory unit-test fakes."""

    async def get_taint_state(self, session_id: str) -> SessionTaintState: ...

    async def mark_tainted(
        self,
        session_id: str,
        source: TaintSource,
        *,
        ttl_seconds: int = 3600,
    ) -> SessionTaintState: ...

    async def clear_taint(self, session_id: str) -> None: ...

    async def publish(self, channel: str, message: str) -> int: ...

    def subscribe_channel(self, channel: str) -> AbstractAsyncContextManager[MessageWaiter]: ...


def taint_redis_key(session_id: str) -> str:
    """Return the Redis Hash key storing session taint state."""
    return f"taint:{session_id}"


class RedisStore:
    """Async Redis client wrapping session taint hashes and Pub/Sub channels."""

    def __init__(self, url: str) -> None:
        self._url = url
        self._client: aioredis.Redis | None = None

    @property
    def client(self) -> aioredis.Redis:
        if self._client is None:
            raise RuntimeError("RedisStore is not connected; call connect() first")
        return self._client

    async def connect(self) -> None:
        if self._client is None:
            client = aioredis.from_url(self._url, decode_responses=True)
            try:
                await client.ping()
            except Exception:
                await client.aclose()
                raise
            self._client = client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def get_taint_state(self, session_id: str) -> SessionTaintState:
        raw: dict[str, str] = await self.client.hgetall(taint_redis_key(session_id))
        if not raw:
            return SessionTaintState(tainted=False, taint_sources=[])
        tainted = raw.get("tainted", "false").lower() == "true"
        sources_raw = raw.get("taint_sources", "[]")
        decoded = json.loads(sources_raw)
        sources = [TaintSource.model_validate(item) for item in decoded]
        return SessionTaintState(tainted=tainted, taint_sources=sources)

    async def mark_tainted(
        self,
        session_id: str,
        source: TaintSource,
        *,
        ttl_seconds: int = 3600,
    ) -> SessionTaintState:
        current = await self.get_taint_state(session_id)
        updated_sources = [*current.taint_sources, source]
        encoded_sources = json.dumps(
            [item.model_dump() for item in updated_sources],
            separators=(",", ":"),
        )
        key = taint_redis_key(session_id)
        pipe = self.client.pipeline()
        pipe.hset(key, mapping={"tainted": "true", "taint_sources": encoded_sources})
        pipe.expire(key, ttl_seconds)
        await pipe.execute()
        return SessionTaintState(tainted=True, taint_sources=updated_sources)

    async def clear_taint(self, session_id: str) -> None:
        await self.client.delete(taint_redis_key(session_id))

    async def publish(self, channel: str, message: str) -> int:
        count = await self.client.publish(channel, message)
        return int(count)

    @asynccontextmanager
    async def subscribe_channel(self, channel: str) -> AsyncIterator[MessageWaiter]:
        pubsub = self.client.pubsub(ignore_subscribe_messages=True)
        await pubsub.subscribe(channel)

        async def _wait_for_message(timeout_seconds: float) -> str | None:
            deadline = time.monotonic() + timeout_seconds
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                msg = await pubsub.get_message(timeout=min(remaining, 0.5))
                if msg is not None and msg.get("type") == "message":
                    data = msg.get("data")
                    if isinstance(data, bytes):
                        return data.decode("utf-8")
                    return str(data)
                await asyncio.sleep(0.01)

        try:
            yield _wait_for_message
        finally:
            await pubsub.unsubscribe(channel)
            await pubsub.aclose()
