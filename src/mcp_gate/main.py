"""FastAPI application entrypoint for MCP-Gate."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import asyncpg
import httpx
from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware
from opentelemetry.sdk.trace.export import SpanProcessor
from redis.exceptions import RedisError

from mcp_gate.admin.api import router as admin_router
from mcp_gate.config import PolicyConfig, Settings, load_policy_config
from mcp_gate.db.postgres import AuditSigner, PostgresStore
from mcp_gate.db.redis import RedisStateRepository, RedisStore
from mcp_gate.observability.metrics import render_prometheus_metrics
from mcp_gate.observability.telemetry import configure_telemetry
from mcp_gate.proxy.client import UpstreamProxyClient
from mcp_gate.proxy.gateway import GatewayMultiplexer, SessionSigner
from mcp_gate.proxy.router import router as proxy_router
from mcp_gate.security.classifier import (
    CombinedContextDetector,
    SemanticClassifier,
    get_cached_onnx_classifier,
)
from mcp_gate.security.pinning import SchemaPinningEngine
from mcp_gate.security.step_up import StepUpManager
from mcp_gate.security.taint import TaintTracker

logger = logging.getLogger("mcp_gate.main")


def _build_external_tool_map(policy_config: PolicyConfig) -> dict[str, frozenset[str]]:
    """Map each server_id to the set of tool names configured on all OTHER servers."""
    result: dict[str, frozenset[str]] = {}
    for server_id in policy_config.servers:
        others: set[str] = set()
        for other_id, other_policy in policy_config.servers.items():
            if other_id != server_id:
                others.update(other_policy.tools.keys())
        result[server_id] = frozenset(others)
    return result


def create_app(
    *,
    settings: Settings | None = None,
    policy_config: PolicyConfig | None = None,
    http_client: httpx.AsyncClient | None = None,
    postgres_store: Any | None = None,
    redis_store: RedisStateRepository | None = None,
    detector: CombinedContextDetector | None = None,
    span_processor: SpanProcessor | None = None,
) -> FastAPI:
    """Construct the MCP-Gate FastAPI application."""
    app_settings = settings or Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        logging.basicConfig(level=getattr(logging, app_settings.log_level.upper(), logging.INFO))
        loaded_policy = (
            policy_config
            if policy_config is not None
            else load_policy_config(app_settings.policies_path)
        )
        app.state.settings = app_settings
        app.state.policy_config = loaded_policy

        owns_client = http_client is None
        client = (
            http_client
            if http_client is not None
            else httpx.AsyncClient(
                timeout=httpx.Timeout(
                    connect=10.0,
                    read=None,  # Allow long-lived SSE streams
                    write=app_settings.upstream_timeout_seconds,
                    pool=10.0,
                )
            )
        )
        app.state.http_client = client
        proxy_client = UpstreamProxyClient(client)
        app.state.proxy_client = proxy_client
        app.state.gateway = GatewayMultiplexer(
            policy_config=loaded_policy,
            proxy_client=proxy_client,
            signer=SessionSigner.load_or_create(
                secret=app_settings.session_signing_secret,
                key_path=app_settings.session_signing_key_path,
            ),
        )

        owns_pg = postgres_store is None
        pg: Any
        if postgres_store is not None:
            pg = postgres_store
        else:
            pg = PostgresStore(
                app_settings.database_url,
                audit_signer=AuditSigner.load_or_create(
                    private_key_hex=app_settings.audit_signing_private_key_hex,
                    key_path=app_settings.audit_signing_key_path,
                ),
            )
            try:
                await pg.connect()
            except (OSError, asyncpg.PostgresError) as exc:
                logger.warning(
                    "Could not connect to PostgreSQL at startup (%s); "
                    "policy checks requiring Postgres will fail closed.",
                    exc,
                )

        owns_redis = redis_store is None
        rd: RedisStateRepository
        if redis_store is not None:
            rd = redis_store
        else:
            rd_store = RedisStore(app_settings.redis_url)
            try:
                await rd_store.connect()
            except (OSError, RedisError) as exc:
                logger.warning(
                    "Could not connect to Redis at startup (%s); taint tracking will fail closed.",
                    exc,
                )
            rd = rd_store

        active_detector = detector
        if active_detector is None:
            classifier: SemanticClassifier | None = None
            if app_settings.onnx_model_path.exists() and app_settings.onnx_tokenizer_path.exists():
                classifier = get_cached_onnx_classifier(
                    model_path=app_settings.onnx_model_path,
                    tokenizer_path=app_settings.onnx_tokenizer_path,
                    max_tokens=app_settings.onnx_max_tokens,
                    stride_overlap=app_settings.onnx_stride_overlap,
                    intra_op_threads=app_settings.onnx_intra_op_threads,
                    max_chunks=app_settings.onnx_max_chunks,
                )
                logger.info("Loaded ONNX classifier from %s", app_settings.onnx_model_path)
            else:
                logger.warning(
                    "ONNX model not found at %s; running Stage A heuristics only.",
                    app_settings.onnx_model_path,
                )
            active_detector = CombinedContextDetector(
                classifier=classifier,
                threshold=loaded_policy.global_policy.injection_threshold,
            )

        app.state.postgres_store = pg
        app.state.redis_store = rd
        app.state.detector = active_detector
        app.state.pinning_engine = SchemaPinningEngine(
            pg,
            default_mode=loaded_policy.global_policy.pinning_mode,
            detector=active_detector,
            external_tool_names_by_server=_build_external_tool_map(loaded_policy),
        )
        app.state.taint_tracker = TaintTracker(
            rd,
            taint_ttl_seconds=app_settings.taint_ttl_seconds,
        )
        app.state.step_up_manager = StepUpManager(
            postgres_store=pg,
            redis_store=rd,
            default_timeout_seconds=float(loaded_policy.global_policy.step_up_timeout_seconds),
        )
        tracer, tracer_provider = configure_telemetry(
            app_settings,
            span_processor=span_processor,
        )
        app.state.tracer = tracer

        try:
            yield
        finally:
            tracer_provider.shutdown()
            if owns_client:
                await client.aclose()
            if owns_pg and isinstance(pg, PostgresStore):
                await pg.close()
            if owns_redis and isinstance(rd, RedisStore):
                await rd.close()

    app = FastAPI(
        title="MCP-Gate",
        version="0.1.0",
        description="Zero-trust protocol-layer security reverse proxy for MCP",
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(proxy_router)
    app.include_router(admin_router)

    @app.get("/health", tags=["health"])
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/metrics", tags=["observability"])
    async def metrics() -> Response:
        payload, content_type = render_prometheus_metrics()
        return Response(content=payload, media_type=content_type)

    return app


app = create_app()
