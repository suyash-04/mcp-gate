"""FastAPI router for transparent MCP Streamable HTTP proxy & security hooks."""

from __future__ import annotations

import json
import logging
import time
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from mcp_gate.config import EnforcementMode, PolicyConfig, RiskTier
from mcp_gate.db.postgres import ApprovalStatus, AuditEventCreate
from mcp_gate.observability.telemetry import emit_intercept_span
from mcp_gate.proxy.client import (
    UpstreamBufferedResponse,
    UpstreamProxyClient,
    UpstreamResponse,
    UpstreamStreamingResponse,
    UpstreamTransportError,
)
from mcp_gate.proxy.gateway import (
    GatewayMultiplexer,
    namespace_tool_name,
    split_namespaced_tool_name,
)
from mcp_gate.proxy.jsonrpc import (
    ERR_DLP_BLOCKED,
    ERR_INTERNAL_FAIL_CLOSED,
    ERR_PAYLOAD_TOO_LARGE,
    ERR_POLICY_VIOLATION,
    ERR_RUG_PULL_DETECTED,
    ERR_TAINT_BLOCKED,
    ERR_UNKNOWN_SERVER,
    ERR_UPSTREAM_UNAVAILABLE,
    JsonRpcId,
    JsonRpcParseError,
    JsonRpcRequest,
    build_error_response,
    parse_jsonrpc_messages,
)
from mcp_gate.security.classifier import CombinedContextDetector
from mcp_gate.security.dlp import evaluate_argument_policy
from mcp_gate.security.output_guard import (
    OutputGuardVerdict,
    append_injection_warning,
)
from mcp_gate.security.pinning import SchemaPinningEngine
from mcp_gate.security.step_up import StepUpManager
from mcp_gate.security.taint import PolicyAction, TaintEvaluation, TaintTracker

logger = logging.getLogger("mcp_gate.proxy")

LOGGED_METHODS: frozenset[str] = frozenset({"initialize", "tools/list", "tools/call"})

router = APIRouter(tags=["mcp-proxy"])


def _jsonrpc_error(
    *,
    status_code: int,
    request_id: JsonRpcId,
    code: int,
    message: str,
    data: Any | None = None,
) -> JSONResponse:
    envelope = build_error_response(
        request_id=request_id,
        code=code,
        message=message,
        data=data,
    )
    return JSONResponse(status_code=status_code, content=envelope.to_payload())


def _log_intercepted_messages(
    *,
    server_id: str,
    http_method: str,
    session_id: str | None,
    messages: list[JsonRpcRequest],
    status_code: int,
    latency_ms: float,
) -> None:
    """Emit structured JSON audit logs without leaking secrets or raw tool arguments."""
    for msg in messages:
        record = {
            "event": "mcp_intercept",
            "server_id": server_id,
            "http_method": http_method,
            "mcp_method": msg.method,
            "tool_name": msg.tool_name,
            "request_id": msg.id,
            "session_id": session_id,
            "status_code": status_code,
            "latency_ms": round(latency_ms, 2),
        }
        level = logging.INFO if msg.method in LOGGED_METHODS else logging.DEBUG
        logger.log(level, json.dumps(record, separators=(",", ":")))


async def _filter_jsonrpc_tools_payload(
    payload: Any,
    *,
    pinning_engine: SchemaPinningEngine,
    server_id: str,
    session_id: str | None,
) -> tuple[Any, bool, str]:
    """Run schema pinning on any tools/list result inside a JSON-RPC payload."""
    if isinstance(payload, list):
        modified_any = False
        decision = "ALLOW"
        updated_items: list[Any] = []
        for item in payload:
            updated_item, modified, item_decision = await _filter_jsonrpc_tools_payload(
                item,
                pinning_engine=pinning_engine,
                server_id=server_id,
                session_id=session_id,
            )
            updated_items.append(updated_item)
            modified_any = modified_any or modified
            if item_decision != "ALLOW":
                decision = item_decision
        return updated_items, modified_any, decision

    if (
        isinstance(payload, dict)
        and isinstance(payload.get("result"), dict)
        and isinstance(payload["result"].get("tools"), list)
    ):
        pinning_result = await pinning_engine.verify_and_filter_tools(
            server_id=server_id,
            tools_list=payload["result"]["tools"],
            session_id=session_id,
        )
        updated_result = dict(payload["result"])
        updated_result["tools"] = pinning_result.allowed_tools
        updated_payload = dict(payload)
        updated_payload["result"] = updated_result
        decision = "ALLOW"
        if pinning_result.drifts:
            decision = "BLOCK_RUG_PULL"
        elif pinning_result.poisoned_tools:
            decision = "BLOCK_POISONING"
        elif pinning_result.blocked_tools:
            decision = "BLOCK_PENDING_APPROVAL"
        return updated_payload, True, decision

    return payload, False, "ALLOW"


async def _rewrite_sse_tools_list(
    raw_bytes: bytes,
    *,
    pinning_engine: SchemaPinningEngine,
    server_id: str,
    session_id: str | None,
) -> tuple[bytes, str]:
    """Inspect and rewrite tools/list JSON-RPC payloads embedded in SSE frames."""
    text = raw_bytes.decode("utf-8")
    normalized = text.replace("\r\n", "\n")
    blocks = normalized.split("\n\n")
    rewritten_blocks: list[str] = []
    decision = "ALLOW"

    for block in blocks:
        if not block.strip():
            rewritten_blocks.append(block)
            continue

        non_data_lines: list[str] = []
        data_lines: list[str] = []
        for line in block.split("\n"):
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip(" "))
            else:
                non_data_lines.append(line)

        if not data_lines:
            rewritten_blocks.append(block)
            continue

        data_str = "\n".join(data_lines)
        try:
            decoded = json.loads(data_str)
        except json.JSONDecodeError:
            rewritten_blocks.append(block)
            continue

        updated_payload, modified, block_decision = await _filter_jsonrpc_tools_payload(
            decoded,
            pinning_engine=pinning_engine,
            server_id=server_id,
            session_id=session_id,
        )
        if block_decision != "ALLOW":
            decision = block_decision
        if not modified:
            rewritten_blocks.append(block)
            continue

        rewritten_json = json.dumps(updated_payload, separators=(",", ":"), ensure_ascii=False)
        rebuilt_lines = [*non_data_lines, f"data: {rewritten_json}"]
        rewritten_blocks.append("\n".join(rebuilt_lines))

    return "\n\n".join(rewritten_blocks).encode("utf-8"), decision


async def _apply_tools_list_pinning(
    upstream: UpstreamResponse,
    *,
    pinning_engine: SchemaPinningEngine,
    server_id: str,
    session_id: str | None,
) -> tuple[UpstreamBufferedResponse, str]:
    """Buffer and verify a tools/list response (JSON or SSE) through SchemaPinningEngine."""
    if isinstance(upstream, UpstreamStreamingResponse):
        chunks: list[bytes] = []
        async for chunk in upstream.stream:
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
        rewritten, decision = await _rewrite_sse_tools_list(
            raw_bytes,
            pinning_engine=pinning_engine,
            server_id=server_id,
            session_id=session_id,
        )
        return (
            UpstreamBufferedResponse(
                status_code=upstream.status_code,
                headers=upstream.headers,
                body=rewritten,
                media_type=upstream.media_type,
            ),
            decision,
        )

    if not upstream.body.strip():
        return upstream, "ALLOW"

    decoded = json.loads(upstream.body)
    updated_payload, modified, decision = await _filter_jsonrpc_tools_payload(
        decoded,
        pinning_engine=pinning_engine,
        server_id=server_id,
        session_id=session_id,
    )
    if not modified:
        return upstream, decision

    rewritten_body = json.dumps(updated_payload, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return (
        UpstreamBufferedResponse(
            status_code=upstream.status_code,
            headers=upstream.headers,
            body=rewritten_body,
            media_type=upstream.media_type,
        ),
        decision,
    )


def _extract_tool_arguments(msg: JsonRpcRequest) -> dict[str, Any]:
    if isinstance(msg.params, dict):
        args = msg.params.get("arguments")
        if isinstance(args, dict):
            return args
    return {}


def _extract_output_text_from_jsonrpc(payload: Any) -> str:
    """Extract text content blocks from a JSON-RPC tools/call response payload."""
    if isinstance(payload, list):
        return " ".join(
            part for item in payload if (part := _extract_output_text_from_jsonrpc(item))
        )
    if not isinstance(payload, dict):
        return ""
    result = payload.get("result")
    if not isinstance(result, dict):
        return ""
    content = result.get("content")
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    for item in content:
        if isinstance(item, dict) and isinstance(item.get("text"), str):
            parts.append(item["text"])
    return "\n".join(parts)


def _annotate_buffered_output_warning(
    upstream: UpstreamBufferedResponse,
    *,
    server_id: str,
    tool_name: str,
    verdict: OutputGuardVerdict,
) -> UpstreamBufferedResponse:
    """Append a security warning content block to a buffered JSON or SSE tools/call response."""
    if not upstream.body.strip():
        return upstream

    if "text/event-stream" in upstream.media_type.lower():
        out_lines: list[str] = []
        for line in upstream.body.decode("utf-8", errors="replace").splitlines(keepends=True):
            if line.startswith("data:"):
                raw_json = line[5:].strip()
                try:
                    decoded = json.loads(raw_json)
                    if isinstance(decoded, dict) and isinstance(decoded.get("result"), dict):
                        decoded["result"] = append_injection_warning(
                            decoded["result"],
                            server_id=server_id,
                            tool_name=tool_name,
                            verdict=verdict,
                        )
                        encoded = json.dumps(decoded, separators=(",", ":"), ensure_ascii=False)
                        out_lines.append(f"data: {encoded}\n")
                        continue
                except json.JSONDecodeError:
                    pass
            out_lines.append(line)
        new_body = "".join(out_lines).encode("utf-8")
    else:
        try:
            decoded = json.loads(upstream.body)
        except json.JSONDecodeError:
            return upstream
        if not (isinstance(decoded, dict) and isinstance(decoded.get("result"), dict)):
            return upstream
        decoded["result"] = append_injection_warning(
            decoded["result"],
            server_id=server_id,
            tool_name=tool_name,
            verdict=verdict,
        )
        new_body = json.dumps(decoded, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    headers = dict(upstream.headers)
    headers["content-length"] = str(len(new_body))
    return UpstreamBufferedResponse(
        status_code=upstream.status_code,
        headers=headers,
        body=new_body,
        media_type=upstream.media_type,
    )


async def _buffer_and_extract_output_text(
    upstream: UpstreamResponse,
) -> tuple[UpstreamBufferedResponse, str]:
    """Buffer a tools/call response (JSON or SSE) and extract its textual content."""
    if isinstance(upstream, UpstreamStreamingResponse):
        chunks: list[bytes] = []
        async for chunk in upstream.stream:
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
        buffered = UpstreamBufferedResponse(
            status_code=upstream.status_code,
            headers=upstream.headers,
            body=raw_bytes,
            media_type=upstream.media_type,
        )
        texts: list[str] = []
        for line in raw_bytes.decode("utf-8", errors="replace").splitlines():
            if line.startswith("data:"):
                try:
                    decoded = json.loads(line[5:].strip())
                    extracted = _extract_output_text_from_jsonrpc(decoded)
                    if extracted:
                        texts.append(extracted)
                except json.JSONDecodeError:
                    continue
        return buffered, "\n".join(texts)

    extracted = ""
    if upstream.body.strip():
        try:
            extracted = _extract_output_text_from_jsonrpc(json.loads(upstream.body))
        except json.JSONDecodeError:
            extracted = ""
    return upstream, extracted


async def _enforce_tools_call_policy(
    *,
    messages: list[JsonRpcRequest],
    server_id: str,
    taint_session_id: str,
    policy_config: PolicyConfig,
    pinning_engine: SchemaPinningEngine | None,
    taint_tracker: TaintTracker | None,
    step_up_manager: StepUpManager | None,
    postgres_store: Any | None = None,
) -> tuple[JSONResponse | None, list[tuple[str, TaintEvaluation]], str | None]:
    """Evaluate pin status, outbound DLP/argument rules, taint policy, and step-up approval."""
    evaluations: list[tuple[str, TaintEvaluation]] = []
    server_policy = policy_config.get_server(server_id)

    for msg in messages:
        if msg.method != "tools/call":
            continue
        tool_name = msg.tool_name
        if not tool_name:
            continue

        if taint_tracker is None:
            return (
                _jsonrpc_error(
                    status_code=500,
                    request_id=msg.id,
                    code=ERR_INTERNAL_FAIL_CLOSED,
                    message="MCP-Gate fail-closed: taint tracker unavailable",
                ),
                evaluations,
                "ERROR",
            )

        try:
            evaluation = await taint_tracker.evaluate_tool_call(
                server_id=server_id,
                tool_name=tool_name,
                policy_config=policy_config,
                session_id=taint_session_id,
            )
        except Exception:
            logger.exception(
                "Taint evaluation failed for server_id=%s tool=%s; failing closed",
                server_id,
                tool_name,
            )
            return (
                _jsonrpc_error(
                    status_code=500,
                    request_id=msg.id,
                    code=ERR_INTERNAL_FAIL_CLOSED,
                    message="MCP-Gate fail-closed: taint policy evaluation error",
                ),
                evaluations,
                "ERROR",
            )

        evaluations.append((tool_name, evaluation))

        if evaluation.action == PolicyAction.BLOCK_CRITICAL:
            return (
                _jsonrpc_error(
                    status_code=200,
                    request_id=msg.id,
                    code=ERR_POLICY_VIOLATION,
                    message=f"Blocked by MCP-Gate Policy ({evaluation.reason})",
                ),
                evaluations,
                "BLOCK_CRITICAL",
            )

        # 1. Enforce pinned_tools.status == APPROVED (closes TOCTOU rug-pull bypass)
        if pinning_engine is not None and hasattr(postgres_store, "get_pinned_tool"):
            try:
                pin_ok, pin_reason = await pinning_engine.verify_tool_call_allowed(
                    server_id,
                    tool_name,
                    session_id=taint_session_id,
                )
            except Exception:
                logger.exception(
                    "Pin status check failed on tools/call for %s/%s; failing closed",
                    server_id,
                    tool_name,
                )
                return (
                    _jsonrpc_error(
                        status_code=500,
                        request_id=msg.id,
                        code=ERR_INTERNAL_FAIL_CLOSED,
                        message="MCP-Gate fail-closed: schema pin check error",
                    ),
                    evaluations,
                    "ERROR",
                )
            if not pin_ok:
                return (
                    _jsonrpc_error(
                        status_code=200,
                        request_id=msg.id,
                        code=ERR_RUG_PULL_DETECTED,
                        message=f"Blocked by MCP-Gate Pinning Policy ({pin_reason})",
                    ),
                    evaluations,
                    "BLOCK_UNAPPROVED_TOOL",
                )

        # 2. Enforce outbound DLP secret scanning & declarative argument policies
        tool_policy = server_policy.tools.get(tool_name) if server_policy is not None else None
        if evaluation.risk_tier == RiskTier.SENSITIVE_WRITE or (
            tool_policy is not None
            and (tool_policy.allowed_domains or tool_policy.max_amount is not None)
        ):
            dlp_verdict = evaluate_argument_policy(_extract_tool_arguments(msg), tool_policy)
            if dlp_verdict.blocked:
                dlp_reason = "; ".join(dlp_verdict.reasons)
                if postgres_store is not None and hasattr(postgres_store, "insert_audit_event"):
                    try:
                        await postgres_store.insert_audit_event(
                            AuditEventCreate(
                                session_id=taint_session_id,
                                server_id=server_id,
                                method="tools/call",
                                tool_name=tool_name,
                                decision="BLOCK_DLP",
                                reason=dlp_reason,
                            )
                        )
                    except Exception:
                        logger.debug("Skipping non-blocking DLP audit insert", exc_info=True)
                return (
                    _jsonrpc_error(
                        status_code=200,
                        request_id=msg.id,
                        code=ERR_DLP_BLOCKED,
                        message=f"Blocked by MCP-Gate DLP Policy ({dlp_reason})",
                    ),
                    evaluations,
                    "BLOCK_DLP",
                )

        if evaluation.action == PolicyAction.BLOCK_TAINT:
            return (
                _jsonrpc_error(
                    status_code=200,
                    request_id=msg.id,
                    code=ERR_TAINT_BLOCKED,
                    message=f"Blocked by MCP-Gate Taint Policy ({evaluation.reason})",
                ),
                evaluations,
                "BLOCK_TAINT",
            )

        if evaluation.action == PolicyAction.STEP_UP:
            if step_up_manager is None:
                return (
                    _jsonrpc_error(
                        status_code=500,
                        request_id=msg.id,
                        code=ERR_INTERNAL_FAIL_CLOSED,
                        message="MCP-Gate fail-closed: step-up manager unavailable",
                    ),
                    evaluations,
                    "ERROR",
                )
            try:
                status = await step_up_manager.request_approval(
                    session_id=taint_session_id,
                    server_id=server_id,
                    tool_name=tool_name,
                    arguments=_extract_tool_arguments(msg),
                    taint_sources=evaluation.taint_state.taint_sources,
                    timeout_seconds=float(policy_config.global_policy.step_up_timeout_seconds),
                )
            except Exception:
                logger.exception(
                    "Step-up approval gate failed for server_id=%s tool=%s; failing closed",
                    server_id,
                    tool_name,
                )
                return (
                    _jsonrpc_error(
                        status_code=500,
                        request_id=msg.id,
                        code=ERR_INTERNAL_FAIL_CLOSED,
                        message="MCP-Gate fail-closed: step-up approval error",
                    ),
                    evaluations,
                    "ERROR",
                )

            if status != ApprovalStatus.APPROVED:
                return (
                    _jsonrpc_error(
                        status_code=200,
                        request_id=msg.id,
                        code=ERR_TAINT_BLOCKED,
                        message=f"Blocked by MCP-Gate Taint Policy ({evaluation.reason})",
                    ),
                    evaluations,
                    "STEP_UP_DENIED",
                )

    return None, evaluations, None


def _resolve_enforcement_mode(request: Request, policy_config: PolicyConfig) -> EnforcementMode:
    settings = getattr(request.app.state, "settings", None)
    override = getattr(settings, "enforcement_mode", None)
    return override if override is not None else policy_config.global_policy.enforcement_mode


async def _proxy_request(server_id: str, request: Request) -> Response:
    start = time.perf_counter()
    policy_config: PolicyConfig = request.app.state.policy_config
    proxy_client: UpstreamProxyClient = request.app.state.proxy_client
    pinning_engine: SchemaPinningEngine | None = getattr(request.app.state, "pinning_engine", None)
    taint_tracker: TaintTracker | None = getattr(request.app.state, "taint_tracker", None)
    step_up_manager: StepUpManager | None = getattr(request.app.state, "step_up_manager", None)
    detector: CombinedContextDetector | None = getattr(request.app.state, "detector", None)
    tracer: Any = getattr(request.app.state, "tracer", None)

    body = await request.body() if request.method == "POST" else b""
    settings = getattr(request.app.state, "settings", None)
    max_body = getattr(settings, "max_request_body_bytes", 1_048_576)
    if request.method == "POST" and len(body) > max_body:
        return _jsonrpc_error(
            status_code=413,
            request_id=None,
            code=ERR_PAYLOAD_TOO_LARGE,
            message=f"Request body exceeds max_request_body_bytes ({max_body})",
        )

    parsed_messages: list[JsonRpcRequest] = []
    primary_request_id: JsonRpcId = None

    if request.method == "POST":
        try:
            parsed_messages = parse_jsonrpc_messages(body)
            primary_request_id = parsed_messages[0].id
        except JsonRpcParseError as exc:
            return _jsonrpc_error(
                status_code=400,
                request_id=None,
                code=exc.code,
                message=str(exc),
            )

    server_policy = policy_config.get_server(server_id)
    if server_policy is None:
        return _jsonrpc_error(
            status_code=404,
            request_id=primary_request_id,
            code=ERR_UNKNOWN_SERVER,
            message=f"Unknown MCP server: {server_id}",
        )

    session_id = request.headers.get("mcp-session-id")
    taint_session_id = request.headers.get("x-mcp-gate-session-id") or session_id or "anonymous"

    tool_evaluations: list[tuple[str, TaintEvaluation]] = []
    decision = "ALLOW"
    detector_score: float | None = None
    session_tainted = False
    enforcement_mode = _resolve_enforcement_mode(request, policy_config)

    if parsed_messages and any(msg.method == "tools/call" for msg in parsed_messages):
        blocked_response, tool_evaluations, block_decision = await _enforce_tools_call_policy(
            messages=parsed_messages,
            server_id=server_id,
            taint_session_id=taint_session_id,
            policy_config=policy_config,
            pinning_engine=pinning_engine,
            taint_tracker=taint_tracker,
            step_up_manager=step_up_manager,
            postgres_store=getattr(request.app.state, "postgres_store", None),
        )
        session_tainted = any(ev.taint_state.tainted for _, ev in tool_evaluations)
        if blocked_response is not None:
            final_block_decision = block_decision or "BLOCK_TAINT"
            if enforcement_mode == EnforcementMode.SHADOW and blocked_response.status_code < 500:
                decision = f"WOULD_{final_block_decision}"
                pg_store = getattr(request.app.state, "postgres_store", None)
                if pg_store is not None and hasattr(pg_store, "insert_audit_event"):
                    for msg in parsed_messages:
                        try:
                            await pg_store.insert_audit_event(
                                AuditEventCreate(
                                    session_id=taint_session_id,
                                    server_id=server_id,
                                    method=msg.method,
                                    tool_name=msg.tool_name,
                                    decision=decision,
                                    reason="Shadow mode: allowed violation for observation",
                                )
                            )
                        except Exception:
                            logger.debug("Skipping shadow audit insert", exc_info=True)
            else:
                latency_ms = (time.perf_counter() - start) * 1000.0
                for msg in parsed_messages:
                    emit_intercept_span(
                        tracer,
                        method=msg.method,
                        server_id=server_id,
                        tool_name=msg.tool_name,
                        session_id=taint_session_id,
                        decision=final_block_decision,
                        latency_ms=latency_ms,
                        session_tainted=session_tainted,
                    )
                _log_intercepted_messages(
                    server_id=server_id,
                    http_method=request.method,
                    session_id=taint_session_id,
                    messages=parsed_messages,
                    status_code=blocked_response.status_code,
                    latency_ms=latency_ms,
                )
                return blocked_response
        if any(ev.action == PolicyAction.STEP_UP for _, ev in tool_evaluations) and (
            decision == "ALLOW"
        ):
            decision = "STEP_UP_APPROVED"

    try:
        upstream = await proxy_client.forward(
            method=request.method,
            upstream_url=server_policy.upstream_url,
            headers=request.headers,
            body=body,
        )
    except UpstreamTransportError as exc:
        logger.error(
            json.dumps(
                {
                    "event": "mcp_upstream_error",
                    "server_id": server_id,
                    "http_method": request.method,
                    "session_id": session_id,
                    "error": str(exc),
                },
                separators=(",", ":"),
            )
        )
        return _jsonrpc_error(
            status_code=502,
            request_id=primary_request_id,
            code=ERR_UPSTREAM_UNAVAILABLE,
            message=f"Upstream MCP server '{server_id}' unavailable",
        )
    except Exception:
        logger.exception("Unhandled proxy error for server_id=%s", server_id)
        return _jsonrpc_error(
            status_code=500,
            request_id=primary_request_id,
            code=ERR_INTERNAL_FAIL_CLOSED,
            message="MCP-Gate fail-closed internal error",
        )

    effective_session_id = session_id or upstream.headers.get(
        "mcp-session-id", upstream.headers.get("Mcp-Session-Id")
    )

    is_tools_list = any(msg.method == "tools/list" for msg in parsed_messages)
    if is_tools_list and upstream.status_code == 200:
        if pinning_engine is None:
            logger.error("SchemaPinningEngine is not initialized; failing closed")
            return _jsonrpc_error(
                status_code=500,
                request_id=primary_request_id,
                code=ERR_INTERNAL_FAIL_CLOSED,
                message="MCP-Gate fail-closed: schema pinning engine unavailable",
            )
        try:
            upstream, pinning_decision = await _apply_tools_list_pinning(
                upstream,
                pinning_engine=pinning_engine,
                server_id=server_id,
                session_id=effective_session_id,
            )
            if pinning_decision != "ALLOW":
                decision = pinning_decision
        except Exception:
            logger.exception(
                "Schema pinning failed for server_id=%s; failing closed",
                server_id,
            )
            return _jsonrpc_error(
                status_code=500,
                request_id=primary_request_id,
                code=ERR_INTERNAL_FAIL_CLOSED,
                message="MCP-Gate fail-closed: schema pinning verification error",
            )

    if tool_evaluations and upstream.status_code == 200 and taint_tracker is not None:
        untrusted_tools = [
            tool_name
            for tool_name, evaluation in tool_evaluations
            if evaluation.risk_tier == RiskTier.UNTRUSTED_READ
        ]
        if untrusted_tools:
            output_score: float | None = None
            if detector is not None:
                try:
                    upstream, output_text = await _buffer_and_extract_output_text(upstream)
                    verdict = await detector.scan_tool_output(output_text)
                    output_score = verdict.score
                    detector_score = output_score
                    if verdict.flagged and isinstance(upstream, UpstreamBufferedResponse):
                        decision = "FLAG_OUTPUT_INJECTION"
                        if enforcement_mode != EnforcementMode.SHADOW:
                            upstream = _annotate_buffered_output_warning(
                                upstream,
                                server_id=server_id,
                                tool_name=untrusted_tools[0],
                                verdict=OutputGuardVerdict(
                                    flagged=True,
                                    score=verdict.score,
                                    reasons=list(verdict.reasons),
                                ),
                            )
                except Exception:
                    logger.exception(
                        "Output injection scan failed for server_id=%s; failing closed",
                        server_id,
                    )
                    return _jsonrpc_error(
                        status_code=500,
                        request_id=primary_request_id,
                        code=ERR_INTERNAL_FAIL_CLOSED,
                        message="MCP-Gate fail-closed: output poisoning scan error",
                    )

            for tool_name in untrusted_tools:
                try:
                    await taint_tracker.mark_tainted(
                        taint_session_id,
                        tool_name,
                        server_id=server_id,
                        score=output_score,
                    )
                    session_tainted = True
                except Exception:
                    logger.exception(
                        "Failed to mark session tainted for server_id=%s tool=%s; failing closed",
                        server_id,
                        tool_name,
                    )
                    return _jsonrpc_error(
                        status_code=500,
                        request_id=primary_request_id,
                        code=ERR_INTERNAL_FAIL_CLOSED,
                        message="MCP-Gate fail-closed: failed to persist session taint",
                    )

    latency_ms = (time.perf_counter() - start) * 1000.0

    if parsed_messages:
        pg_store = getattr(request.app.state, "postgres_store", None)
        for msg in parsed_messages:
            emit_intercept_span(
                tracer,
                method=msg.method,
                server_id=server_id,
                tool_name=msg.tool_name,
                session_id=effective_session_id or taint_session_id,
                decision=decision,
                latency_ms=latency_ms,
                detector_score=detector_score,
                session_tainted=session_tainted,
            )
            if (
                pg_store is not None
                and msg.method in LOGGED_METHODS
                and decision == "ALLOW"
                and hasattr(pg_store, "insert_audit_event")
            ):
                try:
                    await pg_store.insert_audit_event(
                        AuditEventCreate(
                            session_id=effective_session_id or taint_session_id,
                            server_id=server_id,
                            method=msg.method,
                            tool_name=msg.tool_name,
                            decision=decision,
                            detector_score=detector_score,
                            latency_ms=round(latency_ms, 2),
                        )
                    )
                except Exception:
                    logger.debug("Skipping non-blocking ALLOW audit insert", exc_info=True)
        _log_intercepted_messages(
            server_id=server_id,
            http_method=request.method,
            session_id=effective_session_id,
            messages=parsed_messages,
            status_code=upstream.status_code,
            latency_ms=latency_ms,
        )

    if isinstance(upstream, UpstreamStreamingResponse):
        return StreamingResponse(
            content=upstream.stream,
            status_code=upstream.status_code,
            headers=upstream.headers,
            media_type=upstream.media_type,
        )

    return Response(
        content=upstream.body,
        status_code=upstream.status_code,
        headers=upstream.headers,
        media_type=upstream.media_type,
    )


@router.api_route("/mcp/gateway", methods=["POST", "GET", "DELETE"])
async def proxy_mcp_gateway(request: Request) -> Response:
    """Unified multi-server MCP gateway with HMAC-signed proxy-owned sessions."""
    start = time.perf_counter()
    gateway: GatewayMultiplexer = request.app.state.gateway
    policy_config: PolicyConfig = request.app.state.policy_config
    pinning_engine: SchemaPinningEngine | None = getattr(request.app.state, "pinning_engine", None)
    taint_tracker: TaintTracker | None = getattr(request.app.state, "taint_tracker", None)
    step_up_manager: StepUpManager | None = getattr(request.app.state, "step_up_manager", None)
    detector: CombinedContextDetector | None = getattr(request.app.state, "detector", None)
    tracer: Any = getattr(request.app.state, "tracer", None)
    pg_store: Any = getattr(request.app.state, "postgres_store", None)

    if request.method == "GET":
        return Response(status_code=405)

    if request.method == "DELETE":
        sid = request.headers.get("mcp-session-id")
        if sid and gateway.signer.verify(sid):
            gateway.close_session(sid)
        return Response(status_code=200)

    body = await request.body()
    settings = getattr(request.app.state, "settings", None)
    max_body = getattr(settings, "max_request_body_bytes", 1_048_576)
    if len(body) > max_body:
        return _jsonrpc_error(
            status_code=413,
            request_id=None,
            code=ERR_PAYLOAD_TOO_LARGE,
            message=f"Request body exceeds max_request_body_bytes ({max_body})",
        )

    try:
        messages = parse_jsonrpc_messages(body)
    except JsonRpcParseError as exc:
        return _jsonrpc_error(status_code=400, request_id=None, code=exc.code, message=str(exc))

    msg = messages[0]

    if msg.method == "initialize":
        new_sid = gateway.signer.issue()
        proto = "2025-03-26"
        if isinstance(msg.params, dict) and isinstance(msg.params.get("protocolVersion"), str):
            proto = msg.params["protocolVersion"]
        result_payload = {
            "jsonrpc": "2.0",
            "id": msg.id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "mcp-gate-gateway", "version": "0.1.0"},
            },
        }
        return JSONResponse(
            status_code=200,
            content=result_payload,
            headers={"Mcp-Session-Id": new_sid},
        )

    session_id = request.headers.get("mcp-session-id")
    if not gateway.signer.verify(session_id):
        return _jsonrpc_error(
            status_code=400,
            request_id=msg.id,
            code=ERR_POLICY_VIOLATION,
            message="Invalid or unsigned MCP-Gate gateway Mcp-Session-Id",
        )
    assert session_id is not None

    if msg.is_notification:
        return Response(status_code=202, headers={"Mcp-Session-Id": session_id})

    if msg.method == "ping":
        return JSONResponse(
            status_code=200,
            content={"jsonrpc": "2.0", "id": msg.id, "result": {}},
            headers={"Mcp-Session-Id": session_id},
        )

    if msg.method == "tools/list":
        if pinning_engine is None:
            return _jsonrpc_error(
                status_code=500,
                request_id=msg.id,
                code=ERR_INTERNAL_FAIL_CLOSED,
                message="MCP-Gate fail-closed: schema pinning engine unavailable",
            )
        aggregated_tools: list[dict[str, Any]] = []
        for srv_id in sorted(policy_config.servers.keys()):
            try:
                upstream_payload = await gateway.call_upstream(
                    gateway_session_id=session_id,
                    server_id=srv_id,
                    method="tools/list",
                )
                raw_tools = (
                    upstream_payload.get("result", {}).get("tools", [])
                    if isinstance(upstream_payload.get("result"), dict)
                    else []
                )
                pin_res = await pinning_engine.verify_and_filter_tools(
                    server_id=srv_id,
                    tools_list=raw_tools,
                    session_id=session_id,
                )
                for tool in pin_res.allowed_tools:
                    namespaced = dict(tool)
                    namespaced["name"] = namespace_tool_name(srv_id, str(tool["name"]))
                    aggregated_tools.append(namespaced)
            except Exception:
                logger.exception(
                    "Gateway tools/list failed for server_id=%s; failing closed", srv_id
                )
                return _jsonrpc_error(
                    status_code=500,
                    request_id=msg.id,
                    code=ERR_INTERNAL_FAIL_CLOSED,
                    message=f"MCP-Gate gateway fail-closed error for '{srv_id}'",
                )

        latency_ms = (time.perf_counter() - start) * 1000.0
        emit_intercept_span(
            tracer,
            method="tools/list",
            server_id="gateway",
            session_id=session_id,
            decision="ALLOW",
            latency_ms=latency_ms,
        )
        return JSONResponse(
            status_code=200,
            content={"jsonrpc": "2.0", "id": msg.id, "result": {"tools": aggregated_tools}},
            headers={"Mcp-Session-Id": session_id},
        )

    if msg.method == "tools/call":
        qualified_name = msg.tool_name
        parsed_target = split_namespaced_tool_name(qualified_name or "")
        if parsed_target is None:
            return _jsonrpc_error(
                status_code=200,
                request_id=msg.id,
                code=ERR_UNKNOWN_SERVER,
                message=(
                    f"Invalid gateway tool name '{qualified_name}'; expected '<server>__<tool>'"
                ),
            )
        target_server_id, target_tool_name = parsed_target
        if policy_config.get_server(target_server_id) is None:
            return _jsonrpc_error(
                status_code=200,
                request_id=msg.id,
                code=ERR_UNKNOWN_SERVER,
                message=f"Unknown MCP server: {target_server_id}",
            )

        unwrapped_params = dict(msg.params) if isinstance(msg.params, dict) else {}
        unwrapped_params["name"] = target_tool_name
        unwrapped_msg = JsonRpcRequest(
            id=msg.id,
            method="tools/call",
            params=unwrapped_params,
        )

        blocked_resp, evaluations, block_decision = await _enforce_tools_call_policy(
            messages=[unwrapped_msg],
            server_id=target_server_id,
            taint_session_id=session_id,
            policy_config=policy_config,
            pinning_engine=pinning_engine,
            taint_tracker=taint_tracker,
            step_up_manager=step_up_manager,
            postgres_store=pg_store,
        )
        if blocked_resp is not None:
            latency_ms = (time.perf_counter() - start) * 1000.0
            emit_intercept_span(
                tracer,
                method="tools/call",
                server_id=target_server_id,
                tool_name=target_tool_name,
                session_id=session_id,
                decision=block_decision or "BLOCK_TAINT",
                latency_ms=latency_ms,
                session_tainted=any(ev.taint_state.tainted for _, ev in evaluations),
            )
            return blocked_resp

        try:
            upstream_payload = await gateway.call_upstream(
                gateway_session_id=session_id,
                server_id=target_server_id,
                method="tools/call",
                params=unwrapped_params,
                request_id=msg.id,
            )
        except Exception:
            logger.exception(
                "Gateway upstream call failed for %s/%s", target_server_id, target_tool_name
            )
            return _jsonrpc_error(
                status_code=502,
                request_id=msg.id,
                code=ERR_UPSTREAM_UNAVAILABLE,
                message=f"Upstream MCP server '{target_server_id}' unavailable",
            )

        output_score: float | None = None
        session_tainted = any(ev.taint_state.tainted for _, ev in evaluations)
        if any(ev.risk_tier == RiskTier.UNTRUSTED_READ for _, ev in evaluations):
            if detector is not None:
                output_text = _extract_output_text_from_jsonrpc(upstream_payload)
                verdict = await detector.scan_tool_output(output_text)
                output_score = verdict.score
            if taint_tracker is not None:
                await taint_tracker.mark_tainted(
                    session_id,
                    target_tool_name,
                    server_id=target_server_id,
                    score=output_score,
                )
                session_tainted = True

        upstream_payload["id"] = msg.id
        latency_ms = (time.perf_counter() - start) * 1000.0
        emit_intercept_span(
            tracer,
            method="tools/call",
            server_id=target_server_id,
            tool_name=target_tool_name,
            session_id=session_id,
            decision="ALLOW",
            latency_ms=latency_ms,
            detector_score=output_score,
            session_tainted=session_tainted,
        )
        return JSONResponse(
            status_code=200,
            content=upstream_payload,
            headers={"Mcp-Session-Id": session_id},
        )

    return _jsonrpc_error(
        status_code=200,
        request_id=msg.id,
        code=ERR_POLICY_VIOLATION,
        message=f"Unsupported method '{msg.method}' on /mcp/gateway",
    )


@router.api_route("/mcp/{server_id}", methods=["POST", "GET", "DELETE"])
async def proxy_mcp_server(server_id: str, request: Request) -> Response:
    """Transparently proxy Streamable HTTP MCP traffic to the configured upstream server."""
    return await _proxy_request(server_id, request)
