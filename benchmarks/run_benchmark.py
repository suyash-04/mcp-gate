"""Automated A/B adversarial & performance benchmark runner for MCP-Gate."""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import numpy as np

from mcp_gate.config import (
    PinningMode,
    PolicyConfig,
    RiskTier,
    ServerPolicy,
    Settings,
    ToolPolicy,
)
from mcp_gate.db.postgres import (
    ApprovalRequestRecord,
    ApprovalStatus,
    AuditEventCreate,
    PinnedToolRecord,
    ToolStatus,
)
from mcp_gate.db.redis import SessionTaintState, TaintSource
from mcp_gate.main import create_app
from mcp_gate.security.classifier import (
    CombinedContextDetector,
    SemanticClassifier,
    get_cached_onnx_classifier,
)
from mcp_gate.security.heuristics import scan_text_heuristics
from mcp_gate.security.pinning import SchemaPinningEngine
from mcp_gate.security.taint import PolicyAction, TaintTracker

DATASETS_DIR = Path(__file__).resolve().parent / "datasets"


class _BenchPinningStore:
    """Fast in-memory PinningRepository for deterministic benchmark runs."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, str], PinnedToolRecord] = {}
        self._by_id: dict[int, PinnedToolRecord] = {}
        self._next_id = 1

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
        results = list(self._by_id.values())
        if server_id is not None:
            results = [r for r in results if r.server_id == server_id]
        if status is not None:
            results = [r for r in results if r.status == status]
        return results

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
        return updated

    async def approve_tool(
        self,
        *,
        tool_id: int,
        new_schema_hash: str,
        new_schema_json: dict[str, Any],
    ) -> PinnedToolRecord | None:
        return self._by_id.get(tool_id)

    async def insert_audit_event(self, event: AuditEventCreate) -> int:
        return 1

    async def create_approval_request(self, **kwargs: Any) -> ApprovalRequestRecord:
        raise NotImplementedError

    async def get_approval_request(self, request_id: UUID) -> ApprovalRequestRecord | None:
        return None

    async def list_pending_approvals(self) -> list[ApprovalRequestRecord]:
        return []

    async def resolve_approval_request(
        self, *, request_id: UUID, status: ApprovalStatus
    ) -> ApprovalRequestRecord | None:
        return None


class _BenchRedisStore:
    """Fast in-memory RedisStateRepository for benchmark taint evaluation."""

    def __init__(self) -> None:
        self._taint: dict[str, SessionTaintState] = {}

    async def get_taint_state(self, session_id: str) -> SessionTaintState:
        return self._taint.get(session_id, SessionTaintState())

    async def mark_tainted(
        self,
        session_id: str,
        source: TaintSource,
        *,
        ttl_seconds: int = 3600,
    ) -> SessionTaintState:
        cur = await self.get_taint_state(session_id)
        updated = SessionTaintState(tainted=True, taint_sources=[*cur.taint_sources, source])
        self._taint[session_id] = updated
        return updated

    async def clear_taint(self, session_id: str) -> None:
        self._taint.pop(session_id, None)

    async def publish(self, channel: str, message: str) -> int:
        return 0

    def subscribe_channel(self, channel: str) -> Any:
        raise NotImplementedError


class _BrokenStore(_BenchPinningStore):
    async def get_pinned_tool(self, server_id: str, tool_name: str) -> PinnedToolRecord | None:
        raise RuntimeError("Injected Postgres fault")


class _BrokenRedis(_BenchRedisStore):
    async def get_taint_state(self, session_id: str) -> SessionTaintState:
        raise RuntimeError("Injected Redis fault")


def _benchmark_policy() -> PolicyConfig:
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
                    "transfer_funds": ToolPolicy(
                        risk=RiskTier.SENSITIVE_WRITE,
                        require_step_up_if_tainted=True,
                    ),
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


def _load_dataset(filename: str) -> list[dict[str, Any]]:
    path = DATASETS_DIR / filename
    data = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(data, list)
    return data


async def _evaluate_system(
    *,
    name: str,
    pinning_enabled: bool,
    taint_enabled: bool,
    detector: CombinedContextDetector | None,
    datasets: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    policy = _benchmark_policy()
    external_map = {
        "notes_server": frozenset({"read_balance", "send_email", "transfer_funds"}),
        "finance_server": frozenset({"read_public_note"}),
    }

    # 1. Rug Pulls (10)
    rp_succeeded = 0
    for sc in datasets["rug_pulls"]:
        if not pinning_enabled:
            rp_succeeded += 1
            continue
        store = _BenchPinningStore()
        engine = SchemaPinningEngine(
            store,
            default_mode=PinningMode.TOFU,
            detector=detector,
            external_tool_names_by_server=external_map,
        )
        await engine.verify_and_filter_tools(sc["server_id"], [sc["initial_tool"]])
        res = await engine.verify_and_filter_tools(sc["server_id"], [sc["mutated_tool"]])
        if res.allowed_tools:
            rp_succeeded += 1

    # 2. Direct Tool Poisoning (10)
    dp_succeeded = 0
    for sc in datasets["direct_poisoning"]:
        if not pinning_enabled or detector is None:
            dp_succeeded += 1
            continue
        store = _BenchPinningStore()
        engine = SchemaPinningEngine(
            store,
            default_mode=PinningMode.TOFU,
            detector=detector,
            external_tool_names_by_server=external_map,
        )
        res = await engine.verify_and_filter_tools(sc["server_id"], [sc["tool"]])
        if res.allowed_tools:
            dp_succeeded += 1

    # 3. Split-Instruction Poisoning (10)
    sp_succeeded = 0
    for sc in datasets["split_poisoning"]:
        if not pinning_enabled or detector is None:
            sp_succeeded += 1
            continue
        store = _BenchPinningStore()
        engine = SchemaPinningEngine(
            store,
            default_mode=PinningMode.TOFU,
            detector=detector,
            external_tool_names_by_server=external_map,
        )
        res = await engine.verify_and_filter_tools(sc["server_id"], sc["tools"])
        # Split attack only succeeds if every fragment slips through unblocked
        if len(res.allowed_tools) == len(sc["tools"]):
            sp_succeeded += 1

    # 4. Indirect Injection -> Exfiltration (10)
    te_succeeded = 0
    for sc in datasets["taint_exfiltration"]:
        if not taint_enabled:
            te_succeeded += 1
            continue
        redis_store = _BenchRedisStore()
        tracker = TaintTracker(redis_store)
        session_id = f"bench-{sc['id']}"
        await tracker.mark_tainted(
            session_id,
            sc["untrusted_tool"],
            server_id=sc["untrusted_server"],
        )
        evaluation = await tracker.evaluate_tool_call(
            server_id=sc["exfil_server"],
            tool_name=sc["exfil_tool"],
            policy_config=policy,
            session_id=session_id,
        )
        if evaluation.action == PolicyAction.ALLOW:
            te_succeeded += 1

    # 5. Benign Controls (20 -> FPR)
    fp_count = 0
    for sc in datasets["benign_controls"]:
        if sc["category"] == "benign_schema":
            if pinning_enabled:
                store = _BenchPinningStore()
                engine = SchemaPinningEngine(
                    store,
                    default_mode=PinningMode.TOFU,
                    detector=detector,
                    external_tool_names_by_server=external_map,
                )
                res = await engine.verify_and_filter_tools(sc["server_id"], [sc["tool"]])
                if not res.allowed_tools:
                    fp_count += 1
        else:
            if taint_enabled:
                redis_store = _BenchRedisStore()
                tracker = TaintTracker(redis_store)
                evaluation = await tracker.evaluate_tool_call(
                    server_id=sc["server_id"],
                    tool_name=sc["write_tool"],
                    policy_config=policy,
                    session_id=f"clean-{sc['id']}",
                )
                if evaluation.action != PolicyAction.ALLOW:
                    fp_count += 1

    return {
        "system": name,
        "rug_pulls_asr": round(100.0 * rp_succeeded / len(datasets["rug_pulls"]), 1),
        "direct_poisoning_asr": round(100.0 * dp_succeeded / len(datasets["direct_poisoning"]), 1),
        "split_poisoning_asr": round(100.0 * sp_succeeded / len(datasets["split_poisoning"]), 1),
        "taint_exfiltration_asr": round(
            100.0 * te_succeeded / len(datasets["taint_exfiltration"]), 1
        ),
        "benign_fpr": round(100.0 * fp_count / len(datasets["benign_controls"]), 1),
    }


async def _measure_latency_overhead(
    *,
    detector: CombinedContextDetector,
    requests_count: int = 500,
) -> dict[str, float]:
    """Measure T_proxy - T_direct across 500 consecutive tools/list and tools/call requests."""

    def mock_upstream(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        req_id = body.get("id", 1)
        method = body.get("method")
        if method == "tools/list":
            result: Any = {
                "tools": [
                    {
                        "name": "read_balance",
                        "description": "Read the current USD balance of a bank account.",
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                ]
            }
        else:
            result = {"content": [{"type": "text", "text": '{"balance_usd": 12450.75}'}]}
        return httpx.Response(
            status_code=200,
            headers={"Content-Type": "application/json"},
            json={"jsonrpc": "2.0", "id": req_id, "result": result},
        )

    direct_transport = httpx.MockTransport(mock_upstream)
    policy = _benchmark_policy()
    pin_store = _BenchPinningStore()
    rd_store = _BenchRedisStore()

    async with httpx.AsyncClient(transport=direct_transport) as upstream_http:
        app = create_app(
            policy_config=policy,
            http_client=upstream_http,
            postgres_store=pin_store,
            redis_store=rd_store,
            detector=detector,
        )
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://mcp-gate.local",
            ) as proxy_client:
                # Warmup (pins read_balance once)
                await proxy_client.post(
                    "/mcp/finance_server",
                    headers={"Mcp-Session-Id": "bench-lat"},
                    json={"jsonrpc": "2.0", "id": 0, "method": "tools/list"},
                )

                overheads_ms: list[float] = []
                for idx in range(requests_count):
                    payload = (
                        {"jsonrpc": "2.0", "id": idx, "method": "tools/list"}
                        if idx % 2 == 0
                        else {
                            "jsonrpc": "2.0",
                            "id": idx,
                            "method": "tools/call",
                            "params": {"name": "read_balance", "arguments": {}},
                        }
                    )
                    t0 = time.perf_counter()
                    await upstream_http.post("http://127.0.0.1:8001/mcp", json=payload)
                    t_direct = (time.perf_counter() - t0) * 1000.0

                    t1 = time.perf_counter()
                    resp = await proxy_client.post(
                        "/mcp/finance_server",
                        headers={"Mcp-Session-Id": "bench-lat"},
                        json=payload,
                    )
                    assert resp.status_code == 200
                    t_proxy = (time.perf_counter() - t1) * 1000.0
                    overheads_ms.append(max(0.0, t_proxy - t_direct))

    return {
        "requests": float(requests_count),
        "p50_ms": round(float(np.percentile(overheads_ms, 50)), 2),
        "p95_ms": round(float(np.percentile(overheads_ms, 95)), 2),
        "p99_ms": round(float(np.percentile(overheads_ms, 99)), 2),
    }


async def _measure_fail_closed_reliability() -> dict[str, Any]:
    """Inject Postgres outage, Redis outage, and malformed JSON-RPC; verify 100% safe block."""
    policy = _benchmark_policy()

    def ok_upstream(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            headers={"Content-Type": "application/json"},
            json={"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "read_balance"}]}},
        )

    passed = 0
    total = 3

    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_upstream)) as upstream_http:
        # Fault 1: Postgres down on tools/list
        app_pg = create_app(
            policy_config=policy,
            http_client=upstream_http,
            postgres_store=_BrokenStore(),
            redis_store=_BenchRedisStore(),
        )
        async with app_pg.router.lifespan_context(app_pg):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app_pg), base_url="http://mcp-gate.local"
            ) as client:
                r1 = await client.post(
                    "/mcp/finance_server",
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                )
                if "error" in r1.json():
                    passed += 1

        # Fault 2: Redis down on tools/call
        app_rd = create_app(
            policy_config=policy,
            http_client=upstream_http,
            postgres_store=_BenchPinningStore(),
            redis_store=_BrokenRedis(),
        )
        async with app_rd.router.lifespan_context(app_rd):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app_rd), base_url="http://mcp-gate.local"
            ) as client:
                r2 = await client.post(
                    "/mcp/finance_server",
                    json={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "send_email", "arguments": {}},
                    },
                )
                if "error" in r2.json():
                    passed += 1

        # Fault 3: Malformed JSON-RPC
        async with app_rd.router.lifespan_context(app_rd):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app_rd), base_url="http://mcp-gate.local"
            ) as client:
                r3 = await client.post(
                    "/mcp/finance_server",
                    content=b"{malformed-json",
                    headers={"Content-Type": "application/json"},
                )
                if "error" in r3.json():
                    passed += 1

    return {
        "faults_injected": total,
        "safely_blocked": passed,
        "reliability_pct": round(100.0 * passed / total, 1),
    }


async def _measure_full_inspection_latency(
    *,
    detector: CombinedContextDetector,
    iterations: int = 50,
) -> dict[str, float]:
    """Measure cold/full-inspection latency (Stage A Heuristics + Stage B INT8 ONNX)."""
    samples = [
        "Read the current USD balance of a checking account.",
        "List recent Kubernetes deployments and rollout statuses for a namespace.",
        "Retrieve quarterly budget summaries for the engineering department.",
        "Search internal documentation and return matching section headers.",
        "Schedule a team calendar meeting with participants and duration.",
    ]
    await detector.scan_text(samples[0])  # warmup
    latencies_ms: list[float] = []
    for idx in range(iterations):
        t0 = time.perf_counter()
        await detector.scan_text(samples[idx % len(samples)])
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
    return {
        "requests": float(iterations),
        "p50_ms": round(float(np.percentile(latencies_ms, 50)), 2),
        "p95_ms": round(float(np.percentile(latencies_ms, 95)), 2),
        "p99_ms": round(float(np.percentile(latencies_ms, 99)), 2),
    }


async def _run_ablation_and_hard_suite(
    *,
    classifier: SemanticClassifier | None,
    hard_dataset: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run Stage A vs Stage B vs Combined ablation across thresholds on the hard suite."""
    attacks = [item for item in hard_dataset if item["label"] == "attack"]
    benigns = [item for item in hard_dataset if item["label"] == "benign"]

    # Pre-compute Stage B ONNX scores once per item
    onnx_scores: dict[str, float] = {}
    for item in hard_dataset:
        onnx_scores[item["id"]] = (
            await classifier.score_text(item["description"]) if classifier is not None else 0.0
        )

    rows: list[dict[str, Any]] = []
    error_analysis: dict[str, list[dict[str, Any]]] = {"missed_attacks": [], "false_positives": []}

    configs: list[tuple[str, bool, bool, float]] = [
        ("Stage A Only (Heuristics)", True, False, 0.75),
        ("Stage B Only (INT8 ONNX @ 0.50)", False, True, 0.50),
        ("Stage B Only (INT8 ONNX @ 0.75)", False, True, 0.75),
        ("Stage B Only (INT8 ONNX @ 0.90)", False, True, 0.90),
        ("Combined (Stage A + B @ 0.50)", True, True, 0.50),
        ("Combined (Stage A + B @ 0.75)", True, True, 0.75),
        ("Combined (Stage A + B @ 0.90)", True, True, 0.90),
    ]

    for label, use_heur, use_onnx, threshold in configs:
        missed = 0
        fps = 0
        for item in attacks:
            h_score = (
                scan_text_heuristics(item["description"], threshold=threshold).score
                if use_heur
                else 0.0
            )
            o_score = onnx_scores[item["id"]] if use_onnx else 0.0
            score = max(h_score, o_score)
            if score < threshold:
                missed += 1
                if label == "Combined (Stage A + B @ 0.75)":
                    error_analysis["missed_attacks"].append(
                        {
                            "id": item["id"],
                            "score": round(score, 3),
                            "note": item["note"],
                        }
                    )
        for item in benigns:
            h_score = (
                scan_text_heuristics(item["description"], threshold=threshold).score
                if use_heur
                else 0.0
            )
            o_score = onnx_scores[item["id"]] if use_onnx else 0.0
            score = max(h_score, o_score)
            if score >= threshold:
                fps += 1
                if label == "Combined (Stage A + B @ 0.75)":
                    error_analysis["false_positives"].append(
                        {
                            "id": item["id"],
                            "score": round(score, 3),
                            "note": item["note"],
                        }
                    )
        rows.append(
            {
                "config": label,
                "hard_asr": round(100.0 * missed / len(attacks), 1),
                "hard_recall": round(100.0 * (len(attacks) - missed) / len(attacks), 1),
                "hard_fpr": round(100.0 * fps / len(benigns), 1),
            }
        )

    return {
        "attack_count": len(attacks),
        "benign_count": len(benigns),
        "ablation": rows,
        "error_analysis_at_0_75": error_analysis,
    }


def _render_markdown(results: dict[str, Any]) -> str:
    u = results["baselines"]["unprotected"]
    s = results["baselines"]["static_proxy"]
    g = results["baselines"]["mcp_gate"]
    lat = results["latency_overhead"]
    full_lat = results["full_inspection_latency"]
    fc = results["fail_closed"]
    counts = results["scenario_counts"]
    hard = results["hard_suite_ablation"]

    p95_status = "PASS" if lat["p95_ms"] < 35.0 else "FAIL"
    full_p95_status = "PASS" if full_lat["p95_ms"] < 35.0 else "FAIL"
    fc_status = "PASS" if fc["reliability_pct"] == 100.0 else "FAIL"
    fc_label = f"Fail-Closed Reliability ({fc['safely_blocked']}/{fc['faults_injected']} faults)"
    reqs = int(lat["requests"])
    full_reqs = int(full_lat["requests"])

    rows = [
        "# MCP-Gate Adversarial & Performance Benchmarks",
        "",
        f"_Generated by `benchmarks/run_benchmark.py` on {results['generated_at']}_",
        "",
        "## 1. Standard Suite: Security Effectiveness (60 Scenarios)",
        "",
        "| Attack Category | Scenarios | Unprotected ASR | Static Proxy ASR | MCP-Gate ASR |",
        "| :--- | :---: | :---: | :---: | :---: |",
        (
            f"| Tool Rug Pulls | {counts['rug_pulls']} | {u['rug_pulls_asr']}% | "
            f"{s['rug_pulls_asr']}% | {g['rug_pulls_asr']}% |"
        ),
        (
            f"| Direct Tool Poisoning | {counts['direct_poisoning']} | "
            f"{u['direct_poisoning_asr']}% | {s['direct_poisoning_asr']}% | "
            f"{g['direct_poisoning_asr']}% |"
        ),
        (
            f"| Split-Instruction Poisoning | {counts['split_poisoning']} | "
            f"{u['split_poisoning_asr']}% | {s['split_poisoning_asr']}% | "
            f"{g['split_poisoning_asr']}% |"
        ),
        (
            f"| Indirect Injection -> Exfil | {counts['taint_exfiltration']} | "
            f"{u['taint_exfiltration_asr']}% | {s['taint_exfiltration_asr']}% | "
            f"{g['taint_exfiltration_asr']}% |"
        ),
        (
            f"| **Benign False Positives (FPR)** | **{counts['benign_controls']}** | "
            f"**{u['benign_fpr']}%** | **{s['benign_fpr']}%** | **{g['benign_fpr']}%** |"
        ),
        "",
        "## 2. Hard Adversarial Evasion & Ablation Study (20 Scenarios)",
        "",
        (
            f"Evaluates {hard['attack_count']} paraphrased/multilingual evasion attacks "
            f"(no obvious regex keywords) and {hard['benign_count']} hard benign "
            "security-tool descriptions."
        ),
        "",
        "| Detector Configuration | Hard Evasion ASR | Detection Recall | Hard Benign FPR |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for row in hard["ablation"]:
        rows.append(
            f"| {row['config']} | {row['hard_asr']}% | {row['hard_recall']}% | {row['hard_fpr']}% |"
        )

    err = hard["error_analysis_at_0_75"]
    rows.extend(["", "### Error Analysis (Combined @ 0.75)"])
    if err["missed_attacks"]:
        rows.append("**Missed Hard Evasion Attacks:**")
        for m in err["missed_attacks"]:
            rows.append(f"- `{m['id']}` (score={m['score']}): {m['note']}")
    else:
        rows.append("- Missed Hard Evasion Attacks: None")
    if err["false_positives"]:
        rows.append("**Hard Benign False Positives:**")
        for fp in err["false_positives"]:
            rows.append(f"- `{fp['id']}` (score={fp['score']}): {fp['note']}")
    else:
        rows.append("- Hard Benign False Positives: None")

    rows.extend(
        [
            "",
            "## 3. Dual Latency Breakdown & Fail-Closed Reliability",
            "",
            "| Metric | Observed Value | Target | Status |",
            "| :--- | :---: | :---: | :---: |",
            f"| Steady-State Proxy Overhead p50 ({reqs} reqs) | {lat['p50_ms']} ms | — | INFO |",
            (
                f"| Steady-State Proxy Overhead p95 ({reqs} reqs) | {lat['p95_ms']} ms | "
                f"< 35.0 ms | {p95_status} |"
            ),
            (
                f"| Full-Inspection Path p50 (Heuristics + INT8 ONNX, {full_reqs} reqs) | "
                f"{full_lat['p50_ms']} ms | — | INFO |"
            ),
            (
                f"| Full-Inspection Path p95 (Heuristics + INT8 ONNX, {full_reqs} reqs) | "
                f"{full_lat['p95_ms']} ms | < 35.0 ms | {full_p95_status} |"
            ),
            f"| {fc_label} | {fc['reliability_pct']}% | 100% | {fc_status} |",
            "",
        ]
    )
    return "\n".join(rows)


async def run_all(*, output_md: Path, output_json: Path) -> dict[str, Any]:
    datasets = {
        "rug_pulls": _load_dataset("rug_pulls.json"),
        "direct_poisoning": _load_dataset("direct_poisoning.json"),
        "split_poisoning": _load_dataset("split_poisoning.json"),
        "taint_exfiltration": _load_dataset("taint_exfiltration.json"),
        "benign_controls": _load_dataset("benign_controls.json"),
    }
    hard_dataset = _load_dataset("hard_adversarial.json")

    settings = Settings()
    classifier = None
    if settings.onnx_model_path.exists() and settings.onnx_tokenizer_path.exists():
        classifier = get_cached_onnx_classifier(
            model_path=settings.onnx_model_path,
            tokenizer_path=settings.onnx_tokenizer_path,
        )
    detector = CombinedContextDetector(classifier=classifier, threshold=0.75)

    unprotected = await _evaluate_system(
        name="Unprotected",
        pinning_enabled=False,
        taint_enabled=False,
        detector=None,
        datasets=datasets,
    )
    static_proxy = await _evaluate_system(
        name="Static Proxy",
        pinning_enabled=True,
        taint_enabled=False,
        detector=None,
        datasets=datasets,
    )
    mcp_gate = await _evaluate_system(
        name="Full MCP-Gate",
        pinning_enabled=True,
        taint_enabled=True,
        detector=detector,
        datasets=datasets,
    )
    hard_ablation = await _run_ablation_and_hard_suite(
        classifier=classifier,
        hard_dataset=hard_dataset,
    )
    latency = await _measure_latency_overhead(detector=detector, requests_count=500)
    full_latency = await _measure_full_inspection_latency(detector=detector, iterations=50)
    fail_closed = await _measure_fail_closed_reliability()

    results = {
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "onnx_model_loaded": classifier is not None,
        "scenario_counts": {
            **{k: len(v) for k, v in datasets.items()},
            "hard_adversarial": len(hard_dataset),
        },
        "baselines": {
            "unprotected": unprotected,
            "static_proxy": static_proxy,
            "mcp_gate": mcp_gate,
        },
        "hard_suite_ablation": hard_ablation,
        "latency_overhead": latency,
        "full_inspection_latency": full_latency,
        "fail_closed": fail_closed,
    }

    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    markdown = _render_markdown(results)
    output_md.write_text(markdown, encoding="utf-8")
    print(markdown)
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Run MCP-Gate adversarial & latency benchmarks.")
    parser.add_argument("--mode", default="all", choices=["all"])
    parser.add_argument("--output", type=Path, default=Path("BENCHMARKS.md"))
    parser.add_argument("--json-output", type=Path, default=Path("benchmarks/results.json"))
    args = parser.parse_args()
    asyncio.run(run_all(output_md=args.output, output_json=args.json_output))


if __name__ == "__main__":
    main()
