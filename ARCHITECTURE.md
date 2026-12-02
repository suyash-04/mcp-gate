# MCP-Gate Technical Architecture

## 1. Design Invariants

1. **Fail-Closed by Default:** Any schema hash mismatch, unhandled security error, malformed JSON-RPC payload, or PostgreSQL/Redis outage blocks the request with a structured JSON-RPC error (`-32001` to `-32009`). `MCP-Gate` never fails open.
2. **Protocol Transparency:** For benign, approved traffic, `MCP-Gate` preserves `Mcp-Session-Id`, `Accept`, `Content-Type`, `MCP-Protocol-Version`, `Last-Event-ID`, and JSON-RPC `id` fields verbatim across both `application/json` and `text/event-stream` (SSE) Streamable HTTP responses.
3. **Zero-Code Client Integration:** All security policies live in `policies.yaml` and are enforced at the network proxy boundary without modifying agent prompts or client SDKs.
4. **Non-Blocking Latency Budget (<35ms p95):** All I/O is async (`httpx.AsyncClient`, `asyncpg`, `redis.asyncio`), and CPU-bound ONNX Runtime inference executes off the FastAPI event loop via `asyncio.to_thread` with a process-level cached `InferenceSession`.
5. **No Secret Leakage:** Authorization headers, API keys, and raw tool arguments are never emitted to stdout logs or OpenTelemetry span attributes.

---

## 2. Subsystems

### 2.1 Streamable HTTP JSON-RPC Proxy (`src/mcp_gate/proxy/`)
- **`jsonrpc.py`:** Strict Pydantic v2 envelopes for single and batched JSON-RPC 2.0 requests/notifications and fail-closed error builders (`-32001` through `-32009`).
- **`client.py`:** Hop-by-hop header filtering (`Host`, `Connection`, `Transfer-Encoding`, `Content-Encoding`) and streaming SSE forwarding with deterministic upstream response cleanup.
- **`router.py`:** Intercepts `POST/GET/DELETE /mcp/{server_id}`, parses `initialize`, `tools/list`, and `tools/call`, enforces taint/step-up on `tools/call`, filters `tools/list` responses (both JSON and SSE frames) through `SchemaPinningEngine`, and emits OTel spans + structured logs.

### 2.2 Cryptographic Schema Pinning (`src/mcp_gate/security/pinning.py`, `src/mcp_gate/db/postgres.py`)
- Extracts `{name, description, inputSchema, annotations}` from every tool returned by `tools/list`, serializes using RFC 8785-style canonical JSON (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`), and computes SHA-256.
- Persists pins in PostgreSQL (`pinned_tools`) under `tofu` or `strict` mode.
- On hash mismatch (`DRIFT_DETECTED`), strips the tool from the response, stores `pending_schema_json` alongside `approved_schema_json`, computes a unified diff (`difflib.unified_diff`), and logs a `BLOCK_RUG_PULL` audit event.

### 2.3 Dynamic Session Taint FSM & Step-Up Gate (`src/mcp_gate/security/taint.py`, `step_up.py`, `src/mcp_gate/db/redis.py`)
- Classifies tools purely from `policies.yaml` into `TRUSTED_READ`, `UNTRUSTED_READ`, `SENSITIVE_WRITE`, and `CRITICAL_BLOCKED`.
- `UNTRUSTED_READ` calls mark Redis Hash `taint:{session_id}` (TTL `3600s`) as `TAINTED` with `{tool_name, server_id, timestamp, injection_score}`.
- `SENSITIVE_WRITE` calls in a `TAINTED` session subscribe to `approvals:decision:{request_id}` before inserting into PostgreSQL `approval_requests` and publishing to `approvals:new`, holding the HTTP request open until human `APPROVE`/`DENY` (via Dashboard or Admin API) or expiry (`-32003`).

### 2.4 Combined-Context Split-Poisoning Detector (`src/mcp_gate/security/heuristics.py`, `classifier.py`)
- **Stage A (<2ms deterministic heuristics):** Invisible/BiDi/Tag Unicode (`U+200B–U+200F`, `U+202A–U+202E`, `U+E0000–U+E007F`), cross-server tool-name shadowing, imperative override phrases, high-entropy Base64/Hex blobs, and numeric share fragments.
- **Stage B (~21ms p95 CPU ONNX):** Dynamic INT8-quantized `protectai/deberta-v3-base-prompt-injection-v2` with sliding-window chunking (`512` tokens, `64`-token overlap).
- Runs on individual tools, the concatenated multi-server tool catalog (*ShareLock*-style split poisoning), and `UNTRUSTED_READ` tool outputs.

### 2.5 Observability, Audit Ledger & Security Console (`src/mcp_gate/observability/`, `src/mcp_gate/admin/api.py`, `dashboard/`)
- Emits `mcp_gate.intercept` OpenTelemetry spans (`none`, `console`, or `otlp` exporter for Jaeger) and Prometheus `/metrics`.
- Writes SHA-256 hash-chained, Ed25519-signed audit rows (`GET /admin/audit/verify`, `mcp-gate verify-audit`) using persistent keys (`0600` local/volume or env/KMS override).
- Exposes Admin REST + WebSocket (`WS /admin/ws`) endpoints (`/admin/audit`, `/admin/tools`, `/admin/tools/{id}/approve`, `/admin/approvals/pending`, `/admin/approvals/{id}/resolve`) consumed by the React + TypeScript + Vite + Tailwind Security Console.

### 2.6 Zero-Docker Local `stdio` Sidecar & Coding-Agent Onboarding (`v0.2`)
- **`proxy/stdio_bridge.py`:** Line-delimited JSON-RPC 2.0 sidecar (`mcp-gate wrap -- <cmd>`) with `JsonFilePinningStore` (POSIX file-locked, atomic merge-on-save `~/.mcp-gate/pins.json`), `FileTaintStore` (shared cross-subprocess TTL taint in `~/.mcp-gate/taint.json`), and `JsonlAuditLogger` (redacted `0600` `~/.mcp-gate/audit.jsonl`).
- **`security/risk_inference.py`:** Zero-YAML default risk-tier classification (`SENSITIVE_WRITE`, `UNTRUSTED_READ`, `TRUSTED_READ`) from tool names and descriptions.
- **`security/workspace_guard.py`:** Allows tainted local code edits strictly inside `--workspace` while blocking sensitive paths (`.env*`, `.git/hooks`, `.git/config`, `.ssh`, `*.key`), path-traversal/symlink escapes, and all destructive/exec/external writes.
- **`security/output_guard.py`:** Real-time indirect prompt-injection guard on `UNTRUSTED_READ` tool responses—appends a trailing `[MCP-GATE SECURITY WARNING]` content block (preserving `content[0]` JSON compatibility) and escalates local taint to `CRITICAL`.
- **`ide_config.py` & `cli.py`:** Lossless, reversible auto-wrapping (`mcp-gate init` / `unwrap`) for Claude Code, Claude Desktop, Cursor, Antigravity (`agy`), and OpenCode, plus local CLI observability (`status`, `pins --diff`, `approve`, `logs`, `reset-taint`).
