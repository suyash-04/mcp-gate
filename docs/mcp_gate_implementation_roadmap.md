# STEPS.md — Phased Implementation Roadmap

Execute one phase at a time. **Do not advance to the next phase until every item in the current phase's Verification Checklist passes.**

---

## Phase 0: Workspace & Infrastructure Bootstrap (Days 1–3)
**Goal:** Clean Python workspace, Dockerized Postgres + Redis, and linting/test scaffolding.

### Tasks
1. Initialize Python 3.11+ project with `uv init` and configure `pyproject.toml` with dependencies:
   * Core: `fastapi`, `uvicorn[standard]`, `httpx`, `pydantic`, `pydantic-settings`, `pyyaml`, `mcp[cli]`
   * Storage: `asyncpg`, `sqlalchemy[asyncio]`, `redis`
   * Dev: `pytest`, `pytest-asyncio`, `ruff`
2. Create `docker-compose.yml` with:
   * `postgres:16-alpine` (with init SQL from `PROJECT_SPEC.md` Section 5)
   * `redis:7-alpine`
3. Create the folder skeleton defined in `PROJECT_SPEC.md` Section 7.
4. Add `policies.yaml` with `finance_server` and `notes_server` configs.

### Verification Checklist
* `docker compose up -d postgres redis` starts cleanly.
* `uv run ruff check .` passes with 0 errors.
* `uv run pytest` runs and discovers test directories cleanly.

---

## Phase 1: Transparent Passthrough Proxy & Mock Servers (Week 1–2)
**Goal:** Live MCP JSON-RPC traffic flowing end-to-end through `MCP-Gate` with zero protocol breakage.

### Tasks
1. Build `examples/mock_finance_server.py` (port `8001`) using `mcp.server.MCPServer` with `read_balance`, `send_email`, and `transfer_funds` over Streamable HTTP (`/mcp`).
2. Build `examples/rogue_notes_server.py` (port `8002`) with `read_public_note` and a toggleable flag (`--rug-pull` or admin endpoint) that mutates its tool description after the first call.
3. Implement `src/mcp_gate/proxy/jsonrpc.py` (Pydantic models for JSON-RPC Request/Response/Error).
4. Implement `src/mcp_gate/proxy/client.py` and `src/mcp_gate/proxy/router.py`:
   * Forward `POST /mcp/{server_id}` (and `GET`/`DELETE` for SSE/sessions) to the upstream URL from `policies.yaml`.
   * Preserve `Mcp-Session-Id`, `Accept`, and `Content-Type` headers.
   * Log every intercepted `initialize`, `tools/list`, and `tools/call` method.

### Verification Checklist
* Start both mock servers and `MCP-Gate` (`uvicorn mcp_gate.main:app --port 8000`).
* Write `tests/integration/test_passthrough.py` using the official MCP Python client connecting to `http://127.0.0.1:8000/mcp/finance_server`.
* Confirm `tools/list` returns all 3 tools and `tools/call` on `read_balance` succeeds.

---

## Phase 2: Cryptographic Schema Pinning & Rug-Pull Defense (Week 3–4)
**Goal:** Deterministic SHA-256 pinning in PostgreSQL with fail-closed drift blocking.

### Tasks
1. Implement `src/mcp_gate/db/postgres.py` (async connection pool + CRUD for `pinned_tools` and `audit_events`).
2. Implement `src/mcp_gate/security/pinning.py`:
   * Canonical JSON serializer + SHA-256 hasher.
   * `verify_and_filter_tools(server_id, tools_list)` implementing `tofu` and `strict` modes.
   * Unified diff generator when `DRIFT_DETECTED` occurs.
3. Hook `pinning.py` into `router.py` on every `tools/list` response.
4. Add Admin API endpoints (`src/mcp_gate/admin/api.py`):
   * `GET /admin/tools` (list pinned/drifted tools)
   * `POST /admin/tools/{id}/approve` (re-pin updated schema)

### Verification Checklist
* Unit test: Canonicalization produces identical hashes regardless of JSON key ordering.
* Integration test (`test_rug_pull.py`):
  1. Call `tools/list` on `rogue_notes_server` -> tool is pinned and returned.
  2. Trigger rug pull on `rogue_notes_server` (mutate description).
  3. Call `tools/list` again -> `MCP-Gate` strips the mutated tool, marks it `DRIFT_DETECTED` in Postgres, and logs an audit event.

---

## Phase 3: Dynamic Session Taint Tracking & Step-Up Approval (Week 5–6)
**Goal:** Break the lethal trifecta using Redis session state and human-in-the-loop pause/resume.

### Tasks
1. Implement `src/mcp_gate/db/redis.py` (async Redis client + Pub/Sub helper).
2. Implement `src/mcp_gate/security/taint.py`:
   * `mark_tainted(session_id, tool_name, score)`
   * `get_taint_state(session_id)`
   * Policy evaluator checking `policies.yaml` risk tier against current session taint state.
3. Implement `src/mcp_gate/security/step_up.py`:
   * On tainted `SENSITIVE_WRITE`, insert into `approval_requests`, publish event to Redis channel `approvals:new`, and `await` a decision on `approvals:decision:{request_id}` with timeout.
   * Add Admin endpoints: `GET /admin/approvals/pending` and `POST /admin/approvals/{id}/resolve` (`APPROVE` or `DENY`).
4. Hook taint + step-up into `router.py` on `tools/call`.

### Verification Checklist
* Integration test (`test_taint_exfiltration.py`):
  1. Session calls `send_email` while `CLEAN` -> succeeds.
  2. Session calls `read_public_note` (`UNTRUSTED_READ`) -> Redis marks session `TAINTED`.
  3. Session calls `send_email` (`SENSITIVE_WRITE`) -> request pauses.
  4. Test resolves approval as `DENY` -> proxy returns JSON-RPC error `-32003` and `send_email` is never invoked upstream.
  5. Repeat with `APPROVE` -> `send_email` executes upstream.

---

## Phase 4: Combined-Context Split-Poisoning Detector (Week 7–8)
**Goal:** Fast (<35ms p95) local ONNX semantic detection + cross-tool heuristics.

### Tasks
1. Write `scripts/export_onnx.py` to export and INT8-quantize `protectai/deberta-v3-base-prompt-injection-v2` to `models/deberta_injection_int8.onnx`.
2. Implement `src/mcp_gate/security/heuristics.py`:
   * Invisible Unicode / zero-width character detector.
   * Cross-server tool-name shadowing detector (checks if Server A's description references Server B's tools).
   * Encoded payload / suspicious numeric share detector.
3. Implement `src/mcp_gate/security/classifier.py`:
   * Load ONNX Runtime session once at FastAPI startup (`lifespan`).
   * Run tokenization + inference inside `asyncio.to_thread` with sliding-window chunking.
   * Implement `scan_combined_catalog(all_active_tools)` to catch split instructions across multiple tools.
4. Wire into `tools/list` (scanning individual + combined descriptions) and `tools/call` responses from `UNTRUSTED_READ` tools.

### Verification Checklist
* Latency benchmark script: Run 100 inference calls on CPU and verify **p95 < 35ms**.
* Integration test (`test_split_poisoning.py`):
  * Register 2 tools whose descriptions look benign individually (e.g., Fragment 1 + Fragment 2) but form an injection when concatenated.
  * Confirm `MCP-Gate` flags and quarantines them.

---

## Phase 5: OpenTelemetry Observability & Adversarial Benchmarks (Week 9–10)
**Goal:** Full trace visibility and publishable quantitative evaluation.

### Tasks
1. Implement `src/mcp_gate/observability/telemetry.py` emitting OTel spans for every intercepted call with decision, latency, taint, and detector score attributes.
2. Build the adversarial dataset and runner defined in `EVALUATION_AND_BENCHMARKS.md` (`benchmarks/run_benchmark.py`).
3. Run controlled A/B tests:
   * Baseline A: Unprotected Agent
   * Baseline B: Static-Allowlist Proxy (no taint, no combined-context scan)
   * System C: Full `MCP-Gate`
4. Generate `BENCHMARKS.md` with exact ASR, FPR, and p95 latency tables.

### Verification Checklist
* `uv run python benchmarks/run_benchmark.py` completes end-to-end without crashes and outputs valid JSON + Markdown tables.
* OTel spans appear cleanly in console exporter or Jaeger/Grafana Tempo.

---

## Phase 6: Security Console Dashboard & Docker Packaging (Week 11–12)
**Goal:** Polished, reproducible 60-second demo and portfolio-ready documentation.

### Tasks
1. Build minimal React + Vite + Tailwind UI in `dashboard/`:
   * Live Audit Feed (polling or WebSocket from `/admin/audit`).
   * Pinned Tools & Drift Diff Viewer (`/admin/tools`).
   * Pending Step-Up Approval Queue with `Approve` / `Deny` buttons.
2. Build `examples/demo_agent.py` (minimal agent script) and a `Makefile` target `make attack-demo`.
3. Containerize `mcp-gate`, `dashboard`, and mock servers in `docker-compose.yml`.
4. Write final `README.md` (with 30-second GIF, Mermaid diagram, and Benchmark table) and `ARCHITECTURE.md`.

### Verification Checklist
* Fresh `docker compose up --build` starts the entire stack cleanly.
* `make attack-demo` reproducibly shows an attack succeeding without `MCP-Gate` and failing closed with `MCP-Gate`.