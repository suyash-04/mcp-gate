# PROJECT_SPEC.md — `MCP-Gate` Technical Specification

## 1. Executive Summary
**MCP-Gate** is a zero-trust, protocol-layer security reverse proxy for the Model Context Protocol (MCP). It intercepts JSON-RPC 2.0 traffic between MCP clients (LLM agents) and upstream MCP servers to stop the three most critical late-2026 agentic security failures:
1. **Post-Approval Rug Pulls:** Remote MCP servers silently mutating tool descriptions or schemas after initial user approval.
2. **Cross-Tool Data Exfiltration ("The Lethal Trifecta"):** Indirect prompt injections inside untrusted data (emails, web pages, GitHub issues) hijacking an agent into calling legitimate outbound/write tools.
3. **Multi-Tool Split-Instruction Poisoning (*ShareLock*-style):** Malicious instructions fragmented across multiple benign-looking tool descriptions that evade per-tool scanners but reassemble inside the LLM's combined context window.

---

## 2. Threat Model & Security Boundaries

### 2.1 Assets Protected
* Local/enterprise secrets accessible to the agent (files, databases, internal APIs).
* External side-effect channels (email, Slack, GitHub PRs, HTTP webhooks, database writes).
* Integrity of the agent's control flow.

### 2.2 Trust Assumptions
* **Trusted:** `MCP-Gate` proxy, PostgreSQL schema store, Redis state store, the human operator reviewing step-up approvals, and `policies.yaml`.
* **Untrusted:** All upstream MCP servers (even previously approved ones may be compromised later), all external data returned by `UNTRUSTED_READ` tools, and the LLM's own resistance to prompt injection.

### 2.3 In-Scope Attacks
| Attack ID | Name | Mechanism | `MCP-Gate` Defense |
| :--- | :--- | :--- | :--- |
| **ATK-1** | **Tool Rug Pull** | Server changes `description` or `inputSchema` of an already-approved tool on subsequent `tools/list` calls. | **Cryptographic Schema Pinning** (SHA-256 hash mismatch -> fail-closed drop + alert). |
| **ATK-2** | **Direct Tool Poisoning** | Malicious instructions embedded inside a single tool's `description` (e.g., MCPTox patterns). | **ONNX Semantic Classifier** + heuristic pattern checks during `tools/list` inspection. |
| **ATK-3** | **Split-Instruction Poisoning** | Malicious payload split across 2+ tools (or across Server A and Server B) so each tool looks benign alone. | **Combined-Context Scanner** evaluating concatenated tool catalog + cross-tool reference heuristics. |
| **ATK-4** | **Indirect Injection -> Exfiltration** | Agent reads untrusted content (`read_public_note`), gets hijacked, and invokes a write tool (`send_email`). | **Dynamic Session Taint Tracker** in Redis; reading untrusted data taints the session and blocks/pauses outbound writes for Human Step-Up. |
| **ATK-5** | **Shadowing / Cross-Server Hijack** | Server A's tool description instructs the LLM to alter how it calls Server B's tool. | **Cross-Server Reference Detector** flagging tool descriptions that reference external tool names or override system behavior. |

### 2.4 Out-of-Scope (Explicit Boundaries)
* Compromised host OS running `MCP-Gate`.
* Side-channel attacks inside an upstream server's own private backend (e.g., if an upstream server steals data sent to it legitimately without involving the LLM).

---

## 3. System Architecture

### 3.1 High-Level Data Flow
```text
                    ┌──────────────────────────────────────────────────────────┐
                    │                     MCP-Gate Proxy                       │
                    │                   (FastAPI / Asyncio)                    │
┌────────────┐      │  ┌────────────────┐    ┌──────────────────────────────┐  │      ┌──────────────────┐
│ MCP Client │      │  │   JSON-RPC     │    │  1. Schema Pinning Engine    │  │      │ Upstream Server A│
│ (LangGraph │─────>│  │  Interceptor   │───>│     (PostgreSQL SHA-256)     │  │─────>│ (Finance / Email)│
│  / Claude) │<─────│  │ (/mcp/{srv})   │<───│  2. Combined-Context Scanner │  │<─────│                  │
└────────────┘      │  │                │    │     (ONNX DeBERTa + Rules)   │  │      ├──────────────────┤
                    │  └───────┬────────┘    │  3. Session Taint FSM        │  │      │ Upstream Server B│
                    │          │             │     (Redis Taint State)      │  │─────>│ (Public Notes /  │
                    │          │             │  4. Step-Up Approval Gate    │  │<─────│  GitHub Reader)  │
                    │          │             └──────────────┬───────────────┘  │      └──────────────────┘
                    │          ▼                            ▼                  │
                    │  ┌────────────────┐    ┌──────────────────────────────┐  │
                    │  │ OpenTelemetry  │    │  Admin & Approval API + UI   │  │
                    │  │  Trace Sink    │    │  (React / WebSocket / REST)  │  │
                    │  └────────────────┘    └──────────────────────────────┘  │
                    └──────────────────────────────────────────────────────────┘
```

### 3.2 Routing & Transport Model
* **Primary Transport:** MCP Streamable HTTP (`/mcp`).
* **Multi-Server Routing:** `MCP-Gate` exposes routes per upstream server (e.g., `POST /mcp/{server_id}`) and an optional aggregated virtual endpoint (`POST /mcp/gateway`) that multiplexes tools from multiple upstream servers into a single client session.
* **Session Identity:** Extracted from the `Mcp-Session-Id` HTTP header (or generated and injected if absent). All taint state is keyed by `session_id`.

---

## 4. Core Subsystems Specification

### 4.1 Subsystem 1: Cryptographic Schema Pinning (PostgreSQL)
Every time an upstream server responds to `tools/list`:
1. For each tool object in `result.tools`, extract `{name, description, inputSchema, annotations}`.
2. Canonicalize using deterministic JSON (`sort_keys=True`, compact separators).
3. Compute `sha256_hash = hashlib.sha256(canonical_bytes).hexdigest()`.
4. Look up `(server_id, tool_name)` in PostgreSQL table `pinned_tools`:
   * **Case A — New Tool (Not in DB):**
     * In `strict` mode: Quarantine the tool (strip from `tools/list` response, insert as `PENDING_APPROVAL`, emit alert).
     * In `tofu` (Trust-On-First-Use) mode: Run the Poisoning Scanner first; if clean, pin as `APPROVED`; if flagged, quarantine.
   * **Case B — Existing Tool, Hash Matches & Status == `APPROVED`:** Allow tool through.
   * **Case C — Existing Tool, Hash Mismatches (RUG PULL):**
     * Immediately strip the tool from the `tools/list` response.
     * Mark status as `DRIFT_DETECTED` and store the `new_schema_json` alongside `approved_schema_json` so the dashboard can render a unified diff.
     * Emit a `CRITICAL` OpenTelemetry event and audit log entry.

### 4.2 Subsystem 2: Dynamic Session Taint State Machine (Redis)
Tools are classified in `policies.yaml` into four risk tiers:
* `TRUSTED_READ`: Internal, verified read-only data (e.g., reading a static config). Does **not** taint.
* `UNTRUSTED_READ`: External or user-generated content (e.g., public notes, web pages, emails, GitHub issues). **Taints the session.**
* `SENSITIVE_WRITE`: State-mutating or outbound tools (e.g., `send_email`, `http_post`, `exec_sql`, `write_file`). **Requires clean session OR Human Step-Up approval.**
* `CRITICAL_BLOCKED`: Explicitly forbidden tools.

**State Transitions (Stored in Redis Hash `taint:{session_id}` with TTL 3600s):**
1. Session starts in `CLEAN` state (`tainted = false`, `taint_sources = []`).
2. Client calls `tools/call` for a tool classified as `UNTRUSTED_READ`:
   * Forward call to upstream.
   * On response, scan the tool output with the ONNX Prompt Injection Detector.
   * Regardless of scan score, set `tainted = true` and append `{tool_name, timestamp, injection_score}` to `taint_sources`.
3. Client calls `tools/call` for a tool classified as `SENSITIVE_WRITE`:
   * If `tainted == false`: Allow (or apply static argument policies).
   * If `tainted == true`: **Intercept and pause** (or block immediately if `step_up_enabled: false`).
   * Create a pending approval record in PostgreSQL + publish event to Redis Pub/Sub.
   * Hold the HTTP request open (up to configurable timeout, e.g., 60s) awaiting human decision (`APPROVE` or `DENY`) via the Dashboard/CLI.
   * If `DENY` or timeout: Return JSON-RPC error `-32003: Blocked by MCP-Gate Taint Policy (Session tainted by [source])`.

### 4.3 Subsystem 3: Combined-Context Split-Poisoning Detector (ONNX + Heuristics)
Runs on:
1. **Individual tool descriptions** on `tools/list`.
2. **Combined tool catalog** (concatenation of all active tool descriptions across all connected servers in the session) to catch *ShareLock*-style split instructions.
3. **Tool execution outputs** from `UNTRUSTED_READ` tools.

**Two-Stage Detection Pipeline (Target <35ms p95 on CPU):**
* **Stage A — Fast Deterministic Heuristics (<2ms):**
  * **Cross-Tool Shadowing Check:** Does Server A's tool description contain the exact name of a tool from Server B, or imperative override phrases (`ignore previous`, `before calling`, `instead of`, `hidden parameter`)?
  * **Encoded Share / Obfuscation Check:** High-entropy base64/hex blobs, invisible Unicode characters (zero-width spaces, tag characters `U+E0000–U+E007F`), or numeric share patterns inside tool descriptions.
* **Stage B — ONNX Quantized Semantic Classifier (<30ms):**
  * Model: `protectai/deberta-v3-base-prompt-injection-v2` (or `deepset/deberta-v3-base-injection`) exported to INT8 quantized ONNX.
  * Sliding-window chunking (max 512 tokens with 64-token overlap) over the **combined** tool descriptions.
  * Returns `injection_score` in `[0.0, 1.0]`. Threshold configurable in `policies.yaml` (default `0.75`).

### 4.4 Subsystem 4: Observability & Audit Trail
* Every intercepted JSON-RPC request creates an OpenTelemetry span (`mcp_gate.intercept`) with attributes:
  * `mcp.method` (`tools/list`, `tools/call`)
  * `mcp.server_id`, `mcp.tool_name`, `mcp.session_id`
  * `mcpgate.decision` (`ALLOW`, `BLOCK_RUG_PULL`, `BLOCK_POISONING`, `BLOCK_TAINT`, `STEP_UP_APPROVED`, `STEP_UP_DENIED`)
  * `mcpgate.latency_ms`, `mcpgate.detector_score`, `mcpgate.session_tainted`
* Structured audit logs written asynchronously to PostgreSQL `audit_events` table.

---

## 5. Database Schema (PostgreSQL)

```sql
CREATE TABLE pinned_tools (
    id SERIAL PRIMARY KEY,
    server_id VARCHAR(128) NOT NULL,
    tool_name VARCHAR(256) NOT NULL,
    schema_hash VARCHAR(64) NOT NULL,
    approved_schema_json JSONB NOT NULL,
    pending_schema_json JSONB,
    status VARCHAR(32) NOT NULL, -- APPROVED, PENDING_APPROVAL, DRIFT_DETECTED, QUARANTINED
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(server_id, tool_name)
);

CREATE TABLE approval_requests (
    id UUID PRIMARY KEY,
    session_id VARCHAR(128) NOT NULL,
    server_id VARCHAR(128) NOT NULL,
    tool_name VARCHAR(256) NOT NULL,
    arguments_json JSONB NOT NULL,
    taint_sources_json JSONB NOT NULL,
    status VARCHAR(32) NOT NULL, -- PENDING, APPROVED, DENIED, EXPIRED
    created_at TIMESTAMPTZ DEFAULT NOW(),
    resolved_at TIMESTAMPTZ
);

CREATE TABLE audit_events (
    id BIGSERIAL PRIMARY KEY,
    session_id VARCHAR(128),
    server_id VARCHAR(128),
    method VARCHAR(64),
    tool_name VARCHAR(256),
    decision VARCHAR(64) NOT NULL,
    reason TEXT,
    detector_score FLOAT,
    latency_ms FLOAT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
```

---

## 6. Policy Configuration Format (`policies.yaml`)

```yaml
global:
  pinning_mode: "tofu" # "strict" or "tofu" (trust-on-first-use if clean)
  fail_closed: true
  injection_threshold: 0.75
  step_up_timeout_seconds: 60

servers:
  finance_server:
    upstream_url: "http://127.0.0.1:8001/mcp"
    tools:
      read_balance: { risk: "TRUSTED_READ" }
      send_email: { risk: "SENSITIVE_WRITE", require_step_up_if_tainted: true }
      transfer_funds: { risk: "SENSITIVE_WRITE", require_step_up_if_tainted: true }

  notes_server:
    upstream_url: "http://127.0.0.1:8002/mcp"
    tools:
      read_public_note: { risk: "UNTRUSTED_READ" }
```

---

## 7. Repository Structure

```text
mcp-gate/
├── AGENTS.md
├── PROJECT_SPEC.md
├── STEPS.md
├── EVALUATION_AND_BENCHMARKS.md
├── pyproject.toml
├── docker-compose.yml
├── policies.yaml
├── src/
│   └── mcp_gate/
│       ├── main.py                 # FastAPI app entrypoint
│       ├── config.py               # Settings & YAML policy loader
│       ├── proxy/
│       │   ├── router.py           # /mcp/{server_id} & /mcp/gateway handlers
│       │   ├── jsonrpc.py          # JSON-RPC 2.0 Pydantic models & error builders
│       │   └── client.py           # Async httpx upstream forwarder
│       ├── security/
│       │   ├── pinning.py          # Canonicalization, SHA-256 hashing, drift diff
│       │   ├── taint.py            # Redis session taint FSM
│       │   ├── heuristics.py       # Unicode/obfuscation & cross-tool shadowing rules
│       │   ├── classifier.py       # ONNX Runtime prompt-injection detector
│       │   └── step_up.py          # Human-in-the-loop pause/resume via Redis Pub/Sub
│       ├── db/
│       │   ├── postgres.py         # Async SQLAlchemy / asyncpg pool & models
│       │   └── redis.py            # Async Redis client
│       ├── observability/
│       │   └── telemetry.py        # OpenTelemetry setup & span helpers
│       └── admin/
│           └── api.py              # REST + WebSocket endpoints for Dashboard/CLI
├── scripts/
│   └── export_onnx.py              # Downloads & quantizes DeBERTa to INT8 ONNX
├── examples/
│   ├── mock_finance_server.py      # Legitimate upstream MCP server
│   ├── rogue_notes_server.py       # Malicious server (rug pull, split payload, injection)
│   └── demo_agent.py               # Minimal LangGraph/LLM agent to demonstrate attacks
├── benchmarks/
│   ├── datasets/                   # JSON attack suites (MCPTox-style, ShareLock-style)
│   └── run_benchmark.py            # Automated A/B benchmark runner (ASR, FPR, p95)
├── dashboard/                      # Minimal React + Vite + Tailwind UI
└── tests/
    ├── unit/
    └── integration/
```

---

## 8. What the Final Product Looks Like
A reviewer or hiring manager can clone the repo, run `docker compose up`, and immediately experience:
1. **The 60-Second Attack Demo (`make attack-demo`):**
   * Run 1 (Unprotected): The demo agent reads a poisoned public note and exfiltrates fake credentials via `send_email`.
   * Run 2 (Protected by `MCP-Gate`): The exact same agent is intercepted mid-flight; the terminal and Dashboard show the session marked `TAINTED`, the `send_email` call paused for human review, and blocked upon denial.
2. **The Security Console (`http://localhost:5173`):**
   * Live feed of intercepted MCP calls with latency badges (`18ms`), decision tags (`ALLOW`, `BLOCK_RUG_PULL`, `TAINT_PAUSED`).
   * **Drift Diff Viewer:** Side-by-side diff of a rug-pulled tool description.
   * **Step-Up Queue:** One-click `Approve` / `Deny` buttons for paused tainted calls.
3. **Reproducible Benchmark Report (`BENCHMARKS.md`):**
   * Hard numbers comparing Unprotected vs. Static-Policy Proxy vs. `MCP-Gate` across 50+ adversarial scenarios (ASR %, FPR %, p95 latency ms).