# AGENTS.md — Operating Manual for `MCP-Gate`

This file is the authoritative rulebook for any coding agent (`agy`) working in this repository. Read this before planning, editing, or running commands.

## 1. Project Identity
**MCP-Gate** is a zero-trust, language-agnostic reverse proxy for the Model Context Protocol (MCP). It sits at the network/protocol boundary between MCP clients (LangGraph, Claude Desktop, Cursor, custom clients) and upstream MCP servers to enforce:
1. **Cryptographic Tool-Schema Pinning** (fail-closed defense against post-approval rug pulls).
2. **Stateful Session Taint Tracking** (breaks the "lethal trifecta" of untrusted read -> sensitive write exfiltration).
3. **Combined-Context Split-Poisoning Detection** (detects indirect prompt injection and multi-tool *ShareLock*-style split instructions using a fast local ONNX classifier + cross-tool heuristics).
4. **Human-in-the-Loop Step-Up Approval & OpenTelemetry Auditability**.

## 2. Progressive Disclosure (Where Context Lives)
Do not guess requirements. Read the relevant document before starting a phase:
* `PROJECT_SPEC.md` — Full architecture, threat model, database schemas, JSON-RPC interception rules, and final product definition.
* `STEPS.md` — Phased execution roadmap, exact file targets, and per-step acceptance criteria.
* `EVALUATION_AND_BENCHMARKS.md` — Attack scenarios, red-team harness design, and required quantitative metrics.

## 3. Hard Architectural Invariants (NEVER VIOLATE)
1. **Fail-Closed by Default:** If a tool schema hash mismatches, if Redis/Postgres is unreachable during a policy check, or if a security detector throws an unhandled exception, **block the JSON-RPC call** and return a structured JSON-RPC error (`-32001` to `-32009`). Never fail open.
2. **Protocol Transparency:** For benign, approved traffic, `MCP-Gate` must be invisible to both the MCP client and upstream server. Preserve `Mcp-Session-Id`, `Accept`, `Content-Type`, and JSON-RPC `id` fields verbatim.
3. **Zero-Code Client Integration:** Never require modifying the MCP client's prompt or agent framework code to enforce security. All enforcement happens at the proxy boundary.
4. **Latency Budget:** Total proxy inspection overhead (pinning + taint check + ONNX inference) MUST stay under **50ms p95** (target: **<35ms p95**). Never block the FastAPI async event loop with synchronous CPU-bound ML inference—run ONNX inference in a bounded thread pool (`asyncio.to_thread` or dedicated `ThreadPoolExecutor`).
5. **No Secret Leakage:** Never log raw API keys, bearer tokens, or full sensitive tool arguments in plaintext stdout logs or unredacted OTel spans.

## 4. What You SHOULD Do
* **Work in Vertical Slices:** Follow `STEPS.md` strictly in order. Do not start Phase $N+1$ until Phase $N$'s verification commands pass.
* **Read Before Write:** Always inspect existing modules, schemas, and tests before modifying files.
* **Strict Typing & Validation:** Use Python 3.11+ type hints everywhere. Validate all JSON-RPC envelopes, YAML policies, and API payloads with Pydantic v2.
* **Async Everywhere:** Use `httpx.AsyncClient`, `asyncpg` / `SQLAlchemy[asyncio]`, and `redis.asyncio`.
* **Write Tests Alongside Code:** Every security rule (rug pull, taint transition, split-payload detection) must have both a unit test and an end-to-end proxy integration test.
* **Canonical JSON Serialization:** When hashing tool schemas, always serialize using RFC 8785-style canonical JSON (`json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`).

## 5. What You SHOULD NOT Do (Explicit Non-Goals & Anti-Patterns)
* **DO NOT** build OAuth 2.1 / OIDC enterprise identity providers in the MVP. Keep auth scoped to simple local API keys / admin tokens until Phase 7+.
* **DO NOT** train or fine-tune a custom LLM from scratch. Use a pre-trained prompt-injection classifier exported to ONNX Runtime (e.g., `protectai/deberta-v3-base-prompt-injection-v2` or quantized equivalent).
* **DO NOT** use an external LLM API (OpenAI/Gemini/Anthropic) inside the hot proxy path for detection—this destroys the <35ms latency budget and introduces cost/availability failure modes.
* **DO NOT** implement `stdio` transport wrapping until Streamable HTTP (`/mcp`) is 100% working, tested, and benchmarked.
* **DO NOT** swallow exceptions with bare `except Exception: pass`. Log structured JSON errors and fail closed.
* **DO NOT** hardcode tool names (e.g., `if tool == "send_email"`) in proxy logic. All tool risk classifications must come from `policies.yaml`.

## 6. Tech Stack & Conventions
* **Language & Package Manager:** Python 3.11+, managed with `uv`.
* **Web / Proxy:** FastAPI, Uvicorn, `httpx`, official `mcp` Python SDK.
* **State & Persistence:** PostgreSQL (schema registry, approval audit log), Redis (session taint state, step-up approval pub/sub).
* **ML Inference:** `onnxruntime`, `transformers` (tokenizer only at runtime), `optimum` (for export/quantization script).
* **Observability:** OpenTelemetry (`opentelemetry-api`, `opentelemetry-sdk`, `opentelemetry-exporter-otlp`).
* **Frontend (Phase 6):** React + TypeScript + Vite + Tailwind CSS (minimal, clean security console).
* **Formatting & Linting:** `ruff check .` and `ruff format --check .` must pass before completing any phase.

## 7. Verification Gate (Run Before Declaring Any Task Done)
Before reporting a task or phase complete, you must execute and pass:
1. `uv run ruff check .`
2. `uv run pytest tests/unit`
3. `uv run pytest tests/integration` (when Postgres/Redis/mock servers are running)
4. Verify no stray debug prints, hardcoded credentials, or broken imports remain.