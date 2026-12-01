import { useCallback, useEffect, useState } from "react";
import { api, type ApprovalRequest, type AuditEvent, type PinnedTool } from "./api";

type Tab = "audit" | "tools" | "approvals";

function decisionBadgeClass(decision: string): string {
  if (decision === "ALLOW" || decision === "STEP_UP_APPROVED" || decision === "ADMIN_APPROVED") {
    return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
  }
  if (decision.includes("RUG_PULL") || decision.includes("POISONING")) {
    return "bg-rose-500/15 text-rose-300 border-rose-500/30";
  }
  if (decision.includes("TAINT") || decision.includes("DENIED") || decision.includes("BLOCK")) {
    return "bg-amber-500/15 text-amber-300 border-amber-500/30";
  }
  return "bg-slate-700/40 text-slate-300 border-slate-600";
}

function statusBadgeClass(status: PinnedTool["status"]): string {
  switch (status) {
    case "APPROVED":
      return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
    case "DRIFT_DETECTED":
      return "bg-rose-500/15 text-rose-300 border-rose-500/30";
    case "QUARANTINED":
      return "bg-orange-500/15 text-orange-300 border-orange-500/30";
    case "PENDING_APPROVAL":
      return "bg-amber-500/15 text-amber-300 border-amber-500/30";
  }
}

function DiffBlock({ diff }: { diff: string }) {
  return (
    <pre className="mt-3 overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs leading-relaxed">
      {diff.split("\n").map((line, idx) => {
        let color = "text-slate-400";
        if (line.startsWith("+") && !line.startsWith("+++")) color = "text-emerald-400";
        else if (line.startsWith("-") && !line.startsWith("---")) color = "text-rose-400";
        else if (line.startsWith("@@")) color = "text-sky-400";
        return (
          <div key={idx} className={color}>
            {line}
          </div>
        );
      })}
    </pre>
  );
}

export default function App() {
  const [tab, setTab] = useState<Tab>("audit");
  const [connected, setConnected] = useState<boolean>(false);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [tools, setTools] = useState<PinnedTool[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | number | null>(null);

  const refresh = useCallback(async () => {
    try {
      await api.health();
      const [auditData, toolsData, approvalsData] = await Promise.all([
        api.listAudit(100),
        api.listTools(),
        api.listPendingApprovals(),
      ]);
      setConnected(true);
      setAuditEvents(auditData);
      setTools(toolsData);
      setApprovals(approvalsData);
      setError(null);
    } catch (err) {
      setConnected(false);
      setError(err instanceof Error ? err.message : "Failed to reach MCP-Gate API");
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => {
      void refresh();
    }, 5000);

    const apiBase =
      (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "http://127.0.0.1:8000";
    const token = import.meta.env.VITE_ADMIN_TOKEN as string | undefined;
    const wsBase = apiBase.replace(/^http/, "ws");
    const wsUrl = token
      ? `${wsBase}/admin/ws?token=${encodeURIComponent(token)}`
      : `${wsBase}/admin/ws`;

    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(wsUrl);
      ws.onmessage = (event) => {
        try {
          const parsed = JSON.parse(String(event.data)) as { type?: string };
          if (parsed.type !== "heartbeat") {
            void refresh();
          }
        } catch {
          void refresh();
        }
      };
    } catch {
      // Fallback polling remains active
    }

    return () => {
      window.clearInterval(timer);
      ws?.close();
    };
  }, [refresh]);

  const handleApproveTool = async (toolId: number) => {
    setBusyId(toolId);
    try {
      await api.approveTool(toolId);
      await refresh();
    } finally {
      setBusyId(null);
    }
  };

  const handleResolveApproval = async (approvalId: string, decision: "APPROVE" | "DENY") => {
    setBusyId(approvalId);
    try {
      await api.resolveApproval(approvalId, decision);
      await refresh();
    } finally {
      setBusyId(null);
    }
  };

  const driftedCount = tools.filter((t) => t.status !== "APPROVED").length;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/70 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-sky-500/20 font-mono text-sm font-bold text-sky-300 ring-1 ring-sky-500/40">
              MG
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight">MCP-Gate Security Console</h1>
              <p className="text-xs text-slate-400">
                Zero-Trust Protocol-Layer Reverse Proxy for Model Context Protocol
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <span
              className={`h-2.5 w-2.5 rounded-full ${connected ? "bg-emerald-400" : "bg-rose-500"}`}
            />
            <span className="text-slate-300">{connected ? "Proxy Online" : "Disconnected"}</span>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-6 py-6">
        {error && (
          <div className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
            {error}
          </div>
        )}

        <section className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="text-xs uppercase tracking-wider text-slate-400">Audit Events</div>
            <div className="mt-1 text-2xl font-semibold">{auditEvents.length}</div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="text-xs uppercase tracking-wider text-slate-400">
              Drifted / Quarantined Tools
            </div>
            <div className="mt-1 text-2xl font-semibold text-rose-400">{driftedCount}</div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="text-xs uppercase tracking-wider text-slate-400">
              Pending Step-Up Approvals
            </div>
            <div className="mt-1 text-2xl font-semibold text-amber-400">{approvals.length}</div>
          </div>
        </section>

        <nav className="mb-5 flex gap-2 border-b border-slate-800 pb-3">
          {(
            [
              ["audit", `Live Audit Feed (${auditEvents.length})`],
              ["tools", `Pinned Tools & Drift Diff (${tools.length})`],
              ["approvals", `Step-Up Queue (${approvals.length})`],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              onClick={() => setTab(id)}
              className={`rounded-lg px-4 py-2 text-sm font-medium transition ${
                tab === id
                  ? "bg-sky-500/20 text-sky-300 ring-1 ring-sky-500/40"
                  : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
              }`}
            >
              {label}
            </button>
          ))}
        </nav>

        {tab === "audit" && (
          <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/50">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase text-slate-400">
                <tr>
                  <th className="px-4 py-3">Decision</th>
                  <th className="px-4 py-3">Server / Tool</th>
                  <th className="px-4 py-3">Method</th>
                  <th className="px-4 py-3">Score</th>
                  <th className="px-4 py-3">Latency</th>
                  <th className="px-4 py-3">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {auditEvents.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                      No audit events recorded yet. Run <code>make attack-demo</code> to see live
                      interceptions.
                    </td>
                  </tr>
                ) : (
                  auditEvents.map((ev) => (
                    <tr key={ev.id} className="hover:bg-slate-800/30">
                      <td className="px-4 py-3">
                        <span
                          className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-xs ${decisionBadgeClass(
                            ev.decision
                          )}`}
                        >
                          {ev.decision}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-200">
                        {ev.server_id ?? "—"}
                        {ev.tool_name ? ` / ${ev.tool_name}` : ""}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-400">
                        {ev.method ?? "—"}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-300">
                        {ev.detector_score != null ? ev.detector_score.toFixed(3) : "—"}
                      </td>
                      <td className="px-4 py-3">
                        {ev.latency_ms != null ? (
                          <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-sky-300">
                            {ev.latency_ms.toFixed(1)}ms
                          </span>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="max-w-md truncate px-4 py-3 text-xs text-slate-400">
                        {ev.reason ?? "—"}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}

        {tab === "tools" && (
          <div className="space-y-4">
            {tools.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-8 text-center text-sm text-slate-500">
                No tools pinned yet. Connect an MCP client through MCP-Gate to pin schemas.
              </div>
            ) : (
              tools.map((tool) => (
                <div
                  key={tool.id}
                  className="rounded-xl border border-slate-800 bg-slate-900/60 p-5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-3">
                      <span
                        className={`rounded-md border px-2 py-0.5 font-mono text-xs ${statusBadgeClass(
                          tool.status
                        )}`}
                      >
                        {tool.status}
                      </span>
                      <span className="font-mono text-sm font-semibold text-slate-100">
                        {tool.server_id} / {tool.tool_name}
                      </span>
                      <span className="font-mono text-xs text-slate-500">
                        sha256:{tool.schema_hash.slice(0, 12)}
                      </span>
                    </div>
                    {tool.status !== "APPROVED" && (
                      <button
                        disabled={busyId === tool.id}
                        onClick={() => void handleApproveTool(tool.id)}
                        className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
                      >
                        {busyId === tool.id ? "Approving..." : "Approve & Re-Pin"}
                      </button>
                    )}
                  </div>
                  {tool.diff && <DiffBlock diff={tool.diff} />}
                </div>
              ))
            )}
          </div>
        )}

        {tab === "approvals" && (
          <div className="space-y-4">
            {approvals.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-8 text-center text-sm text-slate-500">
                No pending step-up approval requests.
              </div>
            ) : (
              approvals.map((req) => (
                <div
                  key={req.id}
                  className="rounded-xl border border-amber-500/40 bg-slate-900/70 p-5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <div className="font-mono text-sm font-semibold text-amber-300">
                        TAINTED CALL: {req.server_id} / {req.tool_name}
                      </div>
                      <div className="mt-1 text-xs text-slate-400">
                        Session: <code className="text-slate-200">{req.session_id}</code> · Tainted
                        by:{" "}
                        {req.taint_sources_json.map((s) => s.tool_name).join(", ") || "unknown"}
                      </div>
                    </div>
                    <div className="flex gap-2">
                      <button
                        disabled={busyId === req.id}
                        onClick={() => void handleResolveApproval(req.id, "APPROVE")}
                        className="rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                      >
                        Approve
                      </button>
                      <button
                        disabled={busyId === req.id}
                        onClick={() => void handleResolveApproval(req.id, "DENY")}
                        className="rounded-lg bg-rose-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
                      >
                        Deny
                      </button>
                    </div>
                  </div>
                  <pre className="mt-3 overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-300">
                    {JSON.stringify(req.arguments_json, null, 2)}
                  </pre>
                </div>
              ))
            )}
          </div>
        )}
      </main>
    </div>
  );
}
