export interface AuditEvent {
  id: number;
  session_id: string | null;
  server_id: string | null;
  method: string | null;
  tool_name: string | null;
  decision: string;
  reason: string | null;
  detector_score: number | null;
  latency_ms: number | null;
  created_at: string;
}

export interface PinnedTool {
  id: number;
  server_id: string;
  tool_name: string;
  schema_hash: string;
  approved_schema_json: Record<string, unknown>;
  pending_schema_json: Record<string, unknown> | null;
  status: "APPROVED" | "PENDING_APPROVAL" | "DRIFT_DETECTED" | "QUARANTINED";
  diff: string | null;
  created_at: string;
  updated_at: string;
}

export interface ApprovalRequest {
  id: string;
  session_id: string;
  server_id: string;
  tool_name: string;
  arguments_json: Record<string, unknown>;
  taint_sources_json: Array<{
    tool_name: string;
    server_id?: string;
    timestamp?: string;
    injection_score?: number | null;
  }>;
  status: "PENDING" | "APPROVED" | "DENIED" | "EXPIRED";
  created_at: string;
  resolved_at: string | null;
}

const API_BASE =
  (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "http://127.0.0.1:8000";
const ADMIN_TOKEN = import.meta.env.VITE_ADMIN_TOKEN as string | undefined;

async function fetchJson<T>(path: string, init?: RequestInit): Promise<T> {
  const authHeaders: Record<string, string> = ADMIN_TOKEN
    ? { Authorization: `Bearer ${ADMIN_TOKEN}` }
    : {};
  const resp = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...authHeaders },
    ...init,
  });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}: ${await resp.text()}`);
  }
  return (await resp.json()) as T;
}

export const api = {
  health: () => fetchJson<{ status: string }>("/health"),
  listAudit: (limit = 100) => fetchJson<AuditEvent[]>(`/admin/audit?limit=${limit}`),
  listTools: () => fetchJson<PinnedTool[]>("/admin/tools"),
  approveTool: (toolId: number) =>
    fetchJson<PinnedTool>(`/admin/tools/${toolId}/approve`, { method: "POST" }),
  listPendingApprovals: () => fetchJson<ApprovalRequest[]>("/admin/approvals/pending"),
  resolveApproval: (approvalId: string, decision: "APPROVE" | "DENY") =>
    fetchJson<ApprovalRequest>(`/admin/approvals/${approvalId}/resolve`, {
      method: "POST",
      body: JSON.stringify({ decision }),
    }),
};
