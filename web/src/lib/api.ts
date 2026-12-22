import type {
  AuditChainStatus,
  AuditLogItem,
  DashboardMetrics,
  EmailDetail,
  EmailListResponse,
} from "./types";

const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
    cache: "no-store",
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`API ${res.status}: ${text || res.statusText}`);
  }
  return res.json() as Promise<T>;
}

export function fetchMetrics(): Promise<DashboardMetrics> {
  return request<DashboardMetrics>("/api/dashboard/metrics");
}

export function fetchEmails(params: {
  search?: string;
  status?: string;
  category?: string;
  priority?: string;
  sender_type?: string;
  needs_review?: boolean;
  limit?: number;
  offset?: number;
}): Promise<EmailListResponse> {
  const qs = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== "" && v !== null) qs.set(k, String(v));
  });
  return request<EmailListResponse>(`/api/emails?${qs.toString()}`);
}

export function fetchEmailDetail(id: string): Promise<EmailDetail> {
  return request<EmailDetail>(`/api/emails/${id}`);
}

export function seedEmails(reset = false): Promise<Record<string, unknown>> {
  return request<Record<string, unknown>>("/api/seed", {
    method: "POST",
    body: JSON.stringify({ reset, limit: 360 }),
  });
}

export function submitReview(
  emailId: string,
  payload: {
    reviewer_id: string;
    decision: "approved" | "overridden" | "escalated" | "dismissed";
    final_sender_type: string;
    final_category: string;
    final_priority: string;
    final_action: string;
    final_queue: string;
    reason_note: string;
  }
): Promise<EmailDetail> {
  return request<EmailDetail>(`/api/emails/${emailId}/review`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function fetchAuditLogs(params?: {
  event_type?: string;
  limit?: number;
}): Promise<{ count: number; items: AuditLogItem[] }> {
  const qs = new URLSearchParams();
  if (params?.event_type) qs.set("event_type", params.event_type);
  if (params?.limit) qs.set("limit", String(params.limit));
  return request(`/api/audit?${qs.toString()}`);
}

export function verifyAuditChain(): Promise<AuditChainStatus> {
  return request<AuditChainStatus>("/api/audit/verify");
}

export function ingestEmail(
  payload: Record<string, unknown>
): Promise<Record<string, unknown>> {
  return request<Record<string, unknown>>("/api/emails/ingest", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function fetchModelMetrics(): Promise<Record<string, unknown>> {
  return request<Record<string, unknown>>("/api/models/metrics");
}
