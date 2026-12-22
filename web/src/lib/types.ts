export type SenderType = "customer" | "employee" | "vendor";
export type EmailCategory =
  | "orders"
  | "delivery"
  | "refunds"
  | "payments"
  | "account_access"
  | "complaints"
  | "product_issues";
export type PriorityLevel = "critical" | "high" | "medium" | "low";

export interface AuditChainStatus {
  valid: boolean;
  checked_count: number;
  broken_at_id: number | null;
  reason?: string | null;
}

export interface DashboardMetrics {
  total_emails: number;
  unique_threads: number;
  pending_review: number;
  auto_routed: number;
  auto_routed_pct: number;
  reviewed: number;
  duplicates_caught: number;
  flood_flagged: number;
  emails_with_pii: number;
  pii_entities_masked: number;
  pii_entity_breakdown: Record<string, number>;
  flagged_attachments: number;
  high_risk_emails: number;
  latency_budget_ms: number;
  latency_p50_ms: number;
  latency_p95_ms: number;
  latency_max_ms: number;
  all_within_budget: boolean;
  confidence_threshold: number;
  status_counts: Record<string, number>;
  sender_type_counts: Record<string, number>;
  category_counts: Record<string, number>;
  priority_counts: Record<string, number>;
  confidence_histogram: Record<string, number>;
  audit_chain: AuditChainStatus;
  storage_mode: string;
}

export interface EmailListItem {
  id: string;
  message_id: string;
  thread_id: string;
  thread_key: string;
  thread_count: number;
  sender_email_masked: string;
  sender_domain: string;
  subject_redacted: string;
  short_summary: string | null;
  status: string;
  has_pii: boolean;
  pii_summary: Record<string, number>;
  has_attachments: boolean;
  auth_status: string;
  abuse_risk_score: number;
  is_duplicate: boolean;
  is_flood_suspected: boolean;
  received_at: string;
  total_processing_ms: number | null;
  sender_type: SenderType | null;
  category: EmailCategory | null;
  department?: string | null;
  priority: PriorityLevel | null;
  priority_score_100?: number | null;
  overall_confidence: number | null;
  requires_human_review: boolean;
  recommended_queue: string | null;
  recommended_action: string | null;
  workflow_status: string | null;
}

export interface EmailListResponse {
  total: number;
  limit: number;
  offset: number;
  items: EmailListItem[];
}

export interface AuditLogItem {
  id: number;
  event_id: string;
  event_type: string;
  actor_type: string;
  actor_id: string;
  email_id?: string | null;
  thread_id?: string | null;
  payload: Record<string, unknown>;
  prev_hash: string;
  event_hash: string;
  created_at: string;
}

export interface EmailDetail {
  id: string;
  receipt_id: string | null;
  message_id: string;
  content_hash: string;
  raw_sha256: string | null;
  source_channel: string;
  sender_email_masked: string;
  sender_name_masked: string | null;
  sender_domain: string;
  recipient_email: string;
  subject_normalized: string;
  subject_redacted: string;
  body_redacted: string;
  quoted_history_redacted: string;
  short_summary: string | null;
  extracted_entities: Record<string, string[]>;
  pii_summary: Record<string, number>;
  has_pii: boolean;
  has_html: boolean;
  quoted_lines_removed: number;
  has_attachments: boolean;
  auth_status: string;
  abuse_risk_score: number;
  risk_flags: string[];
  quarantine_recommended: boolean;
  is_duplicate: boolean;
  duplicate_reason: string | null;
  duplicate_of_email_id: string | null;
  is_flood_suspected: boolean;
  received_at: string;
  ingested_at: string;
  status: string;
  latency_breakdown_ms: Record<string, number>;
  total_processing_ms: number | null;
  thread: {
    id: string;
    thread_key: string;
    subject_normalized: string;
    message_count: number;
    participants: string[];
    messages: {
      id: string;
      message_id: string;
      sender_email_masked: string;
      subject_redacted: string;
      short_summary: string | null;
      status: string;
      received_at: string;
      is_duplicate: number;
    }[];
  };
  attachments: {
    id: string;
    filename: string;
    extension: string;
    mime_type: string;
    size_bytes: number;
    sha256: string;
    scan_status: string;
    scan_notes: string | null;
    extracted_preview_redacted: string | null;
  }[];
  predictions: {
    id: string;
    model_version: string;
    sender_type: SenderType;
    sender_type_confidence: number;
    category: EmailCategory;
    category_confidence: number;
    priority: PriorityLevel;
    priority_confidence: number;
    overall_confidence: number;
    requires_human_review: boolean;
    review_reasons: string[];
    recommended_action: string;
    recommended_queue: string;
    probabilities: Record<string, Record<string, number>>;
    explanation: {
      summary: string;
      reasons?: string[];
      top_terms: { term: string; weight: number; target: string }[];
      triggered_rules: string[];
      context_signals: string[];
      priority_score_100?: number;
      department?: string;
      department_reason?: string;
      department_scores?: Record<string, number>;
      urgency_criteria?: { label: string; pts: number; detail: string }[];
      multi_intents?: string[];
      extracted_key_facts?: string[];
      grounded?: boolean;
      citations?: { field: string; value: string; quote: string; source_span: [number, number] }[];
    };
    created_at: string;
  }[];
  workflow_runs: {
    id: string;
    target_queue: string;
    action_type: string;
    execution_mode: string;
    status: string;
    payload: Record<string, unknown>;
    executed_by: string | null;
    executed_at: string | null;
    created_at: string;
  }[];
  review_decisions: {
    id: string;
    reviewer_id: string;
    decision: string;
    final_sender_type: string;
    final_category: string;
    final_priority: string;
    final_action: string;
    final_queue: string;
    reason_note: string;
    decided_at: string;
  }[];
  audit_logs: AuditLogItem[];
}
