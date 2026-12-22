"use client";

import Link from "next/link";
import { useParams, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import {
  formatLabel,
  PriorityBadge,
  StatusBadge,
} from "@/components/Badges";
import { fetchEmailDetail, submitReview } from "@/lib/api";
import type { EmailDetail } from "@/lib/types";

const REVIEWERS = ["Alex Chen", "Priya Rao", "Sam Rivera", "Jordan Ellis"];
const CATEGORIES = [
  "orders",
  "delivery",
  "refunds",
  "payments",
  "account_access",
  "complaints",
  "product_issues",
];
const PRIORITIES = ["critical", "high", "medium", "low"];
const SENDERS = ["customer", "vendor", "employee"];
const QUEUES = [
  "order_ops",
  "logistics_support",
  "billing_refunds",
  "payments_desk",
  "security_access",
  "customer_advocacy",
  "quality_assurance",
  "vendor_procurement",
  "internal_ops",
  "escalation_desk",
  "security_quarantine",
  "triage_queue",
];

const ALL_DEPTS = [
  "Technical Support & Incidents",
  "Billing & Invoices",
  "Security & Compliance",
  "Sales & Procurement",
  "HR & Onboarding",
  "Legal & Contracts",
  "Account & Access Management",
  "Executive & Escalations",
];

const DEPT_BAR_COLORS = [
  "bg-gradient-to-r from-indigo-500 to-purple-500",
  "bg-pink-500",
  "bg-cyan-500",
  "bg-amber-500",
  "bg-emerald-500",
];

const URGENCY_DIST_COLORS: Record<string, string> = {
  critical: "bg-rose-500",
  high: "bg-orange-400",
  medium: "bg-amber-400",
  low: "bg-emerald-400",
};

const RING_COLORS: Record<string, string> = {
  critical: "#f43f5e",
  high: "#fb923c",
  medium: "#facc15",
  low: "#34d399",
};

const NOISE_KEYWORDS = new Set([
  "hi",
  "hey",
  "hello",
  "our",
  "this",
  "that",
  "the",
  "and",
  "for",
  "with",
  "from",
  "have",
  "are",
  "was",
  "your",
  "please",
  "team",
  "thanks",
]);

function HighlightedBody({ text }: { text: string }) {
  const tokenRe =
    /(\b(?:TKT|INC|HC|PO)-\d{4,8}\b|\$\s?\d{1,5}(?:,\d{3})*(?:\.\d{2})?|\[(?:CARD|AADHAAR|SSN|EMAIL|PHONE|ADDRESS)_\d+\])/g;
  const parts = text.split(tokenRe);
  return (
    <pre className="whitespace-pre-wrap font-sans text-sm leading-relaxed text-slate-200">
      {parts.map((part, idx) => {
        if (/^(?:TKT|INC|HC|PO)-\d{4,8}$/.test(part)) {
          return (
            <span
              key={idx}
              className="mx-0.5 inline-block rounded bg-blue-600/85 px-1.5 py-0.5 font-mono text-xs font-semibold text-white"
            >
              {part}
            </span>
          );
        }
        if (/^\$\s?\d/.test(part)) {
          return (
            <span
              key={idx}
              className="mx-0.5 inline-block rounded bg-emerald-600/85 px-1.5 py-0.5 font-mono text-xs font-semibold text-white"
            >
              {part}
            </span>
          );
        }
        if (/^\[(?:CARD|AADHAAR|SSN|EMAIL|PHONE|ADDRESS)_\d+\]$/.test(part)) {
          return (
            <span
              key={idx}
              className="mx-0.5 inline-block rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-xs font-medium text-emerald-300"
            >
              {part}
            </span>
          );
        }
        return <span key={idx}>{part}</span>;
      })}
    </pre>
  );
}

function UrgencyRing({ score, priority }: { score: number; priority: string }) {
  const clamped = Math.max(0, Math.min(100, score));
  const strokeColor = RING_COLORS[priority] || "#818cf8";
  const r = 34;
  const circ = 2 * Math.PI * r;
  const offset = circ - (clamped / 100) * circ;
  return (
    <div className="relative flex h-20 w-20 shrink-0 items-center justify-center">
      <svg className="h-20 w-20 -rotate-90" viewBox="0 0 80 80">
        <circle cx="40" cy="40" r={r} fill="none" stroke="#1e2d4f" strokeWidth="6" />
        <circle
          cx="40"
          cy="40"
          r={r}
          fill="none"
          stroke={strokeColor}
          strokeWidth="6"
          strokeDasharray={circ}
          strokeDashoffset={offset}
          strokeLinecap="round"
        />
      </svg>
      <span className="absolute text-xl font-bold tabular-nums text-white">
        {clamped}%
      </span>
    </div>
  );
}

export function EmailIntelligenceView({
  pageTitle = "Single-Email Intelligence Review",
}: {
  pageTitle?: string;
}) {
  const params = useParams<{ id: string }>();
  const searchParams = useSearchParams();
  const emailId = params.id;
  const isDuplicateRedirect = searchParams.get("duplicate") === "1";

  const [detail, setDetail] = useState<EmailDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const [reviewerId, setReviewerId] = useState(REVIEWERS[0]);
  const [finalSender, setFinalSender] = useState("customer");
  const [finalCategory, setFinalCategory] = useState("orders");
  const [finalPriority, setFinalPriority] = useState("medium");
  const [finalQueue, setFinalQueue] = useState("order_ops");
  const [finalAction, setFinalAction] = useState("route_to_order_ops");
  const [reasonNote, setReasonNote] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchEmailDetail(emailId);
      setDetail(data);
      const pred = data.predictions[0];
      if (pred) {
        setFinalSender(pred.sender_type);
        setFinalCategory(pred.category);
        setFinalPriority(pred.priority);
        setFinalQueue(pred.recommended_queue);
        setFinalAction(pred.recommended_action);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load email.");
    } finally {
      setLoading(false);
    }
  }, [emailId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleDecision(decision: "approved" | "overridden" | "escalated" | "dismissed") {
    if (reasonNote.trim().length < 3) {
      setError("Please add a brief reason note (at least 3 characters) for the immutable audit log.");
      return;
    }
    setSaving(true);
    setError(null);
    setSavedMsg(null);
    try {
      const updated = await submitReview(emailId, {
        reviewer_id: reviewerId,
        decision,
        final_sender_type: finalSender,
        final_category: finalCategory,
        final_priority: finalPriority,
        final_queue: finalQueue,
        final_action: finalAction,
        reason_note: reasonNote.trim(),
      });
      setDetail(updated);
      setReasonNote("");
      setSavedMsg(`Recorded human decision "${decision}" and appended to immutable audit log.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Review submission failed.");
    } finally {
      setSaving(false);
    }
  }

  if (loading) {
    return <p className="py-16 text-center text-sm text-slate-400">Loading intelligence result…</p>;
  }
  if (!detail) {
    return (
      <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-6 text-sm text-rose-200">
        {error || "Email not found."}{" "}
        <Link href="/" className="underline">
          Back to Dashboard
        </Link>
      </div>
    );
  }

  const pred = detail.predictions[0];
  const wf = detail.workflow_runs[0];
  const deptName =
    pred?.explanation.department || formatLabel(pred?.category) || "General Support";
  const deptScoresRaw = pred?.explanation.department_scores || {};
  const deptBars = ALL_DEPTS.map(
    (name) => [name, Number(deptScoresRaw[name] ?? 0)] as [string, number]
  ).sort((a, b) => b[1] - a[1]);

  const urgencyScore = pred?.explanation.priority_score_100 ?? 0;
  const urgencyProbs = pred?.probabilities.priority || {};
  const urgencyDist = (["critical", "high", "medium", "low"] as const).map(
    (lvl) => [lvl, Math.round(Number(urgencyProbs[lvl] ?? 0) * 100)] as [string, number]
  );
  const urgencyCriteria = pred?.explanation.urgency_criteria || [];
  const piiEntries = Object.entries(detail.pii_summary);

  const matchedKeywords = Array.from(
    new Set(
      (pred?.explanation.top_terms || [])
        .map((t) => t.term.trim())
        .filter((term) => {
          const low = term.toLowerCase();
          if (NOISE_KEYWORDS.has(low)) return false;
          if (/^\d{1,2}$/.test(low)) return false;
          if (low.startsWith("domain_")) return false;
          return low.length >= 3;
        })
    )
  ).slice(0, 8);

  const slaMin =
    typeof (wf?.payload?.sla as Record<string, unknown> | undefined)?.first_response_min ===
    "number"
      ? Number((wf?.payload?.sla as Record<string, unknown>).first_response_min)
      : null;

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            {pageTitle}
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Extracted entities, priority percentage, urgency distribution &amp;
            department belonging chart
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link
            href="/ingest"
            className="rounded-lg border border-slate-700 bg-[#101c38] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            + Send Another Email
          </Link>
          <Link
            href="/"
            className="rounded-lg border border-slate-700 bg-[#101c38] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            Back to Dashboard
          </Link>
        </div>
      </div>

      {isDuplicateRedirect && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
          <strong>Duplicate email detected:</strong> Showing the original analyzed
          email record so no duplicate ticket is created.
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-sm text-rose-200">
          {error}
        </div>
      )}
      {savedMsg && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-sm text-emerald-200">
          {savedMsg}
        </div>
      )}

      {/* Exact 2-Column Layout matching uploaded screenshot */}
      <div className="grid gap-5 lg:grid-cols-12">
        {/* LEFT COLUMN */}
        <div className="space-y-5 lg:col-span-7">
          <section className="rounded-2xl border border-slate-700/70 bg-[#0f1d3a]/95 p-5 shadow-xl">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Original Email ({detail.message_id})
              </p>
              <span className="rounded-full border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-indigo-300">
                THREAD: {detail.thread.thread_key}
              </span>
            </div>

            <h2 className="mt-2 text-lg font-bold text-white">
              {detail.subject_redacted}
            </h2>

            <div className="mt-3 grid gap-x-6 gap-y-1 text-xs text-slate-300 sm:grid-cols-2">
              <p>
                <span className="text-slate-400">From:</span>{" "}
                <strong className="text-white">
                  {detail.sender_name_masked || detail.sender_email_masked}
                </strong>
              </p>
              <p>
                <span className="text-slate-400">Domain:</span>{" "}
                <strong className="text-white">{detail.sender_domain}</strong>
              </p>
              <p>
                <span className="text-slate-400">Email:</span>{" "}
                <span className="text-slate-200">{detail.sender_email_masked}</span>
              </p>
              <p>
                <span className="text-slate-400">Received:</span>{" "}
                <span className="text-slate-200">
                  {new Date(detail.received_at).toLocaleString()}
                </span>
              </p>
            </div>

            <div className="mt-4 rounded-xl border border-slate-700/60 bg-[#0a142a] p-4">
              <HighlightedBody text={detail.body_redacted} />
            </div>

            <div className="mt-3 flex flex-wrap items-center gap-1.5 text-[11px]">
              <StatusBadge status={detail.status} />
              <span
                className={`rounded-full px-2 py-0.5 font-medium ${
                  detail.auth_status === "pass"
                    ? "bg-emerald-500/15 text-emerald-300"
                    : detail.auth_status === "fail"
                    ? "bg-rose-500/20 text-rose-300"
                    : "bg-slate-700/60 text-slate-300"
                }`}
              >
                Auth: {detail.auth_status}
              </span>
              <span className="rounded-full bg-slate-700/60 px-2 py-0.5 font-medium text-slate-200">
                Abuse Risk: {Math.round(detail.abuse_risk_score * 100)}%
              </span>
              {detail.total_processing_ms !== null && (
                <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 font-semibold text-emerald-300">
                  {detail.total_processing_ms.toFixed(1)} ms
                </span>
              )}
              {piiEntries.map(([k, v]) => (
                <span
                  key={k}
                  className="rounded-full bg-emerald-500/15 px-2 py-0.5 font-medium text-emerald-300"
                >
                  {v} {k} masked
                </span>
              ))}
            </div>

            {detail.risk_flags.length > 0 && (
              <div className="mt-3 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
                <strong>Security / Risk Flags:</strong> {detail.risk_flags.join(", ")}
              </div>
            )}
          </section>

          <section className="rounded-2xl border border-slate-700/70 bg-[#0f1d3a]/95 p-5 shadow-xl">
            <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Extracted Entities &amp; Requested Actions
            </h3>
            {detail.short_summary && (
              <p className="mt-2 text-xs text-slate-300">
                <strong className="text-white">Summary:</strong> {detail.short_summary}
              </p>
            )}
            <div className="mt-3 flex flex-wrap gap-2 text-xs">
              {Object.entries(detail.extracted_entities || {}).map(([key, vals]) =>
                vals.map((v) => (
                  <span
                    key={`${key}-${v}`}
                    className={`rounded-lg border px-2.5 py-1 font-medium ${
                      key === "amounts_usd"
                        ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                        : "border-blue-500/40 bg-blue-500/15 text-blue-200"
                    }`}
                  >
                    <span className="opacity-70">{formatLabel(key)}:</span>{" "}
                    <strong>{v}</strong>
                  </span>
                ))
              )}
              {Object.values(detail.extracted_entities || {}).every((a) => a.length === 0) && (
                <span className="text-xs text-slate-500">No structured entities detected.</span>
              )}
            </div>

            {pred?.explanation.extracted_key_facts && pred.explanation.extracted_key_facts.length > 0 && (
              <div className="mt-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
                <strong>Long-Thread Key Facts Preserved:</strong>
                <ul className="mt-1 list-disc space-y-0.5 pl-4">
                  {pred.explanation.extracted_key_facts.map((f, i) => (
                    <li key={i}>{f}</li>
                  ))}
                </ul>
              </div>
            )}
          </section>

          {!detail.is_duplicate && (
            <section className="rounded-2xl border border-purple-500/40 bg-[#0f1d3a]/95 p-5 shadow-xl">
              <h3 className="text-sm font-semibold text-white">
                Human-in-the-Loop Review Decision
              </h3>
              <div className="mt-3 grid gap-3 sm:grid-cols-3">
                <div>
                  <label className="text-[11px] font-medium text-slate-400">Reviewer</label>
                  <select
                    value={reviewerId}
                    onChange={(e) => setReviewerId(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0a142a] px-2.5 py-1.5 text-xs text-white"
                  >
                    {REVIEWERS.map((r) => (
                      <option key={r} value={r}>{r}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="text-[11px] font-medium text-slate-400">Sender Type</label>
                  <select
                    value={finalSender}
                    onChange={(e) => setFinalSender(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0a142a] px-2.5 py-1.5 text-xs text-white"
                  >
                    {SENDERS.map((s) => (
                      <option key={s} value={s}>{s}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="text-[11px] font-medium text-slate-400">Category</label>
                  <select
                    value={finalCategory}
                    onChange={(e) => setFinalCategory(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0a142a] px-2.5 py-1.5 text-xs text-white"
                  >
                    {CATEGORIES.map((c) => (
                      <option key={c} value={c}>{formatLabel(c)}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="text-[11px] font-medium text-slate-400">Priority</label>
                  <select
                    value={finalPriority}
                    onChange={(e) => setFinalPriority(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0a142a] px-2.5 py-1.5 text-xs text-white"
                  >
                    {PRIORITIES.map((p) => (
                      <option key={p} value={p}>{p}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="text-[11px] font-medium text-slate-400">Target Queue</label>
                  <select
                    value={finalQueue}
                    onChange={(e) => setFinalQueue(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0a142a] px-2.5 py-1.5 text-xs text-white"
                  >
                    {QUEUES.map((q) => (
                      <option key={q} value={q}>{formatLabel(q)}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="text-[11px] font-medium text-slate-400">Action</label>
                  <input
                    value={finalAction}
                    onChange={(e) => setFinalAction(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0a142a] px-2.5 py-1.5 text-xs text-white"
                  />
                </div>
              </div>
              <textarea
                value={reasonNote}
                onChange={(e) => setReasonNote(e.target.value)}
                rows={2}
                placeholder="Reason note (required — recorded in immutable audit log)…"
                className="mt-3 w-full rounded-lg border border-slate-700 bg-[#0a142a] px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-indigo-400 focus:outline-none"
              />
              <div className="mt-3 flex flex-wrap gap-2">
                <button
                  disabled={saving}
                  onClick={() => handleDecision("approved")}
                  className="rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                >
                  Approve Recommendation
                </button>
                <button
                  disabled={saving}
                  onClick={() => handleDecision("overridden")}
                  className="rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
                >
                  Save Override &amp; Route
                </button>
                <button
                  disabled={saving}
                  onClick={() => handleDecision("escalated")}
                  className="rounded-lg bg-rose-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
                >
                  Escalate
                </button>
              </div>
              {detail.review_decisions.length > 0 && (
                <div className="mt-4 space-y-2 border-t border-slate-700/60 pt-3">
                  {detail.review_decisions.map((r) => (
                    <div key={r.id} className="rounded-lg bg-[#0a142a] p-2.5 text-xs text-slate-300">
                      <strong className="text-white">{r.reviewer_id}</strong> —{" "}
                      <span className="capitalize">{r.decision}</span> →{" "}
                      {formatLabel(r.final_category)} / {r.final_priority} / {formatLabel(r.final_queue)}
                      <p className="mt-0.5 text-slate-400">“{r.reason_note}”</p>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}
        </div>

        {/* RIGHT COLUMN */}
        <div className="space-y-5 lg:col-span-5">
          {pred && (
            <section className="rounded-2xl border border-slate-700/70 bg-[#0f1d3a]/95 p-5 shadow-xl">
              <div className="flex items-center justify-between gap-2">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Priority Percentage &amp; Urgency Distribution
                </p>
                {detail.source_channel === "manual_test" && (
                  <span className="rounded-full border border-cyan-500/40 bg-cyan-500/15 px-2 py-0.5 text-[10px] font-semibold text-cyan-300">
                    LIVE EMAIL
                  </span>
                )}
              </div>

              <div className="mt-4 grid gap-4 sm:grid-cols-12 sm:items-center">
                <div className="flex flex-col items-center justify-center rounded-xl border border-slate-700/60 bg-[#0a142a] p-4 sm:col-span-5">
                  <UrgencyRing score={urgencyScore} priority={pred.priority} />
                  <div className="mt-2">
                    <PriorityBadge priority={pred.priority} />
                  </div>
                  <p className="mt-1 text-center text-[10px] text-slate-400">
                    Priority score
                  </p>
                  {slaMin !== null && (
                    <p className="mt-1 text-[11px] text-slate-200">
                      SLA: <strong>{slaMin >= 60 ? `${slaMin / 60}h` : `${slaMin}m`}</strong>
                    </p>
                  )}
                </div>

                <div className="space-y-2.5 sm:col-span-7">
                  <p className="text-[11px] font-semibold text-slate-300">
                    Urgency Distribution
                  </p>
                  {urgencyDist.map(([lvl, pct]) => (
                    <div key={lvl}>
                      <div className="flex items-center justify-between text-xs">
                        <span className="capitalize text-slate-300">{lvl}</span>
                        <span className="font-semibold tabular-nums text-white">
                          {pct}%
                        </span>
                      </div>
                      <div className="mt-1 h-2.5 overflow-hidden rounded-full bg-slate-800">
                        <div
                          className={`h-full rounded-full transition-all ${URGENCY_DIST_COLORS[lvl]}`}
                          style={{ width: `${Math.max(pct, pct > 0 ? 4 : 0)}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="mt-4 space-y-2 border-t border-slate-700/60 pt-3">
                {urgencyCriteria.length > 0 ? (
                  urgencyCriteria.map((c, idx) => (
                    <div
                      key={idx}
                      className="rounded-xl border border-slate-700/60 bg-[#0a142a] p-2.5"
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-semibold text-white">{c.label}</span>
                        <span className="font-mono font-bold text-amber-300">
                          +{c.pts} pts
                        </span>
                      </div>
                      <p className="mt-0.5 text-[11px] text-slate-400">{c.detail}</p>
                    </div>
                  ))
                ) : (
                  (pred.explanation.reasons || []).map((r, idx) => (
                    <div
                      key={idx}
                      className="rounded-xl border border-slate-700/60 bg-[#0a142a] p-2.5 text-xs text-slate-300"
                    >
                      {r}
                    </div>
                  ))
                )}
              </div>

              {wf && (
                <div className="mt-3 flex flex-wrap gap-1.5 border-t border-slate-700/60 pt-3 text-[11px]">
                  <span
                    className={`rounded-full px-2 py-0.5 font-semibold ${
                      wf.payload?.auto_reply_allowed
                        ? "bg-sky-500/20 text-sky-300"
                        : "bg-rose-500/20 text-rose-300"
                    }`}
                  >
                    Auto-reply: {wf.payload?.auto_reply_allowed ? "Allowed" : "Blocked"}
                  </span>
                  {Boolean(wf.payload?.fraud_action_blocked) && (
                    <span className="rounded-full bg-rose-500/25 px-2 py-0.5 font-semibold text-rose-200">
                      Fraud Action Blocked
                    </span>
                  )}
                  {Boolean(wf.payload?.requires_identity_verification) && (
                    <span className="rounded-full bg-amber-500/20 px-2 py-0.5 font-semibold text-amber-200">
                      ID Verification Required
                    </span>
                  )}
                </div>
              )}
            </section>
          )}

          {pred && (
            <section className="rounded-2xl border border-slate-700/70 bg-[#0f1d3a]/95 p-5 shadow-xl">
              <div className="flex items-center justify-between gap-2">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Department Belonging Bar Chart
                </p>
                <span className="rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
                  ✓ Assigned
                </span>
              </div>

              <h2 className="mt-2 text-lg font-bold text-white">{deptName}</h2>
              {pred.explanation.department_reason && (
                <p className="mt-0.5 text-xs text-slate-400">
                  {pred.explanation.department_reason}
                </p>
              )}

              {matchedKeywords.length > 0 && (
                <p className="mt-2 text-[11px] text-slate-400">
                  Matched Keywords:{" "}
                  <span className="font-medium text-indigo-300">
                    {matchedKeywords.join(", ")}
                  </span>
                </p>
              )}

              <div className="mt-4 space-y-2.5">
                {deptBars.map(([label, pct], i) => {
                  const isWinner = label === deptName;
                  return (
                    <div key={label}>
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className={isWinner ? "font-semibold text-white" : "text-slate-400"}>
                          {isWinner ? "▸ " : ""}
                          {label}
                        </span>
                        <span
                          className={`tabular-nums ${
                            isWinner ? "font-bold text-cyan-300" : "font-medium text-slate-500"
                          }`}
                        >
                          {pct}%
                        </span>
                      </div>
                      <div className="mt-1 h-2.5 overflow-hidden rounded-full bg-slate-800">
                        <div
                          className={`h-full rounded-full transition-all ${
                            isWinner
                              ? "bg-gradient-to-r from-indigo-500 via-purple-500 to-cyan-400"
                              : DEPT_BAR_COLORS[(i + 1) % DEPT_BAR_COLORS.length]
                          }`}
                          style={{
                            width: `${pct > 0 ? Math.max(pct, 6) : 0}%`,
                            opacity: isWinner ? 1 : 0.65,
                          }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          )}

          <section className="rounded-2xl border border-slate-700/70 bg-[#0f1d3a]/95 p-5 shadow-xl">
            <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Thread ({detail.thread.message_count}) • Attachments ({detail.attachments.length}) • Audit ({detail.audit_logs.length})
            </h3>
            <div className="mt-3 space-y-2">
              {detail.thread.messages.map((m) => (
                <Link
                  key={m.id}
                  href={`/result/${m.id}`}
                  className={`block rounded-lg border p-2 text-xs ${
                    m.id === detail.id
                      ? "border-indigo-500/50 bg-indigo-500/15 text-white"
                      : "border-slate-700/60 text-slate-300 hover:bg-slate-800/60"
                  }`}
                >
                  <p className="truncate font-medium">{m.subject_redacted}</p>
                  <p className="mt-0.5 text-[10px] text-slate-400">
                    {m.sender_email_masked} • {new Date(m.received_at).toLocaleDateString()}
                  </p>
                </Link>
              ))}
            </div>
            {detail.attachments.length > 0 && (
              <div className="mt-3 space-y-2 border-t border-slate-700/60 pt-3">
                {detail.attachments.map((a) => (
                  <div key={a.id} className="rounded-lg bg-[#0a142a] p-2.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white">{a.filename}</span>
                      <span className={a.scan_status === "clean" ? "text-emerald-300" : "text-rose-300"}>
                        {a.scan_status}
                      </span>
                    </div>
                    {a.extracted_preview_redacted && (
                      <p className="mt-1 text-[11px] text-slate-400">{a.extracted_preview_redacted}</p>
                    )}
                  </div>
                ))}
              </div>
            )}
            <div className="mt-3 space-y-1.5 border-t border-slate-700/60 pt-3">
              {detail.audit_logs.map((a) => (
                <div key={a.id} className="flex items-center justify-between text-[11px] text-slate-400">
                  <span>
                    <strong className="text-slate-200">{a.event_type}</strong> ({a.actor_type}/{a.actor_id})
                  </span>
                  <span className="font-mono text-[10px]">{a.event_hash.slice(0, 10)}…</span>
                </div>
              ))}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
