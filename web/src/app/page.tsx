"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import {
  formatLabel,
  formatPct,
  PriorityBadge,
  StatusBadge,
} from "@/components/Badges";
import {
  fetchEmails,
  fetchMetrics,
  fetchModelMetrics,
  seedEmails,
} from "@/lib/api";
import type { DashboardMetrics, EmailListItem } from "@/lib/types";

const DEPARTMENT_OPTIONS = [
  "Billing & Invoices",
  "Technical Support & Incidents",
  "Security & Compliance",
  "Sales & Procurement",
  "HR & Onboarding",
  "Legal & Contracts",
  "Account & Access Management",
  "Executive & Escalations",
];
const PRIORITIES = ["critical", "high", "medium", "low"];

function BarList({
  title,
  counts,
  colors,
}: {
  title: string;
  counts: Record<string, number>;
  colors: string[];
}) {
  const entries = Object.entries(counts);
  const maxVal = Math.max(1, ...entries.map(([, v]) => v));
  return (
    <div className="rounded-2xl border border-slate-700/70 bg-[#0f1d3a]/90 p-4 shadow-xl">
      <h3 className="text-sm font-semibold text-white">{title}</h3>
      <div className="mt-3 space-y-2.5">
        {entries.length === 0 ? (
          <p className="text-xs text-slate-400">No emails processed yet.</p>
        ) : (
          entries.map(([key, value], idx) => (
            <div key={key} className="flex items-center gap-3 text-xs">
              <span className="w-28 shrink-0 capitalize text-slate-300">
                {key.replace(/_/g, " ")}
              </span>
              <div className="h-2.5 flex-1 overflow-hidden rounded-full bg-slate-800">
                <div
                  className={`h-full rounded-full ${colors[idx % colors.length]}`}
                  style={{ width: `${(value / maxVal) * 100}%` }}
                />
              </div>
              <span className="w-8 text-right font-semibold tabular-nums text-white">
                {value}
              </span>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

export default function DashboardPage() {
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [modelMetrics, setModelMetrics] = useState<Record<string, unknown> | null>(null);
  const [emails, setEmails] = useState<EmailListItem[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [seeding, setSeeding] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [tab, setTab] = useState<"" | "pending_review" | "auto_routed" | "reviewed" | "duplicate">("");
  const [search, setSearch] = useState("");
  const [departmentFilter, setDepartmentFilter] = useState("");
  const [priority, setPriority] = useState("");

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [m, list] = await Promise.all([
        fetchMetrics(),
        fetchEmails({
          search: search || undefined,
          status: tab || undefined,
          priority: priority || undefined,
          limit: 120,
        }),
      ]);
      setMetrics(m);
      const filtered = departmentFilter
        ? list.items.filter((it) => it.department === departmentFilter)
        : list.items;
      setEmails(filtered);
      setTotal(departmentFilter ? filtered.length : list.total);
      fetchModelMetrics().then(setModelMetrics).catch(() => null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard.");
    } finally {
      setLoading(false);
    }
  }, [tab, search, departmentFilter, priority]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleSeed(reset = false) {
    setSeeding(true);
    setError(null);
    try {
      await seedEmails(reset);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Seed failed.");
    } finally {
      setSeeding(false);
    }
  }

  const targets = (modelMetrics?.targets || {}) as Record<
    string,
    { accuracy: number; macro_f1: number }
  >;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Support Intelligence Dashboard
          </h1>
          <p className="mt-0.5 text-sm text-slate-400">
            HarborCart inbox (<code>support@harborcart.example</code>) — department routing,
            explainable urgency scores &amp; immutable audit trail.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {metrics && (
            <Link
              href="/audit"
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${
                metrics.audit_chain.valid
                  ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                  : "border-rose-500/40 bg-rose-500/15 text-rose-300"
              }`}
            >
              <span>{metrics.audit_chain.valid ? "✓" : "!"}</span>
              Audit {metrics.audit_chain.valid ? "Verified" : "Broken"} (
              {metrics.audit_chain.checked_count})
            </Link>
          )}
          <button
            onClick={() => handleSeed(Boolean(metrics && metrics.total_emails > 0))}
            disabled={seeding}
            className="rounded-lg bg-gradient-to-r from-indigo-500 to-cyan-500 px-3.5 py-2 text-xs font-semibold text-white shadow hover:from-indigo-400 hover:to-cyan-400 disabled:opacity-50"
          >
            {seeding
              ? "Processing 360 emails…"
              : metrics && metrics.total_emails > 0
              ? "Re-seed 360 Emails"
              : "Seed 360 Sample Emails"}
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}

      {metrics && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-6">
          {[
            { label: "Total Emails", val: metrics.total_emails, sub: `${metrics.unique_threads} threads`, color: "text-white" },
            { label: "Needs Review", val: metrics.pending_review, sub: `conf < ${metrics.confidence_threshold}`, color: "text-purple-300" },
            { label: "Auto-Routed", val: `${metrics.auto_routed_pct}%`, sub: `${metrics.auto_routed} emails`, color: "text-sky-300" },
            { label: "Latency p50 / p95", val: `${metrics.latency_p50_ms} / ${metrics.latency_p95_ms}`, sub: "ms (< 2000 ms)", color: "text-emerald-300" },
            { label: "Duplicates Caught", val: metrics.duplicates_caught, sub: `${metrics.flagged_attachments} flagged att.`, color: "text-amber-300" },
            { label: "PII Masked", val: metrics.pii_entities_masked, sub: `${metrics.emails_with_pii} emails`, color: "text-cyan-300" },
          ].map((kpi) => (
            <div
              key={kpi.label}
              className="rounded-2xl border border-slate-700/70 bg-[#0f1d3a]/90 p-4 shadow-xl"
            >
              <p className="text-xs font-medium text-slate-400">{kpi.label}</p>
              <p className={`mt-1 text-2xl font-bold tabular-nums ${kpi.color}`}>
                {kpi.val}
              </p>
              <p className="mt-0.5 text-[11px] text-slate-400">{kpi.sub}</p>
            </div>
          ))}
        </div>
      )}

      {metrics && metrics.total_emails > 0 && (
        <div className="grid gap-4 lg:grid-cols-4">
          <BarList
            title="By Category"
            counts={metrics.category_counts}
            colors={["bg-pink-500", "bg-cyan-400", "bg-orange-400", "bg-indigo-500", "bg-emerald-400", "bg-purple-500", "bg-amber-400"]}
          />
          <BarList
            title="By Priority"
            counts={metrics.priority_counts}
            colors={["bg-rose-500", "bg-orange-400", "bg-emerald-400", "bg-amber-400"]}
          />
          <BarList
            title="By Sender Type"
            counts={metrics.sender_type_counts}
            colors={["bg-cyan-400", "bg-indigo-500", "bg-pink-500"]}
          />
          <BarList
            title="Confidence Distribution"
            counts={metrics.confidence_histogram}
            colors={["bg-rose-400", "bg-purple-500", "bg-sky-400", "bg-emerald-400"]}
          />
        </div>
      )}

      {Object.keys(targets).length > 0 && (
        <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-700/70 bg-[#0f1d3a]/90 px-4 py-2.5 text-xs text-slate-300">
          <span className="font-semibold text-white">
            Holdout Model Evaluation ({String(modelMetrics?.test_count)} unseen emails):
          </span>
          {Object.entries(targets).map(([k, v]) => (
            <span key={k} className="rounded bg-slate-800 px-2 py-0.5">
              <strong className="capitalize text-white">{k.replace("_", " ")}</strong>:{" "}
              {Math.round(v.accuracy * 100)}% acc / {Math.round(v.macro_f1 * 100)}% F1
            </span>
          ))}
        </div>
      )}

      <div className="rounded-2xl border border-slate-700/70 bg-[#0f1d3a]/90 shadow-xl">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-700/70 px-4 py-3">
          <div className="flex flex-wrap items-center gap-1">
            {[
              { id: "", label: "All" },
              { id: "pending_review", label: `Needs Review (${metrics?.pending_review ?? 0})` },
              { id: "auto_routed", label: "Auto-Routed" },
              { id: "reviewed", label: "Reviewed" },
              { id: "duplicate", label: "Duplicates" },
            ].map((item) => (
              <button
                key={item.id}
                onClick={() => setTab(item.id as typeof tab)}
                className={`rounded-lg px-2.5 py-1.5 text-xs font-medium transition ${
                  tab === item.id
                    ? "bg-indigo-600 text-white"
                    : "text-slate-300 hover:bg-slate-800"
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search subject, ID…"
              className="w-44 rounded-lg border border-slate-700 bg-[#0a142a] px-2.5 py-1.5 text-xs text-white placeholder-slate-500 focus:border-indigo-400 focus:outline-none"
            />
            <select
              value={departmentFilter}
              onChange={(e) => setDepartmentFilter(e.target.value)}
              className="rounded-lg border border-indigo-500/50 bg-[#0a142a] px-3 py-1.5 text-xs font-medium text-white focus:outline-none"
            >
              <option value="">All Categories</option>
              {DEPARTMENT_OPTIONS.map((d) => (
                <option key={d} value={d}>
                  {d}
                </option>
              ))}
            </select>
            <select
              value={priority}
              onChange={(e) => setPriority(e.target.value)}
              className="rounded-lg border border-slate-700 bg-[#0a142a] px-3 py-1.5 text-xs font-medium text-white focus:outline-none"
            >
              <option value="">All Urgencies</option>
              {PRIORITIES.map((p) => (
                <option key={p} value={p}>
                  {p.charAt(0).toUpperCase() + p.slice(1)}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-800 text-sm">
            <thead className="bg-[#0a142a] text-left text-[11px] font-semibold uppercase tracking-wide text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Subject / Signals</th>
                <th className="px-3 py-2.5">Department / Conf.</th>
                <th className="px-3 py-2.5">Urgency (Score)</th>
                <th className="px-3 py-2.5">Status / Queue</th>
                <th className="px-3 py-2.5 text-right">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {loading ? (
                <tr>
                  <td colSpan={5} className="px-4 py-10 text-center text-sm text-slate-400">
                    Loading inbox…
                  </td>
                </tr>
              ) : emails.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-10 text-center text-sm text-slate-400">
                    No emails match the current filters.
                  </td>
                </tr>
              ) : (
                emails.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-3">
                      <Link
                        href={`/emails/${item.id}`}
                        className="font-medium text-sky-300 hover:underline"
                      >
                        {item.subject_redacted}
                      </Link>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-400">
                        <span className="font-mono">{item.message_id}</span>
                        <span>• {item.sender_email_masked}</span>
                        {item.thread_count > 1 && (
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-300">
                            Thread ({item.thread_count})
                          </span>
                        )}
                        {item.has_pii && (
                          <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-emerald-300">
                            PII Masked
                          </span>
                        )}
                        {item.has_attachments && (
                          <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-300">
                            Attachment
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-3 py-3 text-xs">
                      <p className="font-semibold text-white">
                        {item.department || formatLabel(item.category)}
                      </p>
                      <p className="mt-0.5 text-[11px] text-slate-400">
                        Conf: {formatPct(item.overall_confidence)}
                      </p>
                    </td>
                    <td className="px-3 py-3">
                      <PriorityBadge
                        priority={item.priority}
                        score={item.priority_score_100}
                      />
                    </td>
                    <td className="px-3 py-3 text-xs">
                      <StatusBadge status={item.status} />
                      {item.recommended_queue && (
                        <p className="mt-0.5 text-[11px] text-slate-400">
                          {formatLabel(item.recommended_queue)}
                        </p>
                      )}
                    </td>
                    <td className="px-3 py-3 text-right text-xs tabular-nums text-slate-400">
                      {item.total_processing_ms !== null
                        ? `${item.total_processing_ms.toFixed(1)} ms`
                        : "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        <div className="border-t border-slate-800 px-4 py-2 text-xs text-slate-400">
          Showing {emails.length} of {total} emails
        </div>
      </div>
    </div>
  );
}
