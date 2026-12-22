"use client";

import { useCallback, useEffect, useState } from "react";
import { fetchAuditLogs, verifyAuditChain } from "@/lib/api";
import type { AuditChainStatus, AuditLogItem } from "@/lib/types";

export default function AuditPage() {
  const [items, setItems] = useState<AuditLogItem[]>([]);
  const [eventType, setEventType] = useState("");
  const [chain, setChain] = useState<AuditChainStatus | null>(null);
  const [verifying, setVerifying] = useState(false);

  const load = useCallback(async () => {
    const res = await fetchAuditLogs({
      event_type: eventType || undefined,
      limit: 120,
    });
    setItems(res.items);
  }, [eventType]);

  useEffect(() => {
    void load();
    verifyAuditChain().then(setChain).catch(() => null);
  }, [load]);

  async function handleVerify() {
    setVerifying(true);
    try {
      setChain(await verifyAuditChain());
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Immutable Audit Log</h1>
          <p className="mt-0.5 text-sm text-slate-400">
            Append-only, hash-chained, PII-safe event trail protected by DB triggers.
          </p>
        </div>
        <button
          onClick={handleVerify}
          disabled={verifying}
          className="rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
        >
          {verifying ? "Verifying…" : "Verify Hash Chain"}
        </button>
      </div>

      {chain && (
        <div
          className={`rounded-xl border px-4 py-3 text-sm ${
            chain.valid
              ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
              : "border-rose-500/40 bg-rose-500/15 text-rose-200"
          }`}
        >
          <strong>{chain.valid ? "✓ Integrity Verified" : "! Integrity Broken"}</strong>{" "}
          — Checked <strong>{chain.checked_count}</strong> hash-chained events.
          {chain.reason ? ` Reason: ${chain.reason}` : ""}
        </div>
      )}

      <div className="rounded-2xl border border-slate-700/70 bg-[#0f1d3a]/90 shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-700/70 px-4 py-3">
          <span className="text-xs font-semibold text-slate-200">
            Recent Events ({items.length})
          </span>
          <select
            value={eventType}
            onChange={(e) => setEventType(e.target.value)}
            className="rounded-lg border border-slate-700 bg-[#0a142a] px-2.5 py-1.5 text-xs text-white"
          >
            <option value="">All Event Types</option>
            <option value="email.ingested">email.ingested</option>
            <option value="email.deduplicated">email.deduplicated</option>
            <option value="prediction.created">prediction.created</option>
            <option value="workflow.held_for_review">workflow.held_for_review</option>
            <option value="workflow.executed">workflow.executed</option>
            <option value="review.approved">review.approved</option>
            <option value="review.overridden">review.overridden</option>
            <option value="review.escalated">review.escalated</option>
          </select>
        </div>
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-800 text-xs">
            <thead className="bg-[#0a142a] text-left text-[11px] font-semibold uppercase tracking-wide text-slate-400">
              <tr>
                <th className="px-4 py-2">#</th>
                <th className="px-3 py-2">Event</th>
                <th className="px-3 py-2">Actor</th>
                <th className="px-3 py-2">Hash Link</th>
                <th className="px-3 py-2">PII-Safe Payload</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {items.map((a) => (
                <tr key={a.id}>
                  <td className="px-4 py-2.5 font-mono text-slate-400">{a.id}</td>
                  <td className="px-3 py-2.5 font-semibold text-white">{a.event_type}</td>
                  <td className="px-3 py-2.5 text-slate-300">
                    {a.actor_type}/{a.actor_id}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[10px] text-slate-400">
                    {a.prev_hash.slice(0, 8)} →{" "}
                    <strong className="text-emerald-300">{a.event_hash.slice(0, 8)}</strong>
                  </td>
                  <td className="max-w-md truncate px-3 py-2.5 font-mono text-[10px] text-slate-300">
                    {JSON.stringify(a.payload)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
