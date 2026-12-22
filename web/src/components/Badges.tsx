const PRIORITY_STYLES: Record<string, string> = {
  critical: "bg-rose-500/20 text-rose-300 border-rose-500/50",
  high: "bg-orange-500/20 text-orange-300 border-orange-500/50",
  medium: "bg-amber-500/20 text-amber-300 border-amber-500/50",
  low: "bg-emerald-500/20 text-emerald-300 border-emerald-500/50",
};

const STATUS_STYLES: Record<string, string> = {
  pending_review: "bg-purple-500/20 text-purple-300 border-purple-500/40",
  auto_routed: "bg-sky-500/20 text-sky-300 border-sky-500/40",
  reviewed: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
  resolved: "bg-slate-700/60 text-slate-200 border-slate-600",
  duplicate: "bg-zinc-700/60 text-zinc-300 border-zinc-600",
  rejected: "bg-rose-500/20 text-rose-300 border-rose-500/40",
};

export function PriorityBadge({
  priority,
  score,
}: {
  priority?: string | null;
  score?: number | null;
}) {
  if (!priority) return <span className="text-xs text-slate-500">—</span>;
  const cls = PRIORITY_STYLES[priority] || "bg-slate-700 text-slate-200 border-slate-600";
  const label = priority.charAt(0).toUpperCase() + priority.slice(1);
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold ${cls}`}>
      {label}
      {typeof score === "number" ? ` (${score})` : ""}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const cls = STATUS_STYLES[status] || "bg-slate-700 text-slate-200 border-slate-600";
  return (
    <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium ${cls}`}>
      {status.replace(/_/g, " ")}
    </span>
  );
}

export function formatLabel(val?: string | null) {
  if (!val) return "—";
  return val.replace(/_/g, " ");
}

export function formatPct(val?: number | null) {
  if (val === null || val === undefined) return "—";
  return `${Math.round(val * 100)}%`;
}
