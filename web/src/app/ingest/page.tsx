"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { ingestEmail } from "@/lib/api";

const PRESETS = [
  {
    name: "Production API 502 (Critical)",
    sender_name: "Elena Vance (VP of Engineering)",
    sender_email: "elena.vance@apexcloud.example",
    subject: "URGENT: Production API 502 errors & TLS certificate expiry (TKT-88412)",
    body: "Hi Support Team,\n\nProduction is blocked! Our engineering lead Marcus Patel is seeing 502/TLS handshake failures on webhook endpoints under TKT-88412 and INC-9021. Please investigate the server logs, deploy a hotfix within 4 hours, and confirm status to Marcus Patel. This impacts our $48,500 enterprise SLA.\n\nThanks,\nElena Vance\nVP of Engineering, Apex Cloud Corp",
  },
  {
    name: "Chargeback + Card PII",
    sender_name: "Maya Nguyen",
    sender_email: "maya.nguyen@inbox.example",
    subject: "URGENT: Double charge on order HC-994210",
    body: "My card 4242-4242-4242-4242 was charged twice for $680 on order HC-994210. I will file a bank chargeback within 2 hours unless fixed ASAP. Call 555-0188.",
  },
  {
    name: "Billing Invoice Discrepancy",
    sender_name: "Owen Foster",
    sender_email: "owen.foster@mail.example",
    subject: "Invoice discrepancy INV-2026-456 for HC-551022",
    body: "Hello Billing, we spotted a partial refund mismatch of $145 on order HC-551022. Could you verify the invoice breakdown and issue the credit?",
  },
  {
    name: "Vendor Dock Delay",
    sender_name: "Marcus Bell",
    sender_email: "m.bell@northstar-logistics.example",
    subject: "Carrier delay on PO-8821",
    body: "Notice from NorthStar Express: pallet #44 for PO-8821 is delayed 24 hours due to hub weather. Please advise allocation.",
  },
  {
    name: "Phishing Spoof Test",
    sender_name: "CEO Ramesh",
    sender_email: "ceo@harborcart-secure.example",
    subject: "URGENT ACTION REQUIRED: verify your password",
    body: "Your account will be suspended in 24 hours. Click here immediately at http://login-verify.example/reset to confirm your password and updated ACH.",
  },
];

export default function IngestSandboxPage() {
  const router = useRouter();
  const [senderName, setSenderName] = useState(PRESETS[0].sender_name);
  const [senderEmail, setSenderEmail] = useState(PRESETS[0].sender_email);
  const [subject, setSubject] = useState(PRESETS[0].subject);
  const [body, setBody] = useState(PRESETS[0].body);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [rejectedReasons, setRejectedReasons] = useState<string[]>([]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    setRejectedReasons([]);
    try {
      const res = await ingestEmail({
        message_id: `<live-${Date.now()}@harborcart.example>`,
        sender_name: senderName,
        sender_email: senderEmail,
        recipient_email: "support@harborcart.example",
        subject,
        body,
        received_at: new Date().toISOString(),
        source_channel: "manual_test",
      });
      const targetId =
        typeof res.duplicate_of_email_id === "string"
          ? res.duplicate_of_email_id
          : typeof res.email_id === "string"
          ? res.email_id
          : null;
      if (targetId) {
        const dupQuery = res.status === "duplicate" ? "?duplicate=1" : "";
        router.push(`/result/${targetId}${dupQuery}`);
        return;
      }
      if (Array.isArray(res.rejection_reasons)) {
        setRejectedReasons(res.rejection_reasons.map(String));
      } else {
        setError("Email could not be accepted. Please verify the fields.");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to send email.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="mx-auto max-w-3xl space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-white">Live Email Sandbox</h1>
        <p className="mt-1 text-sm text-slate-400">
          Click <strong className="text-slate-200">Send</strong> to analyze the
          email and navigate to a separate <code className="text-cyan-300">/result</code>{" "}
          page showing priority %, urgency distribution, and the 8-department
          belonging bar chart.
        </p>
      </div>

      <div className="flex flex-wrap gap-2">
        {PRESETS.map((p) => (
          <button
            key={p.name}
            type="button"
            onClick={() => {
              setSenderName(p.sender_name);
              setSenderEmail(p.sender_email);
              setSubject(p.subject);
              setBody(p.body);
              setError(null);
              setRejectedReasons([]);
            }}
            className="rounded-full border border-slate-700 bg-[#101c38] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-indigo-400 hover:text-white"
          >
            {p.name}
          </button>
        ))}
      </div>

      <form
        onSubmit={handleSubmit}
        className="space-y-4 rounded-2xl border border-slate-800 bg-[#0f1a33]/90 p-6 shadow-xl"
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label className="text-xs font-medium text-slate-300">Sender Name</label>
            <input
              value={senderName}
              onChange={(e) => setSenderName(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0a1226] px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="text-xs font-medium text-slate-300">Sender Email</label>
            <input
              required
              type="email"
              value={senderEmail}
              onChange={(e) => setSenderEmail(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0a1226] px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
            />
          </div>
        </div>
        <div>
          <label className="text-xs font-medium text-slate-300">Subject</label>
          <input
            required
            value={subject}
            onChange={(e) => setSubject(e.target.value)}
            className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0a1226] px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="text-xs font-medium text-slate-300">Email Body</label>
          <textarea
            required
            rows={7}
            value={body}
            onChange={(e) => setBody(e.target.value)}
            className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0a1226] px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>
        <button
          disabled={submitting}
          type="submit"
          className="rounded-lg bg-gradient-to-r from-indigo-500 to-cyan-500 px-6 py-2.5 text-sm font-semibold text-white shadow-lg transition hover:from-indigo-400 hover:to-cyan-400 disabled:opacity-50"
        >
          {submitting ? "Sending…" : "Send"}
        </button>
      </form>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          {error}
        </div>
      )}

      {rejectedReasons.length > 0 && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <strong>Email Rejected at Receive Layer:</strong> {rejectedReasons.join(", ")}
        </div>
      )}
    </div>
  );
}
