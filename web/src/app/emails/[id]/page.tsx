import { Suspense } from "react";
import { EmailIntelligenceView } from "@/components/EmailIntelligenceView";

export default function EmailReviewPage() {
  return (
    <Suspense fallback={<p className="py-16 text-center text-sm text-slate-400">Loading intelligence review…</p>}>
      <EmailIntelligenceView pageTitle="Single-Email Intelligence Review" />
    </Suspense>
  );
}
