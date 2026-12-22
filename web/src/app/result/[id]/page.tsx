import { Suspense } from "react";
import { EmailIntelligenceView } from "@/components/EmailIntelligenceView";

export default function EmailResultPage() {
  return (
    <Suspense fallback={<p className="py-16 text-center text-sm text-slate-400">Loading result…</p>}>
      <EmailIntelligenceView pageTitle="Email Intelligence Result" />
    </Suspense>
  );
}
