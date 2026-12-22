import type { Metadata } from "next";
import { AppShell } from "@/components/AppShell";
import "./globals.css";

export const metadata: Metadata = {
  title: "EMAIL INTELLIGENCE — Priority Prediction & Workflow Orchestration",
  description:
    "Intelligent email triage, priority prediction, explainability, human-in-the-loop review, and immutable audit trail for HarborCart customer support.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
