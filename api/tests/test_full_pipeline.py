"""End-to-end tests for the complete 8-layer HarborCart email intelligence pipeline."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.pipeline import process_email_pipeline  # noqa: E402
from app.store import LocalEmailStore  # noqa: E402

SAMPLE_PATH = REPO_ROOT / "data" / "sample_emails.json"
MODEL_PATH = REPO_ROOT / "api" / "models" / "harborcart_models.pkl"


@unittest.skipUnless(MODEL_PATH.exists(), "Trained model bundle not found; run train_models.py first.")
class FullPipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.samples = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))

    def test_end_to_end_triage_review_and_audit_immutability(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = LocalEmailStore(Path(tmp) / "test.db")

            # 1. Process realistic chargeback email with card + email PII.
            res = process_email_pipeline(self.samples[0], store, source_channel="sample_seed")
            self.assertIn(res["status"], ("pending_review", "auto_routed"))
            self.assertLess(res["total_processing_ms"], 2000.0)
            email_id = res["email_id"]

            detail = store.get_email_detail(email_id)
            self.assertIsNotNone(detail)
            self.assertNotIn("4242-4242-4242-4242", detail["body_redacted"])
            self.assertNotIn("alt.89@contact.example", detail["body_redacted"])
            self.assertTrue(detail["predictions"][0]["explanation"]["top_terms"])

            # 2. Re-sending exact same content_hash with new message_id triggers deduplication.
            dup = dict(self.samples[0])
            dup["message_id"] = "<hc-dup-check@harborcart.example>"
            dup_res = process_email_pipeline(dup, store, source_channel="webhook")
            self.assertEqual(dup_res["status"], "duplicate")
            self.assertEqual(dup_res["duplicate_of_email_id"], email_id)

            # 3. Human review override updates status and appends immutable audit log.
            updated = store.record_human_review(
                email_id,
                reviewer_id="Alex Chen",
                decision="overridden",
                final_sender_type="customer",
                final_category="refunds",
                final_priority="critical",
                final_action="escalate_refunds",
                final_queue="escalation_desk",
                reason_note="Verified partial refund mismatch with card statement.",
            )
            self.assertEqual(updated["status"], "reviewed")
            self.assertEqual(len(updated["review_decisions"]), 1)

            # 4. SQLite triggers enforce append-only immutability on audit_logs.
            with store.connect() as conn:
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("UPDATE audit_logs SET actor_id = 'hacker' WHERE id = 1")
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("DELETE FROM audit_logs WHERE id = 1")

            # 5. Hash chain passes across all events.
            chain = store.verify_audit_chain()
            self.assertTrue(chain["valid"])
            self.assertGreaterEqual(chain["checked_count"], 5)

    def test_phishing_spoof_is_quarantined_for_human_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = LocalEmailStore(Path(tmp) / "test.db")
            phish = {
                "message_id": "<phish-99@harborcart-secure.example>",
                "sender_name": "Billing Team",
                "sender_email": "alerts@harborcart-secure.example",
                "recipient_email": "support@harborcart.example",
                "subject": "URGENT ACTION REQUIRED: verify your password",
                "body": "Your account will be suspended in 24 hours. Click here immediately at http://login-verify.example/reset to confirm your password and updated ACH.",
                "received_at": "2026-12-01T10:00:00+00:00",
                "auth_headers": {"authentication-results": "harborcart.example; spf=fail; dkim=fail; dmarc=fail"},
                "attachments": [],
            }
            res = process_email_pipeline(phish, store, source_channel="manual_test")
            self.assertEqual(res["status"], "pending_review")
            self.assertEqual(res["priority"], "critical")
            self.assertEqual(res["recommended_queue"], "security_quarantine")
            self.assertTrue(res["requires_human_review"])


if __name__ == "__main__":
    unittest.main()
