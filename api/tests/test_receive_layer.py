"""Tests for Layer 1 (`receive email`) connected to sample_emails.json, audit, and queue."""

from __future__ import annotations

import base64
from email.message import EmailMessage
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.audit import verify_audit_chain  # noqa: E402
from app.receive import (  # noqa: E402
    FileReceiptStore,
    parse_eml_bytes,
    parse_envelope_dict,
    receive_batch,
    receive_email,
)

SAMPLE_PATH = REPO_ROOT / "data" / "sample_emails.json"


class FakeRedis:
    """Minimal in-memory Redis list mock matching queue.enqueue_email_job."""

    def __init__(self) -> None:
        self.queues: dict[str, list[str]] = {}

    def lpush(self, key: str, value: str) -> int:
        lst = self.queues.setdefault(key, [])
        lst.insert(0, value)
        return len(lst)


class FailingRedis:
    def lpush(self, key: str, value: str) -> int:
        raise ConnectionError("Redis offline")


class ReceiveLayerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.samples = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))

    def _first_clean_sample(self) -> dict:
        for item in self.samples:
            if all(a["size_bytes"] <= 10 * 1024 * 1024 for a in item["attachments"]):
                return item
        self.fail("Expected at least one sample email within 10 MB attachment limit")

    def _first_oversized_sample(self) -> dict:
        for item in self.samples:
            if any(a["size_bytes"] > 10 * 1024 * 1024 for a in item["attachments"]):
                return item
        self.fail("Expected at least one sample email with an oversized attachment")

    def test_accepts_realistic_sample_email_and_enqueues_pointer(self) -> None:
        sample = self._first_clean_sample()
        redis_mock = FakeRedis()
        with tempfile.TemporaryDirectory() as tmp:
            store = FileReceiptStore(Path(tmp))
            result, status = receive_email(
                parse_envelope_dict(sample, default_source="sample_seed"),
                store=store,
                redis_client=redis_mock,
                queue_name="email_ai:test_queue",
            )

            self.assertEqual(status, 202)
            self.assertEqual(result.status, "accepted")
            self.assertTrue(result.within_latency_budget)
            self.assertLess(result.receive_latency_ms, 150.0)
            self.assertEqual(result.queue_position, 1)

            # Spool preserves exact immutable raw envelope for Layer 2 (`normalize`)
            raw_spooled = store.load_raw(result.receipt_id)
            self.assertEqual(raw_spooled["envelope"]["body"], sample["body"])
            self.assertEqual(raw_spooled["raw_sha256"], result.raw_sha256)

            # Redis queue carries only compact pointer metadata (no raw body!)
            queued_job = json.loads(redis_mock.queues["email_ai:test_queue"][0])
            self.assertEqual(queued_job["receipt_id"], result.receipt_id)
            self.assertEqual(queued_job["next_stage"], "normalize")
            self.assertNotIn("body", queued_job)

            # Local audit ledger is hash-chained and PII-safe (no raw body/subject leaked)
            audit_rows = [
                json.loads(line)
                for line in store.audit_log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(audit_rows), 1)
            self.assertTrue(verify_audit_chain(audit_rows).valid)
            self.assertNotIn(sample["body"], json.dumps(audit_rows[0]))
            self.assertNotIn(sample["subject"], json.dumps(audit_rows[0]))

    def test_redis_outage_spools_as_accepted_unbuffered(self) -> None:
        sample = self._first_clean_sample()
        with tempfile.TemporaryDirectory() as tmp:
            store = FileReceiptStore(Path(tmp))
            result, status = receive_email(
                parse_envelope_dict(sample, default_source="webhook"),
                store=store,
                redis_client=FailingRedis(),
            )
            self.assertEqual(status, 201)
            self.assertEqual(result.status, "accepted_unbuffered")
            self.assertEqual(result.queue_warning, "redis_unavailable:ConnectionError")
            self.assertIsNotNone(store.load_raw(result.receipt_id))

    def test_rejects_oversized_attachment_from_sample_dataset(self) -> None:
        oversized = self._first_oversized_sample()
        with tempfile.TemporaryDirectory() as tmp:
            store = FileReceiptStore(Path(tmp))
            result, status = receive_email(
                parse_envelope_dict(oversized, default_source="sample_seed"),
                store=store,
                redis_client=FakeRedis(),
            )
            self.assertEqual(status, 413)
            self.assertEqual(result.status, "rejected")
            self.assertTrue(any("exceeds_10485760_bytes" in r for r in result.rejection_reasons))
            self.assertIsNone(result.spool_path)

    def test_rejects_wrong_recipient_domain_and_path_traversal(self) -> None:
        base = self._first_clean_sample()
        bad = dict(base)
        bad["recipient_email"] = "billing@other-company.example"
        bad["attachments"] = [
            {
                "filename": "../etc/passwd",
                "mime_type": "text/plain",
                "size_bytes": 120,
                "sha256": "a" * 64,
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            store = FileReceiptStore(Path(tmp))
            result, status = receive_email(
                parse_envelope_dict(bad, default_source="webhook"),
                store=store,
                redis_client=FakeRedis(),
            )
            self.assertEqual(status, 422)
            self.assertIn("recipient_domain_not_allowed:other-company.example", result.rejection_reasons)
            self.assertIn("attachment_0_unsafe_filename_path", result.rejection_reasons)

    def test_batch_replay_and_audit_chain_integrity(self) -> None:
        batch = self.samples[:25]
        redis_mock = FakeRedis()
        with tempfile.TemporaryDirectory() as tmp:
            store = FileReceiptStore(Path(tmp))
            summary = receive_batch(
                batch,
                default_source="sample_seed",
                store=store,
                redis_client=redis_mock,
            )
            self.assertEqual(summary["total"], 25)
            self.assertEqual(summary["accepted"] + summary["rejected"], 25)
            self.assertGreaterEqual(summary["accepted"], 20)

            audit_rows = [
                json.loads(line)
                for line in store.audit_log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(audit_rows), 25)
            chain = verify_audit_chain(audit_rows)
            self.assertTrue(chain.valid)
            self.assertEqual(chain.checked_count, 25)
            self.assertEqual(len(store.list_meta(limit=10)), 10)

    def test_parses_raw_rfc5322_eml_with_binary_attachment_and_auth_headers(self) -> None:
        pdf_bytes = b"%PDF-1.4\nHarborCart Invoice HC-707488\n%%EOF"
        msg = EmailMessage()
        msg["Message-ID"] = "<eml-9001@inbox.example>"
        msg["From"] = "Caleb Reed <caleb.reed95@inbox.example>"
        msg["To"] = "HarborCart Support <support@harborcart.example>"
        msg["Subject"] = "Re: Refund request - HC-707488"
        msg["Date"] = "Sun, 01 Nov 2026 11:15:00 +0000"
        msg["In-Reply-To"] = "<hc-00317@harborcart.example>"
        msg["References"] = "<hc-00317@harborcart.example>"
        msg["Authentication-Results"] = "harborcart.example; spf=pass; dkim=pass; dmarc=pass"
        msg.set_content("<p>Still waiting on HC-707488.</p>", subtype="html")
        msg.add_attachment(
            pdf_bytes,
            maintype="application",
            subtype="pdf",
            filename="invoice_hc707488.pdf",
        )

        env = parse_eml_bytes(msg.as_bytes(), source_channel="smtp_relay")
        self.assertEqual(env.message_id, "<eml-9001@inbox.example>")
        self.assertEqual(env.in_reply_to, "<hc-00317@harborcart.example>")
        # Raw HTML is intentionally preserved untouched for Layer 2 (`normalize`)
        self.assertEqual(env.body.strip(), "<p>Still waiting on HC-707488.</p>")
        # Auth header passed through untouched for Layer 3
        self.assertIn("authentication-results", env.auth_headers)
        self.assertEqual(len(env.attachments), 1)
        self.assertEqual(env.attachments[0].size_bytes, len(pdf_bytes))
        self.assertEqual(env.attachments[0].sha256, hashlib.sha256(pdf_bytes).hexdigest())

        with tempfile.TemporaryDirectory() as tmp:
            res, status = receive_email(env, store=FileReceiptStore(Path(tmp)), redis_client=FakeRedis())
            self.assertEqual(status, 202)
            self.assertEqual(res.attachment_count, 1)

    def test_rejects_crlf_in_message_id_and_null_byte_in_filename(self) -> None:
        base = self._first_clean_sample()
        bad = dict(base)
        bad["message_id"] = "<bad\r\ninjected@mail.example>"
        bad["attachments"] = [
            {
                "filename": "receipt.pdf\x00.exe",
                "mime_type": "application/pdf",
                "content_base64": base64.b64encode(b"pdfdata").decode("ascii"),
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            res, status = receive_email(
                parse_envelope_dict(bad, default_source="webhook"),
                store=FileReceiptStore(Path(tmp)),
                redis_client=FakeRedis(),
            )
            self.assertEqual(status, 422)
            self.assertIn("message_id_contains_control_chars", res.rejection_reasons)
            self.assertIn("attachment_0_unsafe_filename_path", res.rejection_reasons)


if __name__ == "__main__":
    unittest.main()
