"""Tests for Layer 2 (`normalize`) connected directly to Layer 1 (`receive email`)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.audit import verify_audit_chain  # noqa: E402
from app.normalize import (  # noqa: E402
    clean_text,
    luhn_is_valid,
    normalize_receipt,
    normalize_subject,
    redact_pii,
    resolve_thread_key,
    split_quoted_reply,
)
from app.receive import FileReceiptStore, parse_envelope_dict, receive_email  # noqa: E402

SAMPLE_PATH = REPO_ROOT / "data" / "sample_emails.json"


class FakeRedis:
    def __init__(self) -> None:
        self.queues: dict[str, list[str]] = {}

    def lpush(self, key: str, value: str) -> int:
        lst = self.queues.setdefault(key, [])
        lst.insert(0, value)
        return len(lst)


class NormalizeLayerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.samples = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))

    def test_luhn_validator_distinguishes_cards_from_non_cards(self) -> None:
        for card in ("4111111111111111", "4242424242424242", "5500000000000004", "378282246310005"):
            self.assertTrue(luhn_is_valid(card), card)
        self.assertFalse(luhn_is_valid("4111111111111112"))
        self.assertFalse(luhn_is_valid("707488"))

    def test_html_stripping_and_quoted_reply_split(self) -> None:
        raw_html = (
            "<html><head><style>.x{color:red}</style></head><body>"
            "<script>alert('evil')</script>"
            "<p>Hi support, my kettle arrived cracked &amp; leaking.</p>"
            "<p>On Sun, 01 Nov 2026 11:10:00 Caleb Reed wrote:</p>"
            "<blockquote>&gt; Original order HC-707488 confirmed.</blockquote>"
            "</body></html>"
        )
        cleaned, has_html = clean_text(raw_html)
        self.assertTrue(has_html)
        self.assertNotIn("alert('evil')", cleaned)
        self.assertNotIn("color:red", cleaned)
        self.assertIn("cracked & leaking", cleaned)

        latest, quoted, removed = split_quoted_reply(cleaned)
        self.assertEqual(latest, "Hi support, my kettle arrived cracked & leaking.")
        self.assertIn("Original order HC-707488", quoted)
        self.assertGreaterEqual(removed, 2)

    def test_subject_normalization(self) -> None:
        _clean, norm = normalize_subject("Re: Fwd: URGENT: Refund request - HC-707488")
        self.assertEqual(norm, "Refund request - HC-707488")

    def test_redacts_all_five_pii_types_without_touching_order_id(self) -> None:
        text = (
            "Order HC-707488 card 4242-4242-4242-4242, test ID 000-12-3456, "
            "email alt.89@contact.example, phone 555-0142, "
            "address 742 Maple Ave, Portland, OR 97205."
        )
        redacted, counts = redact_pii(text)
        self.assertIn("HC-707488", redacted)
        self.assertIn("[CARD_1]", redacted)
        self.assertIn("[SSN_1]", redacted)
        self.assertIn("[EMAIL_1]", redacted)
        self.assertIn("[PHONE_1]", redacted)
        self.assertIn("[ADDRESS_1]", redacted)
        self.assertNotIn("4242-4242-4242-4242", redacted)
        self.assertNotIn("000-12-3456", redacted)
        self.assertNotIn("alt.89@contact.example", redacted)
        self.assertNotIn("555-0142", redacted)
        self.assertNotIn("742 Maple Ave", redacted)
        self.assertEqual(counts, {"card": 1, "ssn": 1, "email": 1, "phone": 1, "address": 1})

    def test_thread_key_resolution_precedence(self) -> None:
        k1, m1 = resolve_thread_key(
            explicit_thread_key="thr-0179",
            references=["<root@example>"],
            in_reply_to="<prev@example>",
            subject_normalized="Refund request - HC-707488",
        )
        self.assertEqual((k1, m1), ("thr-0179", "explicit_header"))

        k2, m2 = resolve_thread_key(
            explicit_thread_key=None,
            references=["<root@example>", "<mid@example>"],
            in_reply_to="<mid@example>",
            subject_normalized="Refund request - HC-707488",
        )
        self.assertEqual(m2, "references_root")
        self.assertTrue(k2.startswith("ref:"))

        k3, m3 = resolve_thread_key(
            explicit_thread_key=None,
            references=[],
            in_reply_to="<prev@example>",
            subject_normalized="Refund request - HC-707488",
        )
        self.assertEqual(m3, "in_reply_to")
        self.assertTrue(k3.startswith("reply:"))

        k4, m4 = resolve_thread_key(
            explicit_thread_key=None,
            references=[],
            in_reply_to=None,
            subject_normalized="Refund request - HC-707488",
        )
        self.assertEqual(m4, "subject_hash")
        self.assertTrue(k4.startswith("subj:"))

    def test_connects_layer1_to_layer2_with_chained_audit_and_auth_passthrough(self) -> None:
        sample = dict(self.samples[0])  # Caleb Reed HC-707488 (has email + card PII + PDF attachment)
        sample["auth_headers"] = {
            "authentication-results": "harborcart.example; spf=pass; dkim=pass; dmarc=pass"
        }
        redis_mock = FakeRedis()
        with tempfile.TemporaryDirectory() as tmp:
            store = FileReceiptStore(Path(tmp))
            recv, status = receive_email(
                parse_envelope_dict(sample, default_source="sample_seed"),
                store=store,
                redis_client=redis_mock,
            )
            self.assertEqual(status, 202)

            norm = normalize_receipt(
                recv.receipt_id,
                store=store,
                redis_client=redis_mock,
                auth_queue_name="email_ai:auth_queue",
            )
            self.assertTrue(norm.within_latency_budget)
            self.assertLess(norm.normalize_latency_ms, 100.0)
            self.assertEqual(norm.content_hash, sample["content_hash"])
            self.assertEqual(norm.sender_email_masked, "c***@inbox.example")
            self.assertEqual(norm.sender_name_masked, "C*** R***")
            self.assertEqual(norm.pii_summary, {"email": 1, "card": 1})
            self.assertNotIn("4242-4242-4242-4242", norm.body_redacted)
            self.assertNotIn("alt.89@contact.example", norm.body_redacted)
            # Auth headers must pass through untouched for Layer 3
            self.assertEqual(norm.auth_headers, sample["auth_headers"])

            # Pointer job handed off to Layer 3 queue without raw body
            job = json.loads(redis_mock.queues["email_ai:auth_queue"][0])
            self.assertEqual(job["next_stage"], "authenticate_abuse")
            self.assertEqual(job["receipt_id"], recv.receipt_id)
            self.assertNotIn("body", job)

            # Combined Layer 1 + Layer 2 audit hash chain must stay valid & PII-safe
            audit_rows = [
                json.loads(line)
                for line in store.audit_log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(audit_rows), 2)
            chain = verify_audit_chain(audit_rows)
            self.assertTrue(chain.valid)
            self.assertNotIn("4242-4242-4242-4242", json.dumps(audit_rows))


if __name__ == "__main__":
    unittest.main()
