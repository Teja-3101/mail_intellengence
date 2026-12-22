"""Regression tests verifying all 11 input-quality problems in api/app/normalize.py."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.normalize import (  # noqa: E402
    classify_attachment,
    clean_text_detailed,
    detect_encryption,
    detect_languages_and_codemix,
    detect_missing_fields,
    extract_core_request,
    extract_key_facts_for_long_context,
    normalize_receipt,
    normalize_slang_and_emojis,
    repair_mojibake,
    split_quoted_and_forwarded,
    strip_boilerplate,
)
from app.receive import FileReceiptStore, parse_envelope_dict, receive_email  # noqa: E402


class ElevenInputQualityProblemsTests(unittest.TestCase):
    def test_01_unstructured_pleasantries_stripped_to_core_request(self) -> None:
        text = "Hi team,\nHope you're doing well today!\nPlease refund order HC-707488 because the kettle lid cracked."
        core = extract_core_request(text)
        self.assertEqual(core, "Please refund order HC-707488 because the kettle lid cracked.")

    def test_02_boilerplate_signature_disclaimer_and_tracking_pixel(self) -> None:
        html = (
            '<p>My package HC-441209 is late.</p>'
            '<img src="https://tracker.example/open?token=abc" width="1" height="1">'
            '<p>Sent from my iPhone</p>'
            '<p>CONFIDENTIALITY NOTICE: This email is intended solely for the addressee.</p>'
        )
        cleaned, has_html, pixels, _imgs = clean_text_detailed(html)
        self.assertTrue(has_html)
        self.assertEqual(pixels, 1)
        body, removed = strip_boilerplate(cleaned)
        self.assertEqual(body, "My package HC-441209 is late.")
        self.assertGreaterEqual(removed, 2)

    def test_03_forwarded_chain_preserves_masked_sender(self) -> None:
        text = (
            "FYI please handle this refund.\n"
            "---------- Forwarded message ---------\n"
            "From: Maya Nguyen <maya.nguyen@inbox.example>\n"
            "Date: Sun, Nov 1, 2026 at 10:00 AM\n"
            "Subject: Refund HC-881234\n"
            "My item arrived broken."
        )
        turn, quoted, count, fwd = split_quoted_and_forwarded(text)
        self.assertEqual(turn, "FYI please handle this refund.")
        self.assertGreaterEqual(count, 4)
        self.assertEqual(fwd["from"], "maya.nguyen@inbox.example")
        self.assertEqual(fwd["subject"], "Refund HC-881234")
        self.assertIn("broken", quoted)

    def test_04_long_thread_extracts_key_fact_sentences(self) -> None:
        filler = "Thank you for reaching out to our team. " * 120
        body = filler + " Critical detail: order HC-990112 refund of $680 is overdue. " + filler
        facts, strategy = extract_key_facts_for_long_context(body, "")
        self.assertEqual(strategy, "head_keyfacts_tail_window")
        self.assertTrue(any("HC-990112" in f and "$680" in f for f in facts))

    def test_05_image_only_html_flags_needs_ocr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = FileReceiptStore(Path(tmp))
            raw = {
                "message_id": "<img-only@mail.example>",
                "sender_email": "lucas.carter@mail.example",
                "recipient_email": "support@harborcart.example",
                "subject": "Damaged lamp photo",
                "body": '<img src="cid:photo1" alt="cracked lamp">',
                "received_at": "2026-11-12T10:00:00+00:00",
                "attachments": [],
            }
            recv, _ = receive_email(parse_envelope_dict(raw), store=store)
            norm = normalize_receipt(recv.receipt_id, store=store)
            self.assertEqual(norm.body_format, "image_only")
            self.assertTrue(norm.needs_ocr)
            self.assertIn("image_only_body", norm.quality_flags)

    def test_06_typos_sms_leetspeak_and_emojis(self) -> None:
        cleaned, fixes, emojis = normalize_slang_and_emojis("plzzz rfnd my 0rder urgnt!!! 🙏😡")
        self.assertIn("please", cleaned)
        self.assertIn("refund", cleaned)
        self.assertIn("order", cleaned)
        self.assertIn("urgent", cleaned)
        self.assertIn("[emoji:please]", cleaned)
        self.assertIn("[emoji:angry]", cleaned)
        self.assertIn("please", emojis)
        self.assertGreaterEqual(fixes, 5)

    def test_07_missing_order_id_flagged_for_clarification(self) -> None:
        missing, clarify = detect_missing_fields("Need a refund", "Please refund my order right away.", "")
        self.assertIn("missing_order_or_po_id", missing)
        self.assertTrue(clarify)

        missing2, clarify2 = detect_missing_fields("", "", "")
        self.assertIn("blank_subject", missing2)
        self.assertIn("empty_body", missing2)
        self.assertTrue(clarify2)

    def test_08_multilingual_hinglish_and_devanagari_detected(self) -> None:
        langs, code_mixed, hints = detect_languages_and_codemix(
            "Mera order HC-554321 abhi tak nahi aaya, jaldi refund karo!"
        )
        self.assertTrue(code_mixed)
        self.assertIn("en", langs)
        self.assertIn("hi-Latn", langs)
        self.assertTrue(any("jaldi->urgent" in h for h in hints))

        langs2, cm2, hints2 = detect_languages_and_codemix("मेरा ऑर्डर खराब निकला, रिफंड चाहिए।")
        self.assertIn("hi", langs2)
        self.assertFalse(cm2)
        self.assertTrue(any("रिफंड->refund" in h for h in hints2))

    def test_09_attachment_kind_and_extraction_status(self) -> None:
        self.assertEqual(classify_attachment(".pdf", "application/pdf", False), ("pdf", "needs_parser"))
        self.assertEqual(classify_attachment(".xlsx", "application/vnd.ms-excel", False), ("spreadsheet", "needs_parser"))
        self.assertEqual(classify_attachment(".jpg", "image/jpeg", False), ("image_scan", "needs_ocr"))
        self.assertEqual(classify_attachment(".pdf", "application/pdf", True), ("pdf", "preview_available"))

    def test_10_encrypted_smime_and_pgp_detected(self) -> None:
        enc_pgp, kind_pgp = detect_encryption("Secret PO", "-----BEGIN PGP MESSAGE-----\nxyz", [])
        self.assertTrue(enc_pgp)
        self.assertEqual(kind_pgp, "pgp")

        enc_smime, kind_smime = detect_encryption(
            "Contract",
            "",
            [{"filename": "smime.p7m", "mime_type": "application/pkcs7-mime"}],
        )
        self.assertTrue(enc_smime)
        self.assertEqual(kind_smime, "smime")

    def test_11_mojibake_encoding_repaired(self) -> None:
        broken = "CafÃ© mug arrived broken â€” total was Â£45."
        fixed, repaired, count = repair_mojibake(broken)
        self.assertTrue(repaired)
        self.assertGreaterEqual(count, 2)
        self.assertIn("Café", fixed)
        self.assertIn("—", fixed)
        self.assertIn("£45", fixed)


if __name__ == "__main__":
    unittest.main()
