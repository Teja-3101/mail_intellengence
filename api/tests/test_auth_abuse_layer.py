"""Tests for Layer 2 (Security / Authenticity): all 10 attack checks, backscatter guard, and 8-email benchmark."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.auth_abuse import assert_auto_reply_allowed, evaluate_auth_and_abuse  # noqa: E402


class AuthAbuseTenChecksTests(unittest.TestCase):
    def test_01_display_name_spoof(self) -> None:
        res = evaluate_auth_and_abuse(
            sender_domain="gmail.com",
            sender_display_name="CEO Ramesh",
            subject_redacted="Quick favor",
            body_redacted="Are you at your desk? Need a quick transfer.",
            auth_headers={"authentication-results": "spf=pass; dkim=pass; dmarc=pass"},
            attachments=[],
        )
        self.assertIn("display_name_spoof", res.risk_flags)
        self.assertFalse(res.auto_reply_allowed)

    def test_02_lookalike_typosquat_and_homoglyph(self) -> None:
        for domain in ("paypa1.com", "rnicrosoft.com", "paypal.co", "harborcart-secure.example"):
            res = evaluate_auth_and_abuse(
                sender_domain=domain,
                subject_redacted="Notice",
                body_redacted="Please review your account.",
                auth_headers={},
                attachments=[],
            )
            self.assertTrue(res.signals["lookalike_domain"]["detected"], domain)
            self.assertGreaterEqual(res.risk_score_100, 35)

    def test_03_bec_urgency_secrecy_payment_no_links(self) -> None:
        res = evaluate_auth_and_abuse(
            sender_domain="vendor-partner.example",
            subject_redacted="Urgent invoice settlement",
            body_redacted="Please send a wire transfer $18,500 today before 4pm. Keep this strictly confidential and do not call anyone to verify.",
            auth_headers={"authentication-results": "spf=pass; dkim=pass; dmarc=pass"},
            attachments=[],
        )
        self.assertEqual(res.signals["bec"]["pillar_count"], 3)
        self.assertIn("bec_all_three_pillars", res.risk_flags)
        self.assertIn(res.verdict, ("quarantine", "block"))
        self.assertFalse(res.auto_reply_allowed)

    def test_04_phishing_link_mismatch_and_redirect(self) -> None:
        raw = 'Verify now: <a href="http://evil-login.xyz/redirect?url=https://steal.tk">https://harborcart.example/orders</a>'
        res = evaluate_auth_and_abuse(
            sender_domain="alerts.example",
            subject_redacted="Order issue",
            body_redacted="Verify now: https://harborcart.example/orders",
            raw_body_for_security=raw,
            auth_headers={},
            attachments=[],
        )
        self.assertGreaterEqual(res.signals["phishing_links"]["text_href_mismatch"], 1)
        self.assertIn("link_text_href_mismatch", res.risk_flags)
        self.assertIn(res.verdict, ("quarantine", "block"))

    def test_05_malicious_attachments_docm_zip_exe_html(self) -> None:
        res = evaluate_auth_and_abuse(
            sender_domain="billing.example",
            subject_redacted="Invoice",
            body_redacted="See attached.",
            auth_headers={"authentication-results": "spf=pass; dkim=pass; dmarc=pass"},
            attachments=[
                {"filename": "invoice.docm", "extension": ".docm", "mime_type": "application/vnd.ms-word.document.macroEnabled.12", "size_bytes": 40000, "sha256": "a" * 64},
                {"filename": "receipt.html", "extension": ".html", "mime_type": "text/html", "size_bytes": 8000, "sha256": "b" * 64},
            ],
        )
        self.assertEqual(res.verdict, "block")
        self.assertIn("malicious_attachment_macro:.docm", res.risk_flags)
        self.assertIn("malicious_attachment_html:.html", res.risk_flags)

    def test_06_compromised_legitimate_account_auth_passes_still_caught(self) -> None:
        res = evaluate_auth_and_abuse(
            sender_domain="harborcart.example",
            subject_redacted="Payroll sheet",
            body_redacted="Please open the updated payroll spreadsheet.",
            auth_headers={"authentication-results": "spf=pass; dkim=pass; dmarc=pass"},
            attachments=[
                {"filename": "payroll.zip", "extension": ".zip", "mime_type": "application/zip", "size_bytes": 120000, "sha256": "c" * 64, "extracted_preview_redacted": "Contains payroll_update.exe"},
            ],
        )
        self.assertEqual(res.auth_status, "pass")
        self.assertTrue(res.signals["compromised_account_anomaly"])
        self.assertIn(res.verdict, ("quarantine", "block"))

    def test_07_obfuscation_zero_width_base64_and_qr(self) -> None:
        raw = "Please\u200b\u200b\u200bscan this QR code " + ("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo" * 4) + "="
        res = evaluate_auth_and_abuse(
            sender_domain="notice.example",
            subject_redacted="MFA update",
            body_redacted="Please scan this QR code to keep your account.",
            raw_body_for_security=raw,
            auth_headers={},
            attachments=[],
        )
        self.assertIn("obfuscation_zero_width", res.risk_flags)
        self.assertIn("obfuscation_base64", res.risk_flags)
        self.assertIn("obfuscation_qr_code", res.risk_flags)

    def test_08_disposable_domain_and_bot_local_part(self) -> None:
        res = evaluate_auth_and_abuse(
            sender_domain="mailinator.com",
            sender_local_part="user984712345",
            subject_redacted="Hi",
            body_redacted="Claim bonus.",
            auth_headers={},
            attachments=[],
        )
        self.assertIn("disposable_domain", res.risk_flags)
        self.assertIn("bot_like_sender", res.risk_flags)

    def test_09_account_takeover_bulk_burst(self) -> None:
        res = evaluate_auth_and_abuse(
            sender_domain="harborcart.example",
            subject_redacted="Urgent notice",
            body_redacted="Check this invoice link now.",
            auth_headers={"authentication-results": "spf=pass; dkim=pass; dmarc=pass"},
            attachments=[],
            is_new_geo=True,
            is_new_device=True,
            sender_recent_count=18,
            bulk_threshold=10,
        )
        self.assertTrue(res.signals["account_takeover"]["bulk_burst_detected"])
        self.assertIn("ato_bulk_burst", res.risk_flags)

    def test_10_reply_to_mismatch_and_backscatter_guard(self) -> None:
        res = evaluate_auth_and_abuse(
            sender_domain="northstar-logistics.example",
            reply_to_email="refunds-team@gmail.com",
            subject_redacted="Updated invoice",
            body_redacted="Please reply with bank confirmation.",
            auth_headers={"authentication-results": "spf=pass; dkim=pass; dmarc=pass"},
            attachments=[],
        )
        self.assertTrue(res.signals["reply_to"]["mismatch"])
        self.assertFalse(res.auto_reply_allowed)
        with self.assertRaises(PermissionError):
            assert_auto_reply_allowed(res)


class EightEmailBenchmarkTests(unittest.TestCase):
    """4 clear fraud emails vs 4 legitimate-but-suspicious emails."""

    def test_eight_email_benchmark(self) -> None:
        cases = [
            # --- 4 FRAUD ---
            ("fraud_1_ceo_bec_giftcard", dict(
                sender_domain="gmail.com",
                sender_display_name="CEO Ramesh",
                reply_to_email="ramesh.private99@yopmail.com",
                subject_redacted="Confidential urgent request",
                body_redacted="Keep this strictly between us and do not call me. Buy 10 gift card codes urgently within 2 hours.",
                auth_headers={"authentication-results": "spf=fail; dkim=none; dmarc=fail"},
                attachments=[],
            ), ("block",)),
            ("fraud_2_typosquat_phish_link", dict(
                sender_domain="harborcart-secure.example",
                subject_redacted="URGENT: verify your password",
                body_redacted="Your account will be suspended in 24 hours. Click http://login-verify.xyz/reset now.",
                raw_body_for_security='<a href="http://login-verify.xyz/reset">https://harborcart.example/account</a> Your account will be suspended in 24 hours. Verify your password.',
                auth_headers={"authentication-results": "spf=fail; dkim=fail; dmarc=fail"},
                attachments=[],
            ), ("block",)),
            ("fraud_3_compromised_vendor_malware", dict(
                sender_domain="apex-apparel.example",
                subject_redacted="Revised Invoice PO-4410",
                body_redacted="Please open the attached macro invoice immediately.",
                auth_headers={"authentication-results": "spf=pass; dkim=pass; dmarc=pass"},
                attachments=[{"filename": "PO-4410.docm", "extension": ".docm", "mime_type": "application/vnd.ms-word.document.macroEnabled.12", "size_bytes": 54000, "sha256": "d" * 64}],
            ), ("quarantine", "block")),
            ("fraud_4_quishing_qr_html_harvester", dict(
                sender_domain="paypa1.com",
                subject_redacted="Scan QR to avoid lockout",
                body_redacted="Scan this QR code or open attached verification form immediately to confirm your password.",
                auth_headers={"authentication-results": "spf=softfail; dkim=fail; dmarc=fail"},
                attachments=[{"filename": "verify_login.html", "extension": ".html", "mime_type": "text/html", "size_bytes": 12000, "sha256": "e" * 64}],
            ), ("block",)),
            # --- 4 LEGIT-BUT-SUSPICIOUS (must NOT be blocked!) ---
            ("legit_1_angry_refund_allcaps_urgency", dict(
                sender_domain="inbox.example",
                sender_display_name="Maya Nguyen",
                subject_redacted="URGENT refund for order HC-441209",
                body_redacted="Please refund $180 right away, my kettle arrived cracked!",
                auth_headers={"authentication-results": "spf=pass; dkim=pass; dmarc=pass"},
                attachments=[{"filename": "kettle.jpg", "extension": ".jpg", "mime_type": "image/jpeg", "size_bytes": 620000, "sha256": "f" * 64}],
            ), ("allow",)),
            ("legit_2_forwarded_missing_auth_headers", dict(
                sender_domain="home.example",
                sender_display_name="Daniel Okafor",
                subject_redacted="Fwd: Damaged lamp HC-901233",
                body_redacted="Forwarding my receipt from last week, please check delivery status.",
                auth_headers={},
                attachments=[],
            ), ("allow",)),
            ("legit_3_vendor_updated_ach_with_valid_auth", dict(
                sender_domain="apex-apparel.example",
                sender_display_name="Elena Ruiz",
                subject_redacted="ACH remittance update PO-7721",
                body_redacted="We have updated ACH instructions for PO-7721. Please confirm by phone with your AP contact.",
                auth_headers={"authentication-results": "spf=pass; dkim=pass; dmarc=pass"},
                attachments=[],
            ), ("allow", "flag")),
            ("legit_4_traveling_employee_new_geo_zip", dict(
                sender_domain="harborcart.example",
                sender_display_name="Jordan Ellis",
                subject_redacted="Photos from trade show",
                body_redacted="Sending supplier catalog photos from Berlin.",
                auth_headers={"authentication-results": "spf=pass; dkim=pass; dmarc=pass"},
                attachments=[{"filename": "catalog_photos.zip", "extension": ".zip", "mime_type": "application/zip", "size_bytes": 2400000, "sha256": "1" * 64, "extracted_preview_redacted": "JPEG images only"}],
                is_new_geo=True,
            ), ("flag",)),
        ]

        summary = []
        for name, kwargs, expected_verdicts in cases:
            res = evaluate_auth_and_abuse(**kwargs)
            summary.append((name, res.risk_score_100, res.verdict, res.auto_reply_allowed))
            self.assertIn(
                res.verdict,
                expected_verdicts,
                f"{name} got score={res.risk_score_100} verdict={res.verdict} expected={expected_verdicts} reasons={res.reasons}",
            )
        print("\n8-EMAIL BENCHMARK:", summary)


if __name__ == "__main__":
    unittest.main()
