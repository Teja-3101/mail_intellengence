"""Tests for Layer 4 (ML Intelligence): all 12 problems + 6-factor priority fusion + calibration."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.explain import build_explanation  # noqa: E402
from app.priority import predict_priority  # noqa: E402
from app.understand import (  # noqa: E402
    build_feature_text,
    detect_sentiment_and_sarcasm,
    expand_domain_jargon,
    extract_negations_and_constraints,
    resolve_relative_deadlines,
    temperature_scale_probs,
    understand_email,
)

MODEL_PATH = REPO_ROOT / "api" / "models" / "harborcart_models.pkl"


@unittest.skipUnless(MODEL_PATH.exists(), "Model bundle not trained yet.")
class Layer4IntelligenceTests(unittest.TestCase):
    def test_01_02_multi_intent_and_ambiguity(self) -> None:
        res = understand_email(
            sender_domain="inbox.example",
            subject_redacted="Refund + broken lamp + login issue",
            body_redacted="My lamp arrived defective, I want a refund, and my password login is locked too.",
        )
        self.assertGreaterEqual(len(res.multi_intents), 2)
        self.assertIn("refunds", res.multi_intents)
        self.assertIn("product_issues", res.multi_intents)
        self.assertIn("account_access", res.multi_intents)

    def test_03_implicit_polite_request(self) -> None:
        res = understand_email(
            sender_domain="mail.example",
            subject_redacted="Quick note",
            body_redacted="It would be great if someone looked at order HC-772110 whenever you get a chance.",
        )
        self.assertTrue(res.implicit_request_detected)

    def test_04_sarcasm_and_negative_sentiment(self) -> None:
        sentiment, score, sarcasm = detect_sentiment_and_sarcasm("Great, another outage 🙄")
        self.assertTrue(sarcasm)
        self.assertEqual(sentiment, "negative_sarcastic")
        self.assertLess(score, -0.5)

    def test_05_negation_and_email_only_constraint(self) -> None:
        negs, constraints = extract_negations_and_constraints(
            "Do NOT call me, email only. Please cancel unless it already shipped."
        )
        self.assertTrue(any("do not call" in n.lower() for n in negs))
        self.assertIn("contact_preference:email_only", constraints)
        self.assertTrue(any(c.startswith("conditional:") for c in constraints))

    def test_06_relative_deadline_expressions(self) -> None:
        dls, nearest = resolve_relative_deadlines(
            "Need this resolved ASAP, within 2 hours, or definitely by EOD next Friday.",
            "2026-12-22T10:00:00+00:00",
        )
        self.assertGreaterEqual(len(dls), 3)
        self.assertEqual(nearest, 2.0)

    def test_07_08_six_factor_priority_fusion_and_critical_floor(self) -> None:
        p = predict_priority(
            sender_domain="apex-apparel.example",
            subject_redacted="P1 Sev-1 vendor outage",
            body_redacted="Need RCA and ETA within 2 hours.",
            sender_type_confidence=0.95,
            category_confidence=0.90,
            abuse_risk_score=0.0,
            quarantine_recommended=False,
            has_flagged_attachment=False,
            extracted_amounts=["$1,200"],
            is_vip_sender=True,
            sla_tier="enterprise",
            thread_age_hours=78.0,
            nearest_deadline_hours=2.0,
            past_response_time_hours=26.0,
        )
        self.assertEqual(p.priority, "critical")
        self.assertGreaterEqual(p.priority_score_100, 80)
        self.assertIn("critical:critical_sla_outage", p.triggered_rules)

    def test_09_temperature_scaling_calibration_softens_overconfidence(self) -> None:
        raw = {"refunds": 0.96, "payments": 0.03, "orders": 0.01}
        cal = temperature_scale_probs(raw, temperature=1.5)
        self.assertAlmostEqual(sum(cal.values()), 1.0, places=3)
        self.assertLess(cal["refunds"], raw["refunds"])

    def test_10_concept_drift_high_oov_flagged(self) -> None:
        res = understand_email(
            sender_domain="mail.example",
            subject_redacted="Quantum HyperWidget firmware flux",
            body_redacted="Zorblax nanoprocessor calibration desynced hypercoil telemetry after beta upgrade.",
        )
        self.assertGreater(res.oov_rate, 0.55)
        self.assertTrue(res.drift_suspected)

    def test_11_jargon_acronym_expansion(self) -> None:
        expanded, found = expand_domain_jargon("P1 Sev-2 RCA ETA for RMA?")
        self.assertIn("p1", found)
        self.assertIn("rca", found)
        self.assertIn("root cause analysis", expanded)

    def test_12_bias_guard_excludes_sender_name_from_features(self) -> None:
        feat = build_feature_text("inbox.example", "Refund HC-101010", "Item arrived broken.")
        self.assertNotIn("@", feat)
        self.assertNotIn("Caleb", feat)

    def test_explain_emits_human_readable_reasons(self) -> None:
        expl = build_explanation(
            sender_domain="inbox.example",
            subject_redacted="Great, another outage",
            body_redacted="My lamp failed again and refund is overdue.",
            sender_type="customer",
            category="product_issues",
            priority="high",
            overall_confidence=0.62,
            confidence_threshold=0.75,
            triggered_rules=["sentiment:sarcasm_negative_boost"],
            auth_status="pass",
            risk_flags=[],
            pii_summary={},
            has_attachments=False,
            thread_message_count=3,
            requires_human_review=True,
            review_reasons=["low_confidence:0.62<0.75"],
            multi_intents=["product_issues", "refunds"],
            sarcasm_detected=True,
            constraints=["contact_preference:email_only"],
            nearest_deadline_hours=2.0,
            priority_score_100=68,
        )
        self.assertGreaterEqual(len(expl.reasons), 5)
        self.assertTrue(any("Sarcastic/negative tone" in r for r in expl.reasons))
        self.assertTrue(any("email_only" in r for r in expl.reasons))


if __name__ == "__main__":
    unittest.main()
