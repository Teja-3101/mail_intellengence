"""Tests for Layer 3 (Traffic Control / Anti-Abuse / Dedupe & Flood Control)."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.dedupe_flood import (  # noqa: E402
    TrafficController,
    compute_simhash,
    compute_template_hash,
    hamming_distance,
)


class DedupeFloodControlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base_ts = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)

    def test_01_flood_of_1000_emails_throttles_and_stays_fast(self) -> None:
        tc = TrafficController()
        actions: Counter[str] = Counter()
        t0 = time.perf_counter()

        for i in range(1000):
            ts = (self.base_ts + timedelta(milliseconds=i * 30)).isoformat()
            decision = tc.evaluate(
                email_id=f"em-{i}",
                message_id=f"<flood-{i}@spamblast.example>",
                content_hash=f"{i:064x}",
                sender_key=f"s{i % 25}@spamblast.example",
                sender_domain="spamblast.example",
                source_ip="203.0.113.50",
                thread_key=f"thr-flood-{i}",
                subject=f"Unique spam offer number {i}",
                body=f"Random filler text variant {i} about winning cash prize token {i * 7}.",
                received_at_iso=ts,
            )
            actions[decision.action] += 1

        elapsed_ms = (time.perf_counter() - t0) * 1000
        self.assertLess(elapsed_ms, 5000.0)
        self.assertGreater(actions["throttle"] + actions["defer"] + actions["block"] + actions["quarantine"], 900)
        self.assertLess(actions["allow"], 100)
        print(f"\n1000-EMAIL FLOOD: {dict(actions)} in {elapsed_ms:.1f} ms")

    def test_02_fifty_near_duplicates_and_rotating_domains_collapsed_or_quarantined(self) -> None:
        tc = TrafficController()
        actions: Counter[str] = Counter()
        for i in range(50):
            ts = (self.base_ts + timedelta(seconds=i * 5)).isoformat()
            dom = f"promo-blast-{i % 6}.example"
            decision = tc.evaluate(
                email_id=f"dup-{i}",
                message_id=f"<dup-{i}@{dom}>",
                content_hash=f"hash-{i:059d}",
                sender_key=f"deals@{dom}",
                sender_domain=dom,
                thread_key=f"thr-dup-{i}",
                subject=f"Claim your urgent invoice refund #{1000 + i}!!",
                body=f"Hello, please click http://offer-{i}.example/win to confirm invoice {5000 + i} for instant cashback payout right now.",
                received_at_iso=ts,
            )
            actions[decision.action] += 1

        # First email(s) allowed, rest collapsed as near-dups or quarantined as rotating-domain campaign!
        self.assertLessEqual(actions["allow"], 2)
        self.assertGreaterEqual(actions["collapse"] + actions["quarantine"], 48)
        print(f"\n50 NEAR-DUPS (6 ROTATING DOMAINS): {dict(actions)}")

    def test_03_legit_cc_reply_all_storm_collapses_not_blocked(self) -> None:
        tc = TrafficController()
        actions: Counter[str] = Counter()
        for i in range(30):
            ts = (self.base_ts + timedelta(seconds=i * 10)).isoformat()
            decision = tc.evaluate(
                email_id=f"cc-{i}",
                message_id=f"<cc-{i}@harborcart.example>",
                content_hash=f"cc-hash-{i:056d}",
                sender_key=f"staff{i}@harborcart.example",
                sender_domain="harborcart.example",
                thread_key="thr-q4-launch-cc",
                subject="Re: Q4 HarborCart Warehouse Schedule",
                body=f"Adding quick confirmation #{i} from team member {i} regarding Tuesday dock rollout.",
                received_at_iso=ts,
            )
            actions[decision.action] += 1

        self.assertEqual(actions["block"], 0)
        self.assertEqual(actions["quarantine"], 0)
        self.assertGreaterEqual(actions["collapse"], 20)
        print(f"\n30-EMAIL LEGIT CC STORM: {dict(actions)}")

    def test_04_auto_reply_ooo_loop_broken_by_rfc3834_headers(self) -> None:
        tc = TrafficController()
        d1 = tc.evaluate(
            email_id="ooo-1",
            message_id="<ooo-1@vendor.example>",
            content_hash="a" * 64,
            sender_key="bot@vendor.example",
            sender_domain="vendor.example",
            thread_key="thr-ooo",
            subject="Automatic reply: Order update",
            body="I am out of office until Monday.",
            headers={"Auto-Submitted": "auto-replied"},
            received_at_iso=self.base_ts.isoformat(),
        )
        self.assertEqual(d1.action, "route_to_queue")
        self.assertTrue(d1.is_loop_detected)

        d2 = tc.evaluate(
            email_id="ooo-2",
            message_id="<ooo-2@vendor.example>",
            content_hash="b" * 64,
            sender_key="bot@vendor.example",
            sender_domain="vendor.example",
            thread_key="thr-ooo",
            subject="Automatic reply: Order update",
            body="I am still out of office until Monday.",
            headers={"Auto-Submitted": "auto-replied"},
            received_at_iso=(self.base_ts + timedelta(seconds=30)).isoformat(),
        )
        self.assertEqual(d2.action, "drop")
        self.assertEqual(d2.reason, "auto_reply_loop_breaker")

    def test_05_newsletter_and_mailing_list_diverted_without_llm(self) -> None:
        tc = TrafficController()
        news = tc.evaluate(
            email_id="news-1",
            message_id="<news-1@updates.example>",
            content_hash="c" * 64,
            sender_key="newsletter@updates.example",
            sender_domain="updates.example",
            sender_local_part="newsletter",
            subject="Weekly Packaging Trends",
            body="Top 5 eco boxes this month. Click unsubscribe to manage preferences.",
            headers={"List-Unsubscribe": "<mailto:unsub@updates.example>"},
            received_at_iso=self.base_ts.isoformat(),
        )
        self.assertEqual(news.action, "route_to_queue")
        self.assertEqual(news.target_queue, "bulk_low_value")
        self.assertTrue(news.is_bulk_low_value)

        mlist = tc.evaluate(
            email_id="list-1",
            message_id="<list-1@lists.example>",
            content_hash="d" * 64,
            sender_key="all@lists.example",
            sender_domain="lists.example",
            recipient_count=500,
            subject="Quarterly Town Hall Notes",
            body="Attached notes from the quarterly meeting.",
            headers={"List-Id": "<all-hands.lists.example>"},
            received_at_iso=self.base_ts.isoformat(),
        )
        self.assertEqual(mlist.action, "digest")
        self.assertEqual(mlist.target_queue, "mailing_list_digest")
        self.assertTrue(mlist.is_mailing_list)

    def test_06_adversarial_evasion_still_matches_simhash_and_template(self) -> None:
        s1 = "Urgent invoice refund payout confirm now http://a.example/1"
        s2 = "Urg3nt \u200b1nvo1c3 \u200br3fund pay0ut c0nf1rm n0w!!! http://b.example/999"
        self.assertEqual(compute_template_hash("", s1), compute_template_hash("", s2))
        self.assertLessEqual(hamming_distance(compute_simhash(s1), compute_simhash(s2)), 6)

    def test_07_sender_reputation_persists_and_degrades(self) -> None:
        tc = TrafficController()
        rep = tc._get_rep("spammer@bad.example")
        self.assertEqual(rep.tier, "neutral")
        rep.record_event("quarantine", self.base_ts.timestamp())
        rep.record_event("flood", self.base_ts.timestamp())
        rep.record_event("near_dup", self.base_ts.timestamp())
        self.assertEqual(rep.tier, "suspect")
        self.assertEqual(tc._get_rep("spammer@bad.example").score, rep.score)


if __name__ == "__main__":
    unittest.main()
