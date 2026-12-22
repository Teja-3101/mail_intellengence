"""Validation tests for the data model helpers, immutable audit chain, and sample dataset.

Runs with Python stdlib unittest (no external pip packages required):
    python -m unittest discover -s api/tests -v
"""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.audit import (  # noqa: E402
    GENESIS_HASH,
    assert_pii_safe_payload,
    build_audit_record,
    verify_audit_chain,
)
from app.enums import (  # noqa: E402
    DISALLOWED_ATTACHMENT_EXTENSIONS,
    EmailCategory,
    PriorityLevel,
    SenderType,
)
from app.queue import compute_content_hash, dedup_redis_key  # noqa: E402

DATA_DIR = REPO_ROOT / "data"
INIT_SQL_PATH = REPO_ROOT / "api" / "sql" / "init.sql"


class AuditImmutabilityAndSafetyTests(unittest.TestCase):
    def test_valid_hash_chain_passes(self) -> None:
        r1 = build_audit_record(
            event_type="email.ingested",
            actor_type="system",
            actor_id="ingest-api",
            payload={"has_pii": True, "pii_counts": {"phone": 1}},
            prev_hash=GENESIS_HASH,
        )
        r1["id"] = 1
        r2 = build_audit_record(
            event_type="prediction.created",
            actor_type="model",
            actor_id="hybrid-v1",
            payload={"category": "refunds", "priority": "high", "confidence": 0.68},
            prev_hash=r1["event_hash"],
        )
        r2["id"] = 2
        r3 = build_audit_record(
            event_type="review.approved",
            actor_type="human",
            actor_id="reviewer-alex",
            payload={"decision": "approved", "reason_note": "Confirmed high-value refund"},
            prev_hash=r2["event_hash"],
        )
        r3["id"] = 3

        result = verify_audit_chain([r1, r2, r3])
        self.assertTrue(result.valid)
        self.assertEqual(result.checked_count, 3)

    def test_tampered_payload_is_detected(self) -> None:
        r1 = build_audit_record(
            event_type="email.ingested",
            actor_type="system",
            actor_id="ingest-api",
            payload={"category": "orders"},
            prev_hash=GENESIS_HASH,
        )
        r1["id"] = 1
        r1["payload"]["category"] = "tampered"

        result = verify_audit_chain([r1])
        self.assertFalse(result.valid)
        self.assertEqual(result.broken_at_id, 1)

    def test_deleted_middle_record_breaks_chain(self) -> None:
        r1 = build_audit_record(
            event_type="email.ingested",
            actor_type="system",
            actor_id="ingest-api",
            payload={"step": 1},
            prev_hash=GENESIS_HASH,
        )
        r1["id"] = 1
        r2 = build_audit_record(
            event_type="pii.redacted",
            actor_type="system",
            actor_id="redactor",
            payload={"step": 2},
            prev_hash=r1["event_hash"],
        )
        r2["id"] = 2
        r3 = build_audit_record(
            event_type="workflow.executed",
            actor_type="worker",
            actor_id="worker-1",
            payload={"step": 3},
            prev_hash=r2["event_hash"],
        )
        r3["id"] = 3

        result = verify_audit_chain([r1, r3])
        self.assertFalse(result.valid)
        self.assertEqual(result.broken_at_id, 3)

    def test_pii_guard_rejects_raw_fields(self) -> None:
        with self.assertRaises(ValueError):
            assert_pii_safe_payload({"raw_body": "Call me at 555-0199"})
        with self.assertRaises(ValueError):
            assert_pii_safe_payload({"meta": {"card_number": "4111-1111-1111-1111"}})
        # Safe aggregate integer counts pass, but non-integer values inside pii_counts fail
        assert_pii_safe_payload({"pii_counts": {"phone": 1, "card": 1}, "has_pii": True})
        with self.assertRaises(ValueError):
            assert_pii_safe_payload({"pii_counts": {"phone": "555-0199"}})

    def test_sql_schema_defines_immutable_audit_triggers(self) -> None:
        sql = INIT_SQL_PATH.read_text(encoding="utf-8")
        for table in (
            "threads",
            "emails",
            "attachments",
            "predictions",
            "workflow_runs",
            "review_decisions",
            "audit_logs",
        ):
            self.assertIn(f"CREATE TABLE IF NOT EXISTS {table}", sql)
        self.assertIn("prevent_audit_log_mutation", sql)
        self.assertIn("trg_audit_logs_no_update", sql)
        self.assertIn("trg_audit_logs_no_delete", sql)
        self.assertIn("trg_audit_logs_no_truncate", sql)


class SampleDatasetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.emails = json.loads((DATA_DIR / "sample_emails.json").read_text(encoding="utf-8"))
        cls.train = json.loads((DATA_DIR / "train_emails.json").read_text(encoding="utf-8"))
        cls.test = json.loads((DATA_DIR / "test_emails.json").read_text(encoding="utf-8"))
        cls.summary = json.loads((DATA_DIR / "dataset_summary.json").read_text(encoding="utf-8"))

    def test_minimum_volume_and_valid_enums(self) -> None:
        self.assertGreaterEqual(len(self.emails), 300)
        valid_senders = {e.value for e in SenderType}
        valid_categories = {e.value for e in EmailCategory}
        valid_priorities = {e.value for e in PriorityLevel}

        seen_ids: set[str] = set()
        for email in self.emails:
            self.assertNotIn(email["message_id"], seen_ids)
            seen_ids.add(email["message_id"])

            labels = email["labels"]
            self.assertIn(labels["sender_type"], valid_senders)
            self.assertIn(labels["category"], valid_categories)
            self.assertIn(labels["priority"], valid_priorities)

            # Verify content_hash matches queue helper exactly.
            expected_hash = compute_content_hash(
                sender_email=email["sender_email"],
                subject=email["subject"],
                body=email["body"],
            )
            self.assertEqual(email["content_hash"], expected_hash)
            self.assertTrue(dedup_redis_key(expected_hash).startswith("email_ai:dedup:"))

    def test_thread_referential_integrity(self) -> None:
        by_id = {e["message_id"]: e for e in self.emails}
        multi_threads = 0
        thread_groups: dict[str, list[dict]] = {}

        for email in self.emails:
            thread_groups.setdefault(email["thread_key"], []).append(email)
            parent_id = email["in_reply_to"]
            if parent_id is not None:
                self.assertIn(parent_id, by_id)
                self.assertEqual(by_id[parent_id]["thread_key"], email["thread_key"])
                self.assertIn(parent_id, email["references"])
                # Parent must appear earlier or equal for duplicates
                if not email["labels"]["is_synthetic_duplicate"]:
                    self.assertLessEqual(
                        datetime.fromisoformat(by_id[parent_id]["received_at"]),
                        datetime.fromisoformat(email["received_at"]),
                    )

        for members in thread_groups.values():
            non_dup = [m for m in members if not m["labels"]["is_synthetic_duplicate"]]
            if len(non_dup) >= 2:
                multi_threads += 1
        self.assertGreater(multi_threads, 30)

    def test_no_thread_leakage_between_train_and_test(self) -> None:
        train_threads = {e["thread_key"] for e in self.train}
        test_threads = {e["thread_key"] for e in self.test}
        self.assertEqual(train_threads & test_threads, set())
        self.assertGreater(len(self.train), 200)
        self.assertGreater(len(self.test), 50)
        self.assertTrue(all(not e["labels"]["is_synthetic_duplicate"] for e in self.train))
        self.assertTrue(all(not e["labels"]["is_synthetic_duplicate"] for e in self.test))

    def test_duplicates_ambiguous_pii_and_attachments_present(self) -> None:
        by_id = {e["message_id"]: e for e in self.emails}
        duplicates = [e for e in self.emails if e["labels"]["is_synthetic_duplicate"]]
        ambiguous = [e for e in self.emails if e["labels"]["is_ambiguous"]]
        with_pii = [e for e in self.emails if e["labels"]["expected_pii_entities"]]
        with_att = [e for e in self.emails if e["attachments"]]
        flagged_att = [
            a
            for e in with_att
            for a in e["attachments"]
            if Path(a["filename"]).suffix.lower() in DISALLOWED_ATTACHMENT_EXTENSIONS
            or a["size_bytes"] > 10 * 1024 * 1024
        ]

        self.assertGreaterEqual(len(duplicates), 10)
        for dup in duplicates:
            orig_id = dup["labels"]["duplicate_of_message_id"]
            self.assertIn(orig_id, by_id)
            self.assertEqual(dup["content_hash"], by_id[orig_id]["content_hash"])

        self.assertGreaterEqual(len(ambiguous), 30)
        self.assertGreaterEqual(len(with_pii), 100)
        self.assertGreaterEqual(len(with_att), 60)
        self.assertGreaterEqual(len(flagged_att), 4)
        self.assertEqual(self.summary["total_emails"], len(self.emails))


if __name__ == "__main__":
    unittest.main()
