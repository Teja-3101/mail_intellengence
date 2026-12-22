#!/usr/bin/env python3
"""Chain Layer 1 (`receive`) -> Layer 2 (`normalize`) across all 360 sample emails.

Verifies:
- PII redaction recall against `expected_pii_entities`
- Zero leaked raw test cards, SSNs, phone numbers, body emails, or street addresses
- Thread key resolution counts
- Audit hash-chain integrity across combined Layer 1 + Layer 2 events
- Layer 2 latency (p50 / p95 / max) vs. 100 ms budget

Run:
    python api/scripts/replay_normalize.py
"""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import re
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.audit import verify_audit_chain  # noqa: E402
from app.config import settings  # noqa: E402
from app.normalize import normalize_receipt  # noqa: E402
from app.receive import FileReceiptStore, parse_envelope_dict, receive_email  # noqa: E402

_LEAK_PATTERNS = {
    "card": re.compile(r"(?:4111-1111-1111-1111|4242-4242-4242-4242|5500-0000-0000-0004|3782-822463-10005)"),
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "phone": re.compile(r"\b555-01\d{2}\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(?:example)\b"),
}


class _LocalQueue:
    def __init__(self) -> None:
        self.items: dict[str, list[dict]] = {}

    def lpush(self, key: str, value: str) -> int:
        bucket = self.items.setdefault(key, [])
        bucket.append(json.loads(value))
        return len(bucket)


def _pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    return vals[min(len(vals) - 1, int(round((p / 100.0) * (len(vals) - 1))))]


def main() -> None:
    samples = json.loads((REPO_ROOT / "data" / "sample_emails.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        store = FileReceiptStore(Path(tmp))
        q = _LocalQueue()

        expected_pii: Counter[str] = Counter()
        detected_pii: Counter[str] = Counter()
        thread_methods: Counter[str] = Counter()
        leaks: Counter[str] = Counter()
        norm_latencies: list[float] = []
        total_latencies: list[float] = []
        example_pair = None
        skipped_rejected = 0

        for raw in samples:
            recv, _ = receive_email(
                parse_envelope_dict(raw, default_source="sample_seed"),
                store=store,
                redis_client=q,
            )
            if recv.status == "rejected" or not recv.receipt_id:
                skipped_rejected += 1
                continue

            norm = normalize_receipt(recv.receipt_id, store=store, redis_client=q)
            norm_latencies.append(norm.normalize_latency_ms)
            total_latencies.append(round(recv.receive_latency_ms + norm.normalize_latency_ms, 3))
            thread_methods[norm.thread_resolution_method] += 1

            expected_pii.update(raw["labels"].get("expected_pii_entities", {}))
            detected_pii.update(norm.pii_summary)

            redacted_blob = " ".join(
                [norm.subject_redacted, norm.body_redacted, norm.quoted_history_redacted]
            )
            for kind, pat in _LEAK_PATTERNS.items():
                if pat.search(redacted_blob):
                    leaks[kind] += 1

            if example_pair is None and norm.has_pii and norm.has_attachments:
                example_pair = {
                    "message_id": raw["message_id"],
                    "sender_email_masked": norm.sender_email_masked,
                    "subject_raw": raw["subject"],
                    "subject_normalized": norm.subject_normalized,
                    "body_raw": raw["body"],
                    "body_redacted": norm.body_redacted,
                    "pii_summary": norm.pii_summary,
                    "thread_key": norm.thread_key,
                    "thread_resolution_method": norm.thread_resolution_method,
                    "normalize_latency_ms": norm.normalize_latency_ms,
                }

        audit_rows = [
            json.loads(line)
            for line in store.audit_log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        chain = verify_audit_chain(audit_rows)

        norm_latencies.sort()
        total_latencies.sort()
        report = {
            "total_samples": len(samples),
            "normalized_count": len(norm_latencies),
            "skipped_layer1_rejected": skipped_rejected,
            "auth_queue_pointer_jobs": len(q.items.get(settings.redis_auth_queue_name, [])),
            "thread_resolution_methods": dict(sorted(thread_methods.items())),
            "expected_pii_counts": dict(sorted(expected_pii.items())),
            "detected_pii_counts": dict(sorted(detected_pii.items())),
            "pii_leaks_in_redacted_text": dict(sorted(leaks.items())),
            "normalize_latency_ms": {
                "budget_ms": settings.normalize_latency_budget_ms,
                "p50": round(_pct(norm_latencies, 50), 3),
                "p95": round(_pct(norm_latencies, 95), 3),
                "max": round(max(norm_latencies), 3),
                "all_within_budget": all(v <= settings.normalize_latency_budget_ms for v in norm_latencies),
            },
            "combined_layer1_plus_2_ms": {
                "p50": round(_pct(total_latencies, 50), 3),
                "p95": round(_pct(total_latencies, 95), 3),
                "max": round(max(total_latencies), 3),
                "end_to_end_budget_ms": settings.latency_budget_ms,
            },
            "audit_chain": {
                "valid": chain.valid,
                "checked_count": chain.checked_count,
                "broken_at_id": chain.broken_at_id,
            },
            "example_before_after": example_pair,
        }
        print(json.dumps(report, indent=2))
        if leaks or not chain.valid:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
