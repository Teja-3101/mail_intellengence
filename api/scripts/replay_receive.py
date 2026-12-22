#!/usr/bin/env python3
"""Replay all 360 sample emails through Layer 1 (`receive email`) and verify invariants.

Uses an isolated temp spool directory by default so the repo stays clean.
Pass `--persist` to write into `data/spool` for manual inspection.

Run:
    python api/scripts/replay_receive.py
    python api/scripts/replay_receive.py --persist
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.audit import verify_audit_chain  # noqa: E402
from app.config import settings  # noqa: E402
from app.receive import FileReceiptStore, parse_envelope_dict, receive_email  # noqa: E402


class _LocalQueueBuffer:
    """In-memory stand-in for Redis when replaying locally without Docker."""

    def __init__(self) -> None:
        self.items: list[dict] = []

    def lpush(self, key: str, value: str) -> int:
        self.items.append(json.loads(value))
        return len(self.items)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(round((pct / 100.0) * (len(sorted_vals) - 1))))
    return sorted_vals[idx]


def run_replay(spool_dir: Path) -> dict:
    samples = json.loads((REPO_ROOT / "data" / "sample_emails.json").read_text(encoding="utf-8"))
    store = FileReceiptStore(spool_dir)
    queue_buf = _LocalQueueBuffer()

    status_counts: Counter[str] = Counter()
    rejection_counts: Counter[str] = Counter()
    latencies: list[float] = []
    example_accepted = None
    example_rejected = None

    for raw in samples:
        env = parse_envelope_dict(raw, default_source="sample_seed")
        res, _http = receive_email(env, store=store, redis_client=queue_buf)
        status_counts[res.status] += 1
        latencies.append(res.receive_latency_ms)
        if res.rejection_reasons:
            rejection_counts.update(res.rejection_reasons)
            if example_rejected is None:
                example_rejected = res.to_dict()
        elif example_accepted is None:
            example_accepted = res.to_dict()

    audit_rows = [
        json.loads(line)
        for line in store.audit_log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    chain = verify_audit_chain(audit_rows)

    # Confirm zero raw email bodies leaked into any audit record
    audit_blob = "\n".join(json.dumps(r) for r in audit_rows)
    pii_leak_detected = any(s["body"] in audit_blob for s in samples)

    latencies.sort()
    return {
        "total_replayed": len(samples),
        "status_counts": dict(sorted(status_counts.items())),
        "rejection_reason_counts": dict(sorted(rejection_counts.items())),
        "queued_pointer_jobs": len(queue_buf.items),
        "latency_ms": {
            "budget_ms": settings.receive_latency_budget_ms,
            "p50": round(_percentile(latencies, 50), 3),
            "p95": round(_percentile(latencies, 95), 3),
            "max": round(max(latencies) if latencies else 0.0, 3),
            "all_within_budget": all(v <= settings.receive_latency_budget_ms for v in latencies),
        },
        "audit_chain": {
            "valid": chain.valid,
            "checked_count": chain.checked_count,
            "broken_at_id": chain.broken_at_id,
            "raw_body_leak_detected": pii_leak_detected,
        },
        "spool_dir": str(spool_dir),
        "example_accepted": example_accepted,
        "example_rejected": example_rejected,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay sample_emails.json through Layer 1 (receive).")
    parser.add_argument("--persist", action="store_true", help="Write receipts into data/spool instead of a temp dir.")
    args = parser.parse_args()

    if args.persist:
        target = REPO_ROOT / "data" / "spool"
        if target.exists():
            raise SystemExit(f"{target} already exists; remove it first or run without --persist.")
        report = run_replay(target)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            report = run_replay(Path(tmp))

    print(json.dumps(report, indent=2))
    if not report["audit_chain"]["valid"] or report["audit_chain"]["raw_body_leak_detected"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
