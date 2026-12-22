"""Immutable, hash-chained audit logging utilities with PII-safe payload guards.

Core hashing and verification helpers are stdlib-only so they can be unit-tested
without a running database or extra packages.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Iterable, Mapping
from uuid import UUID, uuid4

GENESIS_HASH = "0" * 64

# Keys that must never appear in audit payloads to preserve PII safety.
FORBIDDEN_PII_KEYS: frozenset[str] = frozenset(
    {
        "raw_body",
        "body_raw",
        "body",
        "raw_subject",
        "subject_raw",
        "sender_email",
        "raw_sender_email",
        "phone",
        "phone_number",
        "card_number",
        "credit_card",
        "ssn",
        "password",
        "address",
        "shipping_address",
    }
)


@dataclass(frozen=True)
class AuditVerificationResult:
    valid: bool
    checked_count: int
    broken_at_id: int | None = None
    reason: str | None = None


COUNT_MAP_KEYS: frozenset[str] = frozenset({"pii_counts", "pii_summary", "expected_pii_entities"})


def assert_pii_safe_payload(
    payload: Mapping[str, Any],
    _path: str = "payload",
    _allow_int_counts: bool = False,
) -> None:
    """Recursively verify that an audit payload contains no forbidden raw-PII fields.

    Integer counts inside aggregate maps (``pii_counts``, ``pii_summary``,
    ``expected_pii_entities``) are allowed because they record entity totals only.
    """
    for key, value in payload.items():
        normalized = str(key).strip().lower()
        is_safe_count = (
            _allow_int_counts
            and isinstance(value, int)
            and not isinstance(value, bool)
        )
        if normalized in FORBIDDEN_PII_KEYS and not is_safe_count:
            raise ValueError(f"Unsafe PII key rejected in audit log: {_path}.{key}")
        if isinstance(value, Mapping):
            assert_pii_safe_payload(
                value,
                f"{_path}.{key}",
                _allow_int_counts=normalized in COUNT_MAP_KEYS,
            )
        elif isinstance(value, list):
            for idx, item in enumerate(value):
                if isinstance(item, Mapping):
                    assert_pii_safe_payload(item, f"{_path}.{key}[{idx}]")


def canonical_json(data: Mapping[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def compute_event_hash(
    *,
    event_id: str,
    event_type: str,
    actor_type: str,
    actor_id: str,
    email_id: str | None,
    thread_id: str | None,
    payload: Mapping[str, Any],
    prev_hash: str,
    created_at_iso: str,
) -> str:
    """Compute deterministic SHA-256 hash linking this event to prev_hash."""
    envelope = {
        "event_id": event_id,
        "event_type": event_type,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "email_id": email_id,
        "thread_id": thread_id,
        "payload": payload,
        "prev_hash": prev_hash,
        "created_at": created_at_iso,
    }
    return hashlib.sha256(canonical_json(envelope).encode("utf-8")).hexdigest()


def build_audit_record(
    *,
    event_type: str,
    actor_type: str,
    actor_id: str,
    payload: Mapping[str, Any],
    prev_hash: str = GENESIS_HASH,
    email_id: UUID | str | None = None,
    thread_id: UUID | str | None = None,
    event_id: UUID | str | None = None,
    created_at: datetime | None = None,
) -> dict[str, Any]:
    """Validate payload PII safety and build a hash-chained audit log record dict."""
    assert_pii_safe_payload(payload)
    eid = str(event_id or uuid4())
    em_id = str(email_id) if email_id is not None else None
    th_id = str(thread_id) if thread_id is not None else None
    ts = (created_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    ts_iso = ts.isoformat()

    event_hash = compute_event_hash(
        event_id=eid,
        event_type=event_type,
        actor_type=actor_type,
        actor_id=actor_id,
        email_id=em_id,
        thread_id=th_id,
        payload=payload,
        prev_hash=prev_hash,
        created_at_iso=ts_iso,
    )
    return {
        "event_id": eid,
        "event_type": event_type,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "email_id": em_id,
        "thread_id": th_id,
        "payload": dict(payload),
        "prev_hash": prev_hash,
        "event_hash": event_hash,
        "created_at": ts,
        "created_at_iso": ts_iso,
    }


def verify_audit_chain(records: Iterable[Mapping[str, Any]]) -> AuditVerificationResult:
    """Verify hash-chain continuity and integrity across ordered audit records."""
    expected_prev = GENESIS_HASH
    count = 0

    for row in records:
        count += 1
        row_id = row.get("id")
        if row.get("prev_hash") != expected_prev:
            return AuditVerificationResult(
                valid=False,
                checked_count=count,
                broken_at_id=row_id,
                reason="prev_hash mismatch (possible deletion or reordering)",
            )

        created_at = row["created_at"]
        created_at_iso = (
            row["created_at_iso"]
            if "created_at_iso" in row
            else (
                created_at.astimezone(timezone.utc).isoformat()
                if isinstance(created_at, datetime)
                else str(created_at)
            )
        )
        recomputed = compute_event_hash(
            event_id=str(row["event_id"]),
            event_type=str(row["event_type"]),
            actor_type=str(row["actor_type"]),
            actor_id=str(row["actor_id"]),
            email_id=str(row["email_id"]) if row.get("email_id") is not None else None,
            thread_id=str(row["thread_id"]) if row.get("thread_id") is not None else None,
            payload=row["payload"],
            prev_hash=str(row["prev_hash"]),
            created_at_iso=created_at_iso,
        )
        if row.get("event_hash") != recomputed:
            return AuditVerificationResult(
                valid=False,
                checked_count=count,
                broken_at_id=row_id,
                reason="event_hash mismatch (possible payload tampering)",
            )

        expected_prev = recomputed

    return AuditVerificationResult(valid=True, checked_count=count)


def append_audit_event(
    db: Any,
    *,
    event_type: str,
    actor_type: str,
    actor_id: str,
    payload: Mapping[str, Any],
    email_id: UUID | None = None,
    thread_id: UUID | None = None,
) -> Any:
    """Append a hash-chained row into PostgreSQL audit_logs within the caller's session."""
    from sqlalchemy import select
    from .models import AuditLog

    latest_hash = (
        db.execute(select(AuditLog.event_hash).order_by(AuditLog.id.desc()).limit(1)).scalar_one_or_none()
        or GENESIS_HASH
    )
    record = build_audit_record(
        event_type=event_type,
        actor_type=actor_type,
        actor_id=actor_id,
        payload=payload,
        prev_hash=latest_hash,
        email_id=email_id,
        thread_id=thread_id,
    )
    row = AuditLog(
        event_id=UUID(record["event_id"]),
        event_type=record["event_type"],
        actor_type=record["actor_type"],
        actor_id=record["actor_id"],
        email_id=email_id,
        thread_id=thread_id,
        payload=record["payload"],
        prev_hash=record["prev_hash"],
        event_hash=record["event_hash"],
        created_at=record["created_at"],
    )
    db.add(row)
    db.flush()
    return row
