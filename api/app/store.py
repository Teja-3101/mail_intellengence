"""Local SQLite persistent store mirroring api/sql/init.sql (with append-only audit triggers).

Enables running the complete HarborCart application immediately without Docker while
preserving PostgreSQL 16 compatibility (api/sql/init.sql + api/app/models.py).
"""

from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator, Mapping
from uuid import uuid4

from .audit import GENESIS_HASH, build_audit_record, verify_audit_chain
from .config import BASE_DIR, settings

DEFAULT_SQLITE_PATH = BASE_DIR / "data" / "email_ai.db"

_SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS threads (
    id                  TEXT PRIMARY KEY,
    thread_key          TEXT NOT NULL UNIQUE,
    subject_normalized  TEXT NOT NULL,
    participants_json   TEXT NOT NULL DEFAULT '[]',
    message_count       INTEGER NOT NULL DEFAULT 0,
    first_message_at    TEXT,
    latest_message_at   TEXT,
    status              TEXT NOT NULL DEFAULT 'open',
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS emails (
    id                      TEXT PRIMARY KEY,
    receipt_id              TEXT,
    message_id              TEXT NOT NULL UNIQUE,
    content_hash            TEXT NOT NULL,
    raw_sha256              TEXT,
    thread_id               TEXT NOT NULL REFERENCES threads(id),
    in_reply_to             TEXT,
    references_json         TEXT NOT NULL DEFAULT '[]',
    source_channel          TEXT NOT NULL DEFAULT 'webhook',

    sender_email_masked     TEXT NOT NULL,
    sender_name_masked      TEXT,
    sender_domain           TEXT NOT NULL,
    recipient_email         TEXT NOT NULL,

    subject_normalized      TEXT NOT NULL,
    subject_redacted        TEXT NOT NULL,
    body_redacted           TEXT NOT NULL,
    quoted_history_redacted TEXT NOT NULL DEFAULT '',
    short_summary           TEXT,
    extracted_entities_json TEXT NOT NULL DEFAULT '{}',

    pii_summary_json        TEXT NOT NULL DEFAULT '{}',
    has_pii                 INTEGER NOT NULL DEFAULT 0,
    has_html                INTEGER NOT NULL DEFAULT 0,
    quoted_lines_removed    INTEGER NOT NULL DEFAULT 0,
    has_attachments         INTEGER NOT NULL DEFAULT 0,

    auth_status             TEXT NOT NULL DEFAULT 'missing',
    abuse_risk_score        REAL NOT NULL DEFAULT 0.0,
    risk_flags_json         TEXT NOT NULL DEFAULT '[]',
    quarantine_recommended  INTEGER NOT NULL DEFAULT 0,

    is_duplicate            INTEGER NOT NULL DEFAULT 0,
    duplicate_reason        TEXT,
    duplicate_of_email_id   TEXT,
    is_flood_suspected      INTEGER NOT NULL DEFAULT 0,

    received_at             TEXT NOT NULL,
    ingested_at             TEXT NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'queued',

    latency_breakdown_json  TEXT NOT NULL DEFAULT '{}',
    total_processing_ms     REAL,
    ground_truth_json       TEXT,
    created_at              TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_emails_content_hash ON emails(content_hash);
CREATE INDEX IF NOT EXISTS idx_emails_thread_id ON emails(thread_id, received_at);
CREATE INDEX IF NOT EXISTS idx_emails_status ON emails(status);
CREATE INDEX IF NOT EXISTS idx_emails_sender_masked ON emails(sender_email_masked);

CREATE TABLE IF NOT EXISTS attachments (
    id                          TEXT PRIMARY KEY,
    email_id                    TEXT NOT NULL REFERENCES emails(id) ON DELETE CASCADE,
    filename                    TEXT NOT NULL,
    extension                   TEXT NOT NULL,
    mime_type                   TEXT NOT NULL,
    size_bytes                  INTEGER NOT NULL,
    sha256                      TEXT NOT NULL,
    scan_status                 TEXT NOT NULL,
    scan_notes                  TEXT,
    extracted_preview_redacted  TEXT,
    created_at                  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS predictions (
    id                      TEXT PRIMARY KEY,
    email_id                TEXT NOT NULL REFERENCES emails(id) ON DELETE CASCADE,
    model_version           TEXT NOT NULL,
    sender_type             TEXT NOT NULL,
    sender_type_confidence  REAL NOT NULL,
    category                TEXT NOT NULL,
    category_confidence     REAL NOT NULL,
    priority                TEXT NOT NULL,
    priority_confidence     REAL NOT NULL,
    overall_confidence      REAL NOT NULL,
    requires_human_review   INTEGER NOT NULL DEFAULT 0,
    review_reasons_json     TEXT NOT NULL DEFAULT '[]',
    recommended_action      TEXT NOT NULL,
    recommended_queue       TEXT NOT NULL,
    probabilities_json      TEXT NOT NULL DEFAULT '{}',
    explanation_json        TEXT NOT NULL DEFAULT '{}',
    created_at              TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_predictions_email_id ON predictions(email_id);

CREATE TABLE IF NOT EXISTS workflow_runs (
    id              TEXT PRIMARY KEY,
    email_id        TEXT NOT NULL REFERENCES emails(id) ON DELETE CASCADE,
    prediction_id   TEXT,
    target_queue    TEXT NOT NULL,
    action_type     TEXT NOT NULL,
    execution_mode  TEXT NOT NULL,
    status          TEXT NOT NULL,
    payload_json    TEXT NOT NULL DEFAULT '{}',
    executed_by     TEXT,
    executed_at     TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS review_decisions (
    id                  TEXT PRIMARY KEY,
    email_id            TEXT NOT NULL REFERENCES emails(id) ON DELETE CASCADE,
    prediction_id       TEXT,
    reviewer_id         TEXT NOT NULL,
    decision            TEXT NOT NULL,
    final_sender_type   TEXT NOT NULL,
    final_category      TEXT NOT NULL,
    final_priority      TEXT NOT NULL,
    final_action        TEXT NOT NULL,
    final_queue         TEXT NOT NULL,
    reason_note         TEXT NOT NULL,
    decided_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        TEXT NOT NULL UNIQUE,
    event_type      TEXT NOT NULL,
    actor_type      TEXT NOT NULL,
    actor_id        TEXT NOT NULL,
    email_id        TEXT,
    thread_id       TEXT,
    payload_json    TEXT NOT NULL DEFAULT '{}',
    prev_hash       TEXT NOT NULL,
    event_hash      TEXT NOT NULL UNIQUE,
    created_at      TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_update
BEFORE UPDATE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_delete
BEFORE DELETE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only: DELETE is forbidden');
END;
"""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(round((pct / 100.0) * (len(sorted_vals) - 1))))
    return round(sorted_vals[idx], 2)


class LocalEmailStore:
    """Thread-safe per-call SQLite store implementing the full HarborCart data model."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or DEFAULT_SQLITE_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    def reset_database(self) -> None:
        """Delete and recreate the SQLite DB file (for clean synthetic re-seeding)."""
        if self.db_path.exists():
            self.db_path.unlink()
        self._init_schema()

    def email_count(self) -> int:
        with self.connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM emails").fetchone()[0])

    def append_audit(
        self,
        conn: sqlite3.Connection,
        *,
        event_type: str,
        actor_type: str,
        actor_id: str,
        payload: Mapping[str, Any],
        email_id: str | None = None,
        thread_id: str | None = None,
    ) -> dict[str, Any]:
        row = conn.execute("SELECT event_hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = str(row["event_hash"]) if row else GENESIS_HASH
        rec = build_audit_record(
            event_type=event_type,
            actor_type=actor_type,
            actor_id=actor_id,
            payload=payload,
            prev_hash=prev_hash,
            email_id=email_id,
            thread_id=thread_id,
        )
        conn.execute(
            """
            INSERT INTO audit_logs
                (event_id, event_type, actor_type, actor_id, email_id, thread_id,
                 payload_json, prev_hash, event_hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rec["event_id"],
                rec["event_type"],
                rec["actor_type"],
                rec["actor_id"],
                rec["email_id"],
                rec["thread_id"],
                json.dumps(rec["payload"], sort_keys=True),
                rec["prev_hash"],
                rec["event_hash"],
                rec["created_at_iso"],
            ),
        )
        return rec

    def verify_audit_chain(self) -> dict[str, Any]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT id, event_id, event_type, actor_type, actor_id, email_id, thread_id, "
                "payload_json, prev_hash, event_hash, created_at FROM audit_logs ORDER BY id ASC"
            ).fetchall()
        records = [
            {
                "id": int(r["id"]),
                "event_id": r["event_id"],
                "event_type": r["event_type"],
                "actor_type": r["actor_type"],
                "actor_id": r["actor_id"],
                "email_id": r["email_id"],
                "thread_id": r["thread_id"],
                "payload": json.loads(r["payload_json"]),
                "prev_hash": r["prev_hash"],
                "event_hash": r["event_hash"],
                "created_at": r["created_at"],
                "created_at_iso": r["created_at"],
            }
            for r in rows
        ]
        res = verify_audit_chain(records)
        return {
            "valid": res.valid,
            "checked_count": res.checked_count,
            "broken_at_id": res.broken_at_id,
            "reason": res.reason,
        }

    def list_audit_logs(self, *, event_type: str | None = None, email_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if email_id:
            clauses.append("email_id = ?")
            params.append(email_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(limit, 500)))
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM audit_logs {where} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "event_id": r["event_id"],
                "event_type": r["event_type"],
                "actor_type": r["actor_type"],
                "actor_id": r["actor_id"],
                "email_id": r["email_id"],
                "thread_id": r["thread_id"],
                "payload": json.loads(r["payload_json"]),
                "prev_hash": r["prev_hash"],
                "event_hash": r["event_hash"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def get_or_create_thread(
        self,
        conn: sqlite3.Connection,
        *,
        thread_key: str,
        subject_normalized: str,
        participant_masked: str,
        received_at: str,
    ) -> str:
        existing = conn.execute(
            "SELECT id, participants_json, message_count, first_message_at, latest_message_at "
            "FROM threads WHERE thread_key = ?",
            (thread_key,),
        ).fetchone()
        now = _now_iso()
        if existing:
            participants = json.loads(existing["participants_json"])
            if participant_masked not in participants:
                participants.append(participant_masked)
            first_at = min(existing["first_message_at"] or received_at, received_at)
            latest_at = max(existing["latest_message_at"] or received_at, received_at)
            conn.execute(
                """
                UPDATE threads
                SET participants_json = ?, message_count = message_count + 1,
                    first_message_at = ?, latest_message_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (json.dumps(participants), first_at, latest_at, now, existing["id"]),
            )
            return str(existing["id"])

        tid = str(uuid4())
        conn.execute(
            """
            INSERT INTO threads
                (id, thread_key, subject_normalized, participants_json, message_count,
                 first_message_at, latest_message_at, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, 1, ?, ?, 'open', ?, ?)
            """,
            (tid, thread_key, subject_normalized, json.dumps([participant_masked]), received_at, received_at, now, now),
        )
        return tid

    def list_emails(
        self,
        *,
        search: str | None = None,
        status: str | None = None,
        category: str | None = None,
        priority: str | None = None,
        sender_type: str | None = None,
        needs_review: bool | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("e.status = ?")
            params.append(status)
        if category:
            clauses.append("p.category = ?")
            params.append(category)
        if priority:
            clauses.append("p.priority = ?")
            params.append(priority)
        if sender_type:
            clauses.append("p.sender_type = ?")
            params.append(sender_type)
        if needs_review is True:
            clauses.append("e.status = 'pending_review'")
        if search and search.strip():
            like = f"%{search.strip()}%"
            clauses.append("(e.subject_redacted LIKE ? OR e.body_redacted LIKE ? OR e.message_id LIKE ? OR e.sender_domain LIKE ?)")
            params.extend([like, like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        base_join = """
            FROM emails e
            LEFT JOIN threads t ON t.id = e.thread_id
            LEFT JOIN predictions p ON p.id = (
                SELECT p2.id FROM predictions p2 WHERE p2.email_id = e.id ORDER BY p2.created_at DESC LIMIT 1
            )
            LEFT JOIN workflow_runs w ON w.id = (
                SELECT w2.id FROM workflow_runs w2 WHERE w2.email_id = e.id ORDER BY w2.created_at DESC LIMIT 1
            )
        """
        with self.connect() as conn:
            total = int(conn.execute(f"SELECT COUNT(*) {base_join} {where}", params).fetchone()[0])
            rows = conn.execute(
                f"""
                SELECT e.id, e.message_id, e.thread_id, t.thread_key, t.message_count AS thread_count,
                       e.sender_email_masked, e.sender_domain, e.subject_redacted, e.short_summary,
                       e.status, e.has_pii, e.pii_summary_json, e.has_attachments, e.auth_status,
                       e.abuse_risk_score, e.is_duplicate, e.is_flood_suspected, e.received_at,
                       e.total_processing_ms,
                       p.sender_type, p.category, p.priority, p.overall_confidence,
                       p.requires_human_review, p.recommended_queue, p.recommended_action,
                       p.explanation_json,
                       w.status AS workflow_status
                {base_join}
                {where}
                ORDER BY
                    CASE WHEN e.status = 'pending_review' THEN 0 ELSE 1 END,
                    CASE p.priority WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
                    e.received_at DESC
                LIMIT ? OFFSET ?
                """,
                [*params, max(1, min(limit, 200)), max(0, offset)],
            ).fetchall()

        items = []
        for r in rows:
            expl_obj = json.loads(r["explanation_json"]) if r["explanation_json"] else {}
            items.append(
                {
                    "id": r["id"],
                    "message_id": r["message_id"],
                    "thread_id": r["thread_id"],
                    "thread_key": r["thread_key"],
                    "thread_count": int(r["thread_count"] or 1),
                    "sender_email_masked": r["sender_email_masked"],
                    "sender_domain": r["sender_domain"],
                    "subject_redacted": r["subject_redacted"],
                    "short_summary": r["short_summary"],
                    "status": r["status"],
                    "has_pii": bool(r["has_pii"]),
                    "pii_summary": json.loads(r["pii_summary_json"]),
                    "has_attachments": bool(r["has_attachments"]),
                    "auth_status": r["auth_status"],
                    "abuse_risk_score": float(r["abuse_risk_score"]),
                    "is_duplicate": bool(r["is_duplicate"]),
                    "is_flood_suspected": bool(r["is_flood_suspected"]),
                    "received_at": r["received_at"],
                    "total_processing_ms": r["total_processing_ms"],
                    "sender_type": r["sender_type"],
                    "category": r["category"],
                    "department": expl_obj.get("department"),
                    "priority": r["priority"],
                    "priority_score_100": expl_obj.get("priority_score_100"),
                    "overall_confidence": r["overall_confidence"],
                    "requires_human_review": bool(r["requires_human_review"]) if r["requires_human_review"] is not None else False,
                    "recommended_queue": r["recommended_queue"],
                    "recommended_action": r["recommended_action"],
                    "workflow_status": r["workflow_status"],
                }
            )
        return {"total": total, "limit": limit, "offset": offset, "items": items}

    def get_email_detail(self, email_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            e = conn.execute("SELECT * FROM emails WHERE id = ?", (email_id,)).fetchone()
            if not e:
                return None
            thread = conn.execute("SELECT * FROM threads WHERE id = ?", (e["thread_id"],)).fetchone()
            thread_messages = conn.execute(
                "SELECT id, message_id, sender_email_masked, subject_redacted, short_summary, status, received_at, is_duplicate "
                "FROM emails WHERE thread_id = ? ORDER BY received_at ASC",
                (e["thread_id"],),
            ).fetchall()
            attachments = conn.execute(
                "SELECT * FROM attachments WHERE email_id = ? ORDER BY created_at ASC",
                (email_id,),
            ).fetchall()
            predictions = conn.execute(
                "SELECT * FROM predictions WHERE email_id = ? ORDER BY created_at DESC",
                (email_id,),
            ).fetchall()
            workflows = conn.execute(
                "SELECT * FROM workflow_runs WHERE email_id = ? ORDER BY created_at DESC",
                (email_id,),
            ).fetchall()
            reviews = conn.execute(
                "SELECT * FROM review_decisions WHERE email_id = ? ORDER BY decided_at DESC",
                (email_id,),
            ).fetchall()
            audits = conn.execute(
                "SELECT * FROM audit_logs WHERE email_id = ? ORDER BY id ASC",
                (email_id,),
            ).fetchall()

        return {
            "id": e["id"],
            "receipt_id": e["receipt_id"],
            "message_id": e["message_id"],
            "content_hash": e["content_hash"],
            "raw_sha256": e["raw_sha256"],
            "source_channel": e["source_channel"],
            "sender_email_masked": e["sender_email_masked"],
            "sender_name_masked": e["sender_name_masked"],
            "sender_domain": e["sender_domain"],
            "recipient_email": e["recipient_email"],
            "subject_normalized": e["subject_normalized"],
            "subject_redacted": e["subject_redacted"],
            "body_redacted": e["body_redacted"],
            "quoted_history_redacted": e["quoted_history_redacted"],
            "short_summary": e["short_summary"],
            "extracted_entities": json.loads(e["extracted_entities_json"]),
            "pii_summary": json.loads(e["pii_summary_json"]),
            "has_pii": bool(e["has_pii"]),
            "has_html": bool(e["has_html"]),
            "quoted_lines_removed": int(e["quoted_lines_removed"]),
            "has_attachments": bool(e["has_attachments"]),
            "auth_status": e["auth_status"],
            "abuse_risk_score": float(e["abuse_risk_score"]),
            "risk_flags": json.loads(e["risk_flags_json"]),
            "quarantine_recommended": bool(e["quarantine_recommended"]),
            "is_duplicate": bool(e["is_duplicate"]),
            "duplicate_reason": e["duplicate_reason"],
            "duplicate_of_email_id": e["duplicate_of_email_id"],
            "is_flood_suspected": bool(e["is_flood_suspected"]),
            "received_at": e["received_at"],
            "ingested_at": e["ingested_at"],
            "status": e["status"],
            "latency_breakdown_ms": json.loads(e["latency_breakdown_json"]),
            "total_processing_ms": e["total_processing_ms"],
            "ground_truth": json.loads(e["ground_truth_json"]) if e["ground_truth_json"] else None,
            "thread": {
                "id": thread["id"],
                "thread_key": thread["thread_key"],
                "subject_normalized": thread["subject_normalized"],
                "message_count": int(thread["message_count"]),
                "participants": json.loads(thread["participants_json"]),
                "messages": [dict(m) for m in thread_messages],
            },
            "attachments": [
                {
                    "id": a["id"],
                    "filename": a["filename"],
                    "extension": a["extension"],
                    "mime_type": a["mime_type"],
                    "size_bytes": int(a["size_bytes"]),
                    "sha256": a["sha256"],
                    "scan_status": a["scan_status"],
                    "scan_notes": a["scan_notes"],
                    "extracted_preview_redacted": a["extracted_preview_redacted"],
                }
                for a in attachments
            ],
            "predictions": [
                {
                    "id": p["id"],
                    "model_version": p["model_version"],
                    "sender_type": p["sender_type"],
                    "sender_type_confidence": float(p["sender_type_confidence"]),
                    "category": p["category"],
                    "category_confidence": float(p["category_confidence"]),
                    "priority": p["priority"],
                    "priority_confidence": float(p["priority_confidence"]),
                    "overall_confidence": float(p["overall_confidence"]),
                    "requires_human_review": bool(p["requires_human_review"]),
                    "review_reasons": json.loads(p["review_reasons_json"]),
                    "recommended_action": p["recommended_action"],
                    "recommended_queue": p["recommended_queue"],
                    "probabilities": json.loads(p["probabilities_json"]),
                    "explanation": json.loads(p["explanation_json"]),
                    "created_at": p["created_at"],
                }
                for p in predictions
            ],
            "workflow_runs": [
                {
                    "id": w["id"],
                    "target_queue": w["target_queue"],
                    "action_type": w["action_type"],
                    "execution_mode": w["execution_mode"],
                    "status": w["status"],
                    "payload": json.loads(w["payload_json"]),
                    "executed_by": w["executed_by"],
                    "executed_at": w["executed_at"],
                    "created_at": w["created_at"],
                }
                for w in workflows
            ],
            "review_decisions": [dict(r) for r in reviews],
            "audit_logs": [
                {
                    "id": int(a["id"]),
                    "event_id": a["event_id"],
                    "event_type": a["event_type"],
                    "actor_type": a["actor_type"],
                    "actor_id": a["actor_id"],
                    "payload": json.loads(a["payload_json"]),
                    "prev_hash": a["prev_hash"],
                    "event_hash": a["event_hash"],
                    "created_at": a["created_at"],
                }
                for a in audits
            ],
        }

    def record_human_review(
        self,
        email_id: str,
        *,
        reviewer_id: str,
        decision: str,
        final_sender_type: str,
        final_category: str,
        final_priority: str,
        final_action: str,
        final_queue: str,
        reason_note: str,
    ) -> dict[str, Any]:
        now = _now_iso()
        with self.connect() as conn:
            email_row = conn.execute("SELECT id, thread_id FROM emails WHERE id = ?", (email_id,)).fetchone()
            if not email_row:
                raise KeyError("Email not found")
            pred_row = conn.execute(
                "SELECT id FROM predictions WHERE email_id = ? ORDER BY created_at DESC LIMIT 1",
                (email_id,),
            ).fetchone()
            pred_id = str(pred_row["id"]) if pred_row else None
            review_id = str(uuid4())

            conn.execute(
                """
                INSERT INTO review_decisions
                    (id, email_id, prediction_id, reviewer_id, decision,
                     final_sender_type, final_category, final_priority,
                     final_action, final_queue, reason_note, decided_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    review_id,
                    email_id,
                    pred_id,
                    reviewer_id,
                    decision,
                    final_sender_type,
                    final_category,
                    final_priority,
                    final_action,
                    final_queue,
                    reason_note,
                    now,
                ),
            )

            exec_mode = "human_approved" if decision == "approved" else "human_overridden"
            wf_status = "cancelled" if decision == "dismissed" else "executed"
            conn.execute(
                "UPDATE emails SET status = ? WHERE id = ?",
                ("resolved" if decision == "dismissed" else "reviewed", email_id),
            )
            conn.execute(
                """
                INSERT INTO workflow_runs
                    (id, email_id, prediction_id, target_queue, action_type, execution_mode,
                     status, payload_json, executed_by, executed_at, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid4()),
                    email_id,
                    pred_id,
                    final_queue,
                    final_action,
                    exec_mode,
                    wf_status,
                    json.dumps({"decision": decision, "reason_note": reason_note}),
                    reviewer_id,
                    now,
                    now,
                    now,
                ),
            )
            self.append_audit(
                conn,
                event_type=f"review.{decision}",
                actor_type="human",
                actor_id=reviewer_id,
                email_id=email_id,
                thread_id=str(email_row["thread_id"]),
                payload={
                    "review_id": review_id,
                    "decision": decision,
                    "final_sender_type": final_sender_type,
                    "final_category": final_category,
                    "final_priority": final_priority,
                    "final_queue": final_queue,
                    "final_action": final_action,
                    "reason_note": reason_note,
                },
            )

        return self.get_email_detail(email_id) or {}

    def get_dashboard_metrics(self) -> dict[str, Any]:
        with self.connect() as conn:
            emails = conn.execute(
                "SELECT status, has_pii, pii_summary_json, has_attachments, is_duplicate, "
                "is_flood_suspected, auth_status, abuse_risk_score, total_processing_ms "
                "FROM emails"
            ).fetchall()
            preds = conn.execute(
                """
                SELECT p.sender_type, p.category, p.priority, p.overall_confidence, p.requires_human_review
                FROM predictions p
                INNER JOIN (
                    SELECT email_id, MAX(created_at) AS max_ts FROM predictions GROUP BY email_id
                ) latest ON latest.email_id = p.email_id AND latest.max_ts = p.created_at
                """
            ).fetchall()
            flagged_atts = int(
                conn.execute("SELECT COUNT(*) FROM attachments WHERE scan_status != 'clean'").fetchone()[0]
            )
            thread_count = int(conn.execute("SELECT COUNT(*) FROM threads").fetchone()[0])

        total = len(emails)
        status_counts = Counter(r["status"] for r in emails)
        sender_counts = Counter(r["sender_type"] for r in preds)
        category_counts = Counter(r["category"] for r in preds)
        priority_counts = Counter(r["priority"] for r in preds)
        pii_totals: Counter[str] = Counter()
        for r in emails:
            pii_totals.update(json.loads(r["pii_summary_json"]))

        latencies = sorted(float(r["total_processing_ms"]) for r in emails if r["total_processing_ms"] is not None)
        conf_bins = {"<0.55": 0, "0.55–0.74": 0, "0.75–0.89": 0, "0.90–1.00": 0}
        for r in preds:
            c = float(r["overall_confidence"])
            if c < 0.55:
                conf_bins["<0.55"] += 1
            elif c < 0.75:
                conf_bins["0.55–0.74"] += 1
            elif c < 0.90:
                conf_bins["0.75–0.89"] += 1
            else:
                conf_bins["0.90–1.00"] += 1

        auto_routed = status_counts.get("auto_routed", 0)
        duplicates = sum(1 for r in emails if r["is_duplicate"])
        non_dup = max(1, total - duplicates)
        audit_status = self.verify_audit_chain()

        return {
            "total_emails": total,
            "unique_threads": thread_count,
            "pending_review": status_counts.get("pending_review", 0),
            "auto_routed": auto_routed,
            "auto_routed_pct": round((auto_routed / non_dup) * 100, 1) if total else 0.0,
            "reviewed": status_counts.get("reviewed", 0) + status_counts.get("resolved", 0),
            "duplicates_caught": duplicates,
            "flood_flagged": sum(1 for r in emails if r["is_flood_suspected"]),
            "emails_with_pii": sum(1 for r in emails if r["has_pii"]),
            "pii_entities_masked": sum(pii_totals.values()),
            "pii_entity_breakdown": dict(sorted(pii_totals.items())),
            "flagged_attachments": flagged_atts,
            "high_risk_emails": sum(1 for r in emails if float(r["abuse_risk_score"]) >= 0.30),
            "latency_budget_ms": settings.latency_budget_ms,
            "latency_p50_ms": _percentile(latencies, 50),
            "latency_p95_ms": _percentile(latencies, 95),
            "latency_max_ms": round(max(latencies), 2) if latencies else 0.0,
            "all_within_budget": all(v <= settings.latency_budget_ms for v in latencies) if latencies else True,
            "confidence_threshold": settings.confidence_threshold,
            "status_counts": dict(sorted(status_counts.items())),
            "sender_type_counts": dict(sorted(sender_counts.items())),
            "category_counts": dict(sorted(category_counts.items())),
            "priority_counts": dict(sorted(priority_counts.items())),
            "confidence_histogram": conf_bins,
            "audit_chain": audit_status,
            "storage_mode": "sqlite_local (PostgreSQL schema ready at api/sql/init.sql)",
        }
