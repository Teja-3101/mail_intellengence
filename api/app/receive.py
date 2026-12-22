"""Layer 1: Receive Email — transport admission, immutable spool capture, and enqueue.

Strictly scoped to receiving raw emails and handing off a clean pointer job to
the next layer (`normalize`). This module intentionally does NOT:
- normalize HTML/quotes, redact PII, or resolve threads
- run SPF/DKIM/DMARC/phishing or malware checks
- deduplicate content or rate-limit senders
- classify, extract entities, predict priority, explain, or route workflows

Core logic is stdlib-only so it can be unit-tested without pip dependencies.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
import base64
import hashlib
import json
from pathlib import Path
import re
import time
from typing import Any, Mapping, Protocol, Sequence
from uuid import uuid4

from .audit import GENESIS_HASH, append_audit_event, build_audit_record
from .config import settings
from .enums import ActorType, AuditEventType
from .queue import enqueue_email_job

ALLOWED_SOURCE_CHANNELS: frozenset[str] = frozenset(
    {"webhook", "smtp_relay", "manual_test", "sample_seed"}
)
PASS_THROUGH_AUTH_HEADERS: tuple[str, ...] = (
    "authentication-results",
    "received-spf",
    "dkim-signature",
    "arc-authentication-results",
    "return-path",
)
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_BASIC_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_CTRL_CHARS_RE = re.compile(r"[\x00\r\n]")


@dataclass(frozen=True)
class ReceivedAttachmentMeta:
    filename: str
    mime_type: str
    size_bytes: int
    sha256: str
    extracted_preview: str | None = None
    content_base64: str | None = None


@dataclass(frozen=True)
class ReceivedEmailEnvelope:
    message_id: str
    sender_email: str
    recipient_email: str
    subject: str
    body: str
    received_at: str
    source_channel: str = "webhook"
    sender_name: str | None = None
    thread_key: str | None = None
    in_reply_to: str | None = None
    references: tuple[str, ...] = ()
    auth_headers: dict[str, str] = field(default_factory=dict)
    attachments: tuple[ReceivedAttachmentMeta, ...] = ()
    labels: dict[str, Any] | None = None


@dataclass(frozen=True)
class ReceiveResult:
    receipt_id: str | None
    message_id: str
    status: str  # "accepted" | "accepted_unbuffered" | "rejected"
    source_channel: str
    raw_sha256: str | None
    raw_byte_size: int
    sender_domain: str | None
    recipient_email: str
    attachment_count: int
    total_attachment_bytes: int
    spool_path: str | None
    queue_name: str | None
    queue_position: int | None
    queue_warning: str | None
    audit_event_id: str | None
    audit_event_hash: str | None
    received_at: str
    ingested_at: str
    receive_latency_ms: float
    within_latency_budget: bool
    rejection_reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class RawReceiptStore(Protocol):
    """Storage boundary so local file spooling can later swap to S3 or Postgres bytea."""

    def save_raw(self, receipt_id: str, envelope_dict: Mapping[str, Any]) -> str: ...
    def load_raw(self, receipt_id: str) -> dict[str, Any]: ...


class FileReceiptStore:
    """Atomic local JSON spool for immutable raw received envelopes."""

    def __init__(self, root_dir: Path | None = None) -> None:
        self.root_dir = Path(root_dir or settings.spool_dir)
        self.raw_dir = self.root_dir / "raw"
        self.meta_dir = self.root_dir / "meta"
        self.audit_log_path = self.root_dir / "receive_audit.jsonl"

    def _ensure_dirs(self) -> None:
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        self.meta_dir.mkdir(parents=True, exist_ok=True)

    def _safe_id(self, receipt_id: str) -> str:
        if not receipt_id or "/" in receipt_id or "\\" in receipt_id or ".." in receipt_id:
            raise ValueError("Invalid receipt_id")
        return receipt_id

    def save_raw(self, receipt_id: str, envelope_dict: Mapping[str, Any]) -> str:
        self._ensure_dirs()
        rid = self._safe_id(receipt_id)
        target = self.raw_dir / f"{rid}.json"
        if target.exists():
            raise FileExistsError(f"Immutable receipt already exists: {rid}")
        tmp = self.raw_dir / f".{rid}.tmp"
        tmp.write_text(json.dumps(envelope_dict, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(target)
        return str(target)

    def save_meta(self, receipt_id: str, result_dict: Mapping[str, Any]) -> str:
        self._ensure_dirs()
        rid = self._safe_id(receipt_id)
        target = self.meta_dir / f"{rid}.json"
        tmp = self.meta_dir / f".{rid}.tmp"
        tmp.write_text(json.dumps(result_dict, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(target)
        return str(target)

    def load_raw(self, receipt_id: str) -> dict[str, Any]:
        rid = self._safe_id(receipt_id)
        target = self.raw_dir / f"{rid}.json"
        return json.loads(target.read_text(encoding="utf-8"))

    def load_meta(self, receipt_id: str) -> dict[str, Any]:
        rid = self._safe_id(receipt_id)
        target = self.meta_dir / f"{rid}.json"
        return json.loads(target.read_text(encoding="utf-8"))

    def list_meta(self, limit: int = 50) -> list[dict[str, Any]]:
        """List recent PII-safe receipt metadata records (newest first)."""
        if not self.meta_dir.exists():
            return []
        files = sorted(
            (p for p in self.meta_dir.glob("*.json") if not p.name.startswith(".")),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )[: max(1, min(limit, 200))]
        return [json.loads(p.read_text(encoding="utf-8")) for p in files]

    def append_local_audit(
        self,
        *,
        event_type: str,
        actor_type: str,
        actor_id: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Append hash-chained PII-safe audit entry to local JSONL when Postgres DB is omitted."""
        self._ensure_dirs()
        prev_hash = GENESIS_HASH
        if self.audit_log_path.exists():
            lines = [ln for ln in self.audit_log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if lines:
                prev_hash = json.loads(lines[-1])["event_hash"]
        rec = build_audit_record(
            event_type=event_type,
            actor_type=actor_type,
            actor_id=actor_id,
            payload=payload,
            prev_hash=prev_hash,
        )
        serializable = dict(rec)
        serializable["created_at"] = rec["created_at_iso"]
        with self.audit_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(serializable, sort_keys=True) + "\n")
        return serializable


def parse_eml_bytes(
    raw_bytes: bytes,
    *,
    source_channel: str = "smtp_relay",
) -> ReceivedEmailEnvelope:
    """Parse raw RFC 5322 (.eml) bytes into a ReceivedEmailEnvelope WITHOUT normalizing content.

    Preserves raw body text, thread headers, auth headers (pass-through only for Layer 3),
    and attachment metadata/SHA-256 checksums.
    """
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    assert isinstance(msg, EmailMessage)

    sender_pairs = getaddresses(msg.get_all("From", []))
    sender_name = sender_pairs[0][0] or None if sender_pairs else None
    sender_email = sender_pairs[0][1] if sender_pairs else ""

    recipient_pairs = getaddresses(msg.get_all("To", []))
    recipient_email = recipient_pairs[0][1] if recipient_pairs else ""

    raw_date = msg.get("Date")
    if raw_date:
        try:
            received_at = parsedate_to_datetime(raw_date).astimezone(timezone.utc).isoformat()
        except (TypeError, ValueError):
            received_at = raw_date
    else:
        received_at = ""

    raw_refs = msg.get("References", "")
    references = tuple(tok.strip() for tok in raw_refs.split() if tok.strip())

    # Pass through auth headers untouched — Layer 3 evaluates them.
    auth_headers: dict[str, str] = {}
    for hdr in PASS_THROUGH_AUTH_HEADERS:
        val = msg.get(hdr)
        if val:
            auth_headers[hdr] = str(val)

    # Extract raw body verbatim (do not strip HTML or quoted replies — that is Layer 2).
    body_text = ""
    attachments: list[ReceivedAttachmentMeta] = []

    if msg.is_multipart():
        text_parts: list[str] = []
        html_parts: list[str] = []
        for part in msg.walk():
            if part.is_multipart():
                continue
            disposition = (part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            if disposition == "attachment" or filename:
                payload_bytes = part.get_payload(decode=True) or b""
                attachments.append(
                    ReceivedAttachmentMeta(
                        filename=filename or "unnamed_attachment",
                        mime_type=part.get_content_type(),
                        size_bytes=len(payload_bytes),
                        sha256=hashlib.sha256(payload_bytes).hexdigest(),
                        extracted_preview=None,
                        content_base64=base64.b64encode(payload_bytes).decode("ascii")
                        if len(payload_bytes) <= settings.max_attachment_bytes
                        else None,
                    )
                )
            elif part.get_content_type() == "text/plain":
                text_parts.append(part.get_content())
            elif part.get_content_type() == "text/html":
                html_parts.append(part.get_content())
        body_text = "\n".join(text_parts) if text_parts else "\n".join(html_parts)
    else:
        content = msg.get_content()
        body_text = content if isinstance(content, str) else ""

    return ReceivedEmailEnvelope(
        message_id=str(msg.get("Message-ID", "") or "").strip(),
        sender_email=sender_email,
        sender_name=sender_name,
        recipient_email=recipient_email,
        subject=str(msg.get("Subject", "") or ""),
        body=body_text,
        received_at=received_at,
        source_channel=source_channel,
        in_reply_to=(str(msg.get("In-Reply-To")).strip() if msg.get("In-Reply-To") else None),
        references=references,
        auth_headers=auth_headers,
        attachments=tuple(attachments),
    )


def parse_envelope_dict(raw: Mapping[str, Any], *, default_source: str = "webhook") -> ReceivedEmailEnvelope:
    """Convert a JSON/dict payload (including records from data/sample_emails.json) into an envelope."""
    parsed_atts: list[ReceivedAttachmentMeta] = []
    for a in raw.get("attachments") or []:
        b64 = a.get("content_base64")
        raw_sha = str(a.get("sha256", ""))
        raw_size = a.get("size_bytes")
        if b64 and not raw_sha:
            try:
                decoded = base64.b64decode(b64, validate=True)
                raw_sha = hashlib.sha256(decoded).hexdigest()
                if raw_size is None:
                    raw_size = len(decoded)
            except Exception:
                raw_sha = ""
        parsed_atts.append(
            ReceivedAttachmentMeta(
                filename=str(a.get("filename", "")),
                mime_type=str(a.get("mime_type", "")),
                size_bytes=int(-1 if raw_size is None else raw_size),
                sha256=raw_sha,
                extracted_preview=a.get("extracted_preview"),
                content_base64=b64,
            )
        )
    attachments = tuple(parsed_atts)
    return ReceivedEmailEnvelope(
        message_id=str(raw.get("message_id", "")),
        sender_email=str(raw.get("sender_email", "")),
        recipient_email=str(raw.get("recipient_email", "")),
        subject=str(raw.get("subject", "")),
        body=str(raw.get("body", "")),
        received_at=str(raw.get("received_at", "")),
        source_channel=str(raw.get("source_channel") or default_source),
        sender_name=raw.get("sender_name"),
        thread_key=raw.get("thread_key"),
        in_reply_to=raw.get("in_reply_to"),
        references=tuple(str(r) for r in (raw.get("references") or [])),
        auth_headers=dict(raw.get("auth_headers") or {}),
        attachments=attachments,
        labels=raw.get("labels"),
    )


def _extract_domain(email_addr: str) -> str | None:
    if "@" not in email_addr:
        return None
    return email_addr.rsplit("@", 1)[1].strip().lower() or None


def _compute_raw_sha256(envelope_dict: Mapping[str, Any]) -> str:
    canonical = json.dumps(envelope_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_admission(
    envelope: ReceivedEmailEnvelope,
    *,
    raw_byte_size: int,
    allowed_recipient_domains: Sequence[str] | None = None,
    max_raw_email_bytes: int | None = None,
    max_subject_chars: int | None = None,
    max_body_chars: int | None = None,
    max_attachments: int | None = None,
    max_attachment_bytes: int | None = None,
) -> tuple[list[str], int]:
    """Validate strictly transport-level admission rules.

    Returns (rejection_reasons, http_status_hint).
    """
    reasons: list[str] = []
    status_hint = 422

    allowed_domains = {
        d.lower() for d in (allowed_recipient_domains or settings.allowed_recipient_domains)
    }
    raw_limit = max_raw_email_bytes or settings.max_raw_email_bytes
    subj_limit = max_subject_chars or settings.max_subject_chars
    body_limit = max_body_chars or settings.max_body_chars
    att_count_limit = max_attachments or settings.max_attachments_per_email
    att_size_limit = max_attachment_bytes or settings.max_attachment_bytes

    if envelope.source_channel not in ALLOWED_SOURCE_CHANNELS:
        reasons.append(f"invalid_source_channel:{envelope.source_channel}")
    if not envelope.message_id.strip():
        reasons.append("missing_message_id")
    elif _CTRL_CHARS_RE.search(envelope.message_id):
        reasons.append("message_id_contains_control_chars")
    if not _BASIC_EMAIL_RE.match(envelope.sender_email.strip()):
        reasons.append("invalid_sender_email_format")
    if not _BASIC_EMAIL_RE.match(envelope.recipient_email.strip()):
        reasons.append("invalid_recipient_email_format")
    else:
        recip_domain = _extract_domain(envelope.recipient_email)
        if recip_domain not in allowed_domains:
            reasons.append(f"recipient_domain_not_allowed:{recip_domain}")

    if not envelope.subject.strip():
        reasons.append("missing_subject")
    elif len(envelope.subject) > subj_limit:
        reasons.append(f"subject_exceeds_{subj_limit}_chars")
        status_hint = 413

    if not envelope.body.strip():
        reasons.append("missing_body")
    elif len(envelope.body) > body_limit:
        reasons.append(f"body_exceeds_{body_limit}_chars")
        status_hint = 413

    try:
        datetime.fromisoformat(envelope.received_at.replace("Z", "+00:00"))
    except ValueError:
        reasons.append("invalid_received_at_iso8601")

    if raw_byte_size > raw_limit:
        reasons.append(f"raw_envelope_exceeds_{raw_limit}_bytes")
        status_hint = 413

    if len(envelope.attachments) > att_count_limit:
        reasons.append(f"attachment_count_exceeds_{att_count_limit}")
        status_hint = 413

    for idx, att in enumerate(envelope.attachments):
        fname = att.filename
        if not fname.strip():
            reasons.append(f"attachment_{idx}_missing_filename")
        elif "/" in fname or "\\" in fname or ".." in fname or _CTRL_CHARS_RE.search(fname):
            reasons.append(f"attachment_{idx}_unsafe_filename_path")
        if att.size_bytes < 0:
            reasons.append(f"attachment_{idx}_negative_size")
        elif att.size_bytes > att_size_limit:
            reasons.append(f"attachment_{idx}_exceeds_{att_size_limit}_bytes")
            status_hint = 413
        if not _SHA256_RE.match(att.sha256):
            reasons.append(f"attachment_{idx}_invalid_sha256")

    return reasons, status_hint


def receive_email(
    envelope: ReceivedEmailEnvelope,
    *,
    store: FileReceiptStore | None = None,
    redis_client: Any | None = None,
    db_session: Any | None = None,
    queue_name: str | None = None,
    latency_budget_ms: float | None = None,
) -> tuple[ReceiveResult, int]:
    """Execute Layer 1 (`receive email`): validate -> immutable spool -> enqueue -> audit.

    Returns (ReceiveResult, suggested_http_status).
    Never writes raw subject/body/sender_email/attachments into the audit log.
    """
    t0 = time.perf_counter()
    ingested_at = datetime.now(timezone.utc).isoformat()
    receipt_store = store or FileReceiptStore()
    budget = latency_budget_ms or settings.receive_latency_budget_ms
    target_queue = queue_name or settings.redis_queue_name

    envelope_dict = asdict(envelope)
    raw_bytes = json.dumps(envelope_dict, ensure_ascii=False).encode("utf-8")
    raw_byte_size = len(raw_bytes)
    sender_domain = _extract_domain(envelope.sender_email)
    total_att_bytes = sum(max(0, a.size_bytes) for a in envelope.attachments)

    reasons, reject_status = validate_admission(envelope, raw_byte_size=raw_byte_size)
    if reasons:
        latency_ms = round((time.perf_counter() - t0) * 1000, 3)
        audit_payload = {
            "stage": "receive",
            "status": "rejected",
            "message_id": envelope.message_id[:255],
            "sender_domain": sender_domain,
            "recipient_email": envelope.recipient_email[:255],
            "source_channel": envelope.source_channel,
            "raw_byte_size": raw_byte_size,
            "attachment_count": len(envelope.attachments),
            "rejection_reasons": reasons,
            "receive_latency_ms": latency_ms,
        }
        event_id, event_hash = _write_audit(
            receipt_store=receipt_store,
            db_session=db_session,
            event_type="email.receive_rejected",
            payload=audit_payload,
        )
        return (
            ReceiveResult(
                receipt_id=None,
                message_id=envelope.message_id,
                status="rejected",
                source_channel=envelope.source_channel,
                raw_sha256=None,
                raw_byte_size=raw_byte_size,
                sender_domain=sender_domain,
                recipient_email=envelope.recipient_email,
                attachment_count=len(envelope.attachments),
                total_attachment_bytes=total_att_bytes,
                spool_path=None,
                queue_name=None,
                queue_position=None,
                queue_warning=None,
                audit_event_id=event_id,
                audit_event_hash=event_hash,
                received_at=envelope.received_at,
                ingested_at=ingested_at,
                receive_latency_ms=latency_ms,
                within_latency_budget=latency_ms <= budget,
                rejection_reasons=tuple(reasons),
            ),
            reject_status,
        )

    receipt_id = str(uuid4())
    raw_sha256 = _compute_raw_sha256(envelope_dict)
    spool_record = {
        "receipt_id": receipt_id,
        "raw_sha256": raw_sha256,
        "ingested_at": ingested_at,
        "envelope": envelope_dict,
    }
    spool_path = receipt_store.save_raw(receipt_id, spool_record)

    # Hand off only a compact pointer job to Redis for the next layer (`normalize`).
    queue_job = {
        "receipt_id": receipt_id,
        "message_id": envelope.message_id,
        "raw_sha256": raw_sha256,
        "spool_path": spool_path,
        "source_channel": envelope.source_channel,
        "ingested_at": ingested_at,
        "next_stage": "normalize",
    }
    status = "accepted"
    queue_position: int | None = None
    queue_warning: str | None = None

    if redis_client is not None:
        try:
            queue_position = enqueue_email_job(redis_client, queue_job, queue_name=target_queue)
        except Exception as exc:
            status = "accepted_unbuffered"
            queue_warning = f"redis_unavailable:{type(exc).__name__}"
    else:
        status = "accepted_unbuffered"
        queue_warning = "redis_client_not_configured"

    latency_ms = round((time.perf_counter() - t0) * 1000, 3)
    audit_payload = {
        "stage": "receive",
        "status": status,
        "receipt_id": receipt_id,
        "message_id": envelope.message_id,
        "raw_sha256": raw_sha256,
        "sender_domain": sender_domain,
        "recipient_email": envelope.recipient_email,
        "source_channel": envelope.source_channel,
        "raw_byte_size": raw_byte_size,
        "attachment_count": len(envelope.attachments),
        "total_attachment_bytes": total_att_bytes,
        "has_thread_headers": bool(envelope.in_reply_to or envelope.references),
        "has_auth_headers": bool(envelope.auth_headers),
        "queue_name": target_queue if status == "accepted" else None,
        "queue_warning": queue_warning,
        "receive_latency_ms": latency_ms,
    }
    event_id, event_hash = _write_audit(
        receipt_store=receipt_store,
        db_session=db_session,
        event_type=AuditEventType.EMAIL_INGESTED.value,
        payload=audit_payload,
    )

    result = ReceiveResult(
        receipt_id=receipt_id,
        message_id=envelope.message_id,
        status=status,
        source_channel=envelope.source_channel,
        raw_sha256=raw_sha256,
        raw_byte_size=raw_byte_size,
        sender_domain=sender_domain,
        recipient_email=envelope.recipient_email,
        attachment_count=len(envelope.attachments),
        total_attachment_bytes=total_att_bytes,
        spool_path=spool_path,
        queue_name=target_queue if status == "accepted" else None,
        queue_position=queue_position,
        queue_warning=queue_warning,
        audit_event_id=event_id,
        audit_event_hash=event_hash,
        received_at=envelope.received_at,
        ingested_at=ingested_at,
        receive_latency_ms=latency_ms,
        within_latency_budget=latency_ms <= budget,
    )
    receipt_store.save_meta(receipt_id, result.to_dict())
    http_status = 202 if status == "accepted" else 201
    return result, http_status


def receive_batch(
    raw_items: Sequence[Mapping[str, Any]],
    *,
    default_source: str = "sample_seed",
    store: FileReceiptStore | None = None,
    redis_client: Any | None = None,
    db_session: Any | None = None,
) -> dict[str, Any]:
    """Receive up to settings.max_batch_size emails (used to replay sample_emails.json)."""
    if len(raw_items) > settings.max_batch_size:
        raise ValueError(f"Batch exceeds max_batch_size ({settings.max_batch_size})")

    results: list[dict[str, Any]] = []
    accepted = 0
    unbuffered = 0
    rejected = 0

    for item in raw_items:
        env = parse_envelope_dict(item, default_source=default_source)
        res, _status = receive_email(
            env,
            store=store,
            redis_client=redis_client,
            db_session=db_session,
        )
        results.append(res.to_dict())
        if res.status == "accepted":
            accepted += 1
        elif res.status == "accepted_unbuffered":
            unbuffered += 1
        else:
            rejected += 1

    return {
        "total": len(raw_items),
        "accepted": accepted,
        "accepted_unbuffered": unbuffered,
        "rejected": rejected,
        "results": results,
    }


def _write_audit(
    *,
    receipt_store: FileReceiptStore,
    db_session: Any | None,
    event_type: str,
    payload: Mapping[str, Any],
) -> tuple[str, str]:
    if db_session is not None:
        row = append_audit_event(
            db_session,
            event_type=event_type,
            actor_type=ActorType.SYSTEM.value,
            actor_id="receive-layer",
            payload=payload,
        )
        return str(row.event_id), str(row.event_hash)

    rec = receipt_store.append_local_audit(
        event_type=event_type,
        actor_type=ActorType.SYSTEM.value,
        actor_id="receive-layer",
        payload=payload,
    )
    return str(rec["event_id"]), str(rec["event_hash"])
