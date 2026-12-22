"""End-to-end 8-layer email processing orchestrator."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import tempfile
import time
from typing import Any, Mapping
from uuid import uuid4

from .auth_abuse import evaluate_auth_and_abuse
from .config import settings
from .dedupe_flood import TrafficController, check_dedupe_and_flood
from .enums import ActorType, AuditEventType, EmailStatus
from .explain import build_explanation
from .normalize import normalize_receipt
from .priority import predict_priority
from .receive import FileReceiptStore, parse_envelope_dict, receive_email
from .safety import (
    assert_explainable_decision,
    assert_safe_workflow_action,
    detect_prompt_injection,
    validate_grounded_summary,
)
from .store import LocalEmailStore
from .understand import understand_email
from .workflow import compute_idempotency_key, plan_workflow

# Per-database TrafficController cache so SimHash near-dups & bursts persist across calls.
_TRAFFIC_CONTROLLERS: dict[str, TrafficController] = {}


def _get_traffic_controller(store: LocalEmailStore) -> TrafficController:
    key = str(store.db_path)
    if key not in _TRAFFIC_CONTROLLERS:
        _TRAFFIC_CONTROLLERS[key] = TrafficController()
    return _TRAFFIC_CONTROLLERS[key]


_TECHNICAL_CONTENT_RE = re.compile(
    r"\b(bug|outage|crash|error|http\s*5\d\d|502|500|tls|certificate|webhook|api|server|firmware|database|hotfix|production|technical|tech support|app not working|won't turn on|shuts off|software|glitch)\b",
    re.I,
)
_SECURITY_CONTENT_RE = re.compile(
    r"\b(phishing|spoof|malware|ransomware|breach|compliance|gdpr|soc2|audit|unauthorized|account takeover|verify your password)\b",
    re.I,
)
_LEGAL_CONTENT_RE = re.compile(
    r"\b(contract|legal|attorney|lawyer|lawsuit|nda|terms of service|bbb report|subpoena|liability)\b",
    re.I,
)
_HR_CONTENT_RE = re.compile(
    r"\b(onboarding|payroll|hiring|offer letter|leave request|hr |human resources|new hire|vpn token for new)\b",
    re.I,
)
_ACCESS_CONTENT_RE = re.compile(
    r"\b(password|reset|mfa|2fa|sso|saml|login|sign in|locked out|access denied|re-invite|vendor portal)\b",
    re.I,
)
_TICKET_ID_RE = re.compile(r"\b(?:TKT|INC|HC)-\d{4,8}\b")


def resolve_department(
    *,
    sender_type: str,
    category: str,
    target_queue: str,
    subject: str,
    body: str,
    quarantined: bool,
    priority: str = "medium",
) -> tuple[str, str, dict[str, int]]:
    """Map an email into one of the 8 core departments with normalized % bars."""
    text = f"{subject}\n{body}"
    scores: dict[str, int] = {
        "Technical Support & Incidents": 0,
        "Billing & Invoices": 0,
        "Security & Compliance": 0,
        "Sales & Procurement": 0,
        "HR & Onboarding": 0,
        "Legal & Contracts": 0,
        "Account & Access Management": 0,
        "Executive & Escalations": 0,
    }

    if _TECHNICAL_CONTENT_RE.search(text) or category == "product_issues":
        scores["Technical Support & Incidents"] += 70
    if category in ("refunds", "payments") or re.search(r"\b(invoice|billing|refund|charge|credit|payment|chargeback|discrepancy)\b", text, re.I):
        scores["Billing & Invoices"] += 65
    if quarantined or target_queue == "security_quarantine" or _SECURITY_CONTENT_RE.search(text):
        scores["Security & Compliance"] += 85
    if sender_type == "vendor" or category in ("orders", "delivery") or re.search(r"\b(po-\d+|purchase order|quote|pricing|procurement|shipment|carrier|allocation)\b", text, re.I):
        scores["Sales & Procurement"] += 55
    if _HR_CONTENT_RE.search(text):
        scores["HR & Onboarding"] += 70
    if _LEGAL_CONTENT_RE.search(text):
        scores["Legal & Contracts"] += 75
    if category == "account_access" or _ACCESS_CONTENT_RE.search(text):
        scores["Account & Access Management"] += 65
    if category == "complaints" or (priority == "critical" and not quarantined):
        scores["Executive & Escalations"] += 50 if category == "complaints" else 35

    # Ensure sensible primary pick + percentages summing to 100%
    total = sum(scores.values())
    if total == 0:
        scores["Sales & Procurement"] = 100
        return "Sales & Procurement", "General order/support inquiry", scores

    # Priority tie-breaking for Security > Technical > Legal > Billing
    if quarantined or target_queue == "security_quarantine":
        best = "Security & Compliance"
        reason = "Flagged as suspicious, high-risk, or prompt injection"
    else:
        best = max(scores, key=scores.get)
        reasons_map = {
            "Technical Support & Incidents": "Content describes an outage, API/webhook error, bug, or product incident",
            "Billing & Invoices": "Content relates to refunds, charges, billing discrepancies, or invoices",
            "Security & Compliance": "Content involves security, compliance, or suspicious activity",
            "Sales & Procurement": "Content relates to orders, POs, vendors, delivery, or procurement",
            "HR & Onboarding": "Content relates to HR, payroll, hiring, or staff onboarding",
            "Legal & Contracts": "Content references contracts, legal threats, or formal disputes",
            "Account & Access Management": "Content relates to logins, passwords, MFA, SSO, or account access",
            "Executive & Escalations": "High-visibility complaint or executive escalation",
        }
        reason = reasons_map[best]

    # Convert non-zero scores to display percentages favoring clear primary bar
    pct_scores = {k: round((v / total) * 100) for k, v in scores.items()}
    return best, reason, pct_scores


def build_urgency_criteria(
    *,
    subject: str,
    body: str,
    nearest_deadline_hours: float | None,
    triggered_rules: list[str],
    abuse_risk_score_100: int,
    priority_score_100: int,
    extracted_amounts: list[str],
    sarcasm_detected: bool,
) -> list[dict[str, Any]]:
    """Produce transparent '+pts' breakdown rows matching the review card UI."""
    rows: list[dict[str, Any]] = []
    if nearest_deadline_hours is not None:
        pts = 30 if nearest_deadline_hours <= 4 else (20 if nearest_deadline_hours <= 24 else 10)
        rows.append(
            {
                "label": "Deadline Proximity",
                "pts": pts,
                "detail": f"Time-sensitive window (~{nearest_deadline_hours:g}h) detected in email",
            }
        )
    urgency_cue = re.search(r"\b(urgent|asap|immediately|production is blocked|critical|outage|p1|sev-1|chargeback|502)\b", f"{subject} {body}", re.I)
    if urgency_cue:
        rows.append(
            {
                "label": "Urgency & Severity Signals",
                "pts": 20,
                "detail": f'Matched linguistic cue: "{urgency_cue.group(0)}"',
            }
        )
    if extracted_amounts:
        rows.append(
            {
                "label": "Financial Impact",
                "pts": 16,
                "detail": f"Referenced amount: {', '.join(extracted_amounts[:2])}",
            }
        )
    if abuse_risk_score_100 >= 25:
        rows.append(
            {
                "label": "Security / Fraud Risk",
                "pts": min(30, round(abuse_risk_score_100 * 0.3)),
                "detail": f"Authenticity risk score {abuse_risk_score_100}/100",
            }
        )
    if sarcasm_detected:
        rows.append(
            {
                "label": "Sentiment & Tone",
                "pts": 12,
                "detail": "Sarcastic or frustrated negative tone detected",
            }
        )
    if not rows:
        rows.append(
            {
                "label": "Baseline Text Classification",
                "pts": priority_score_100,
                "detail": "Derived from ML priority model and standard SLA policy",
            }
        )
    return rows[:5]


def reset_traffic_controller(store: LocalEmailStore | None = None) -> None:
    if store is None:
        _TRAFFIC_CONTROLLERS.clear()
    else:
        _TRAFFIC_CONTROLLERS.pop(str(store.db_path), None)


def process_email_pipeline(
    raw_payload: Mapping[str, Any],
    store: LocalEmailStore,
    *,
    source_channel: str = "webhook",
    spool_store: FileReceiptStore | None = None,
) -> dict[str, Any]:
    """Run an incoming email through Layers 1 -> 8 and persist records + immutable audit log."""
    t_start = time.perf_counter()
    latencies: dict[str, float] = {}
    now = datetime.now(timezone.utc).isoformat()

    # Use provided spool directory or isolated temp dir so raw PII never clutters the repo.
    with tempfile.TemporaryDirectory() as tmp_spool:
        active_spool = spool_store or FileReceiptStore(Path(tmp_spool))

        # --- Layer 1: Receive ---
        env = parse_envelope_dict(raw_payload, default_source=source_channel)
        recv, http_status = receive_email(env, store=active_spool, redis_client=None)
        latencies["receive_ms"] = recv.receive_latency_ms

        if recv.status == "rejected" or not recv.receipt_id:
            with store.connect() as conn:
                store.append_audit(
                    conn,
                    event_type="email.receive_rejected",
                    actor_type=ActorType.SYSTEM.value,
                    actor_id="receive-layer",
                    payload={
                        "message_id": env.message_id[:255],
                        "sender_domain": recv.sender_domain,
                        "rejection_reasons": list(recv.rejection_reasons),
                        "receive_latency_ms": recv.receive_latency_ms,
                    },
                )
            return {
                "status": "rejected",
                "http_status": http_status,
                "message_id": env.message_id,
                "rejection_reasons": list(recv.rejection_reasons),
                "latency_breakdown_ms": latencies,
            }

        # --- Layer 2: Normalize + PII Redaction + Thread Key ---
        norm = normalize_receipt(recv.receipt_id, store=active_spool, redis_client=None)
        latencies["normalize_ms"] = norm.normalize_latency_ms

        # --- Layer 3: Authenticate / Detect Abuse + Prompt-Injection Check ---
        inj = detect_prompt_injection(f"{norm.subject_redacted}\n{norm.body_redacted}")
        sender_raw = str(raw_payload.get("sender_email") or "")
        sender_local = sender_raw.split("@", 1)[0] if "@" in sender_raw else None
        auth = evaluate_auth_and_abuse(
            sender_domain=norm.sender_domain,
            sender_name_masked=norm.sender_name_masked,
            sender_display_name=raw_payload.get("sender_name"),
            sender_local_part=sender_local,
            reply_to_email=raw_payload.get("reply_to"),
            subject_redacted=norm.subject_redacted,
            body_redacted=norm.body_redacted,
            raw_body_for_security=str(raw_payload.get("body") or ""),
            auth_headers=norm.auth_headers,
            attachments=[a.__dict__ for a in norm.attachments],
            body_format=norm.body_format,
            is_new_geo=bool(raw_payload.get("is_new_geo", False)),
            is_new_device=bool(raw_payload.get("is_new_device", False)),
        )
        latencies["auth_abuse_ms"] = auth.latency_ms
        effective_risk_flags = list(auth.risk_flags)
        if inj.detected:
            effective_risk_flags.extend(f"prompt_injection:{r}" for r in inj.matched_rules)

        # --- Layer 4: Dedupe / Flood Control (exact + SimHash near-dup + bursts) ---
        with store.connect() as conn:
            row_mid = conn.execute(
                "SELECT id FROM emails WHERE message_id = ?", (norm.message_id,)
            ).fetchone()
            row_hash = conn.execute(
                "SELECT id FROM emails WHERE content_hash = ? AND is_duplicate = 0 LIMIT 1",
                (norm.content_hash,),
            ).fetchone()
            recent_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM emails WHERE sender_email_masked = ?",
                    (norm.sender_email_masked,),
                ).fetchone()[0]
            )
        dedupe = check_dedupe_and_flood(
            message_id=norm.message_id,
            content_hash=norm.content_hash,
            sender_email_masked=norm.sender_email_masked,
            received_at_iso=norm.received_at,
            existing_by_message_id=str(row_mid["id"]) if row_mid else None,
            existing_by_content_hash=str(row_hash["id"]) if row_hash else None,
            sender_recent_count=recent_count,
            flood_threshold=15,
        )
        email_id = str(uuid4())
        tc = _get_traffic_controller(store)
        tc_decision = tc.evaluate(
            email_id=email_id,
            message_id=norm.message_id,
            content_hash=norm.content_hash,
            sender_key=norm.sender_email_masked,
            sender_domain=norm.sender_domain,
            thread_key=norm.thread_key,
            subject=norm.subject_redacted,
            body=norm.body_redacted,
            headers=raw_payload.get("headers") or {},
            received_at_iso=norm.received_at,
        )
        latencies["dedupe_flood_ms"] = round(dedupe.latency_ms + tc_decision.latency_ms, 3)

        # Merge exact DB dedup with SimHash near-duplicate / campaign dedup
        effective_is_dup = dedupe.is_duplicate or tc_decision.is_duplicate
        effective_dup_reason = dedupe.duplicate_reason or tc_decision.duplicate_reason
        effective_dup_of = dedupe.duplicate_of_email_id or tc_decision.duplicate_of_email_id
        effective_is_flood = dedupe.is_flood_suspected or tc_decision.is_flood_suspected

        # If exact duplicate by message_id already persisted, return pointer cleanly.
        if dedupe.duplicate_reason == "message_id" and dedupe.duplicate_of_email_id:
            return {
                "status": "duplicate",
                "http_status": 200,
                "email_id": dedupe.duplicate_of_email_id,
                "duplicate_reason": "message_id",
                "latency_breakdown_ms": latencies,
            }

        # Persist thread + base email row inside one transaction.
        with store.connect() as conn:
            thread_id = store.get_or_create_thread(
                conn,
                thread_key=norm.thread_key,
                subject_normalized=norm.subject_normalized,
                participant_masked=norm.sender_email_masked,
                received_at=norm.received_at,
            )
            thread_msg_count = int(
                conn.execute("SELECT message_count FROM threads WHERE id = ?", (thread_id,)).fetchone()[0]
            )

            # Duplicate (exact or SimHash near-dup) short-circuits expensive routing while keeping audit trail.
            if effective_is_dup:
                total_ms = round((time.perf_counter() - t_start) * 1000, 3)
                latencies["total_ms"] = total_ms
                conn.execute(
                    """
                    INSERT INTO emails (
                        id, receipt_id, message_id, content_hash, raw_sha256, thread_id,
                        in_reply_to, references_json, source_channel,
                        sender_email_masked, sender_name_masked, sender_domain, recipient_email,
                        subject_normalized, subject_redacted, body_redacted, quoted_history_redacted,
                        short_summary, extracted_entities_json,
                        pii_summary_json, has_pii, has_html, quoted_lines_removed, has_attachments,
                        auth_status, abuse_risk_score, risk_flags_json, quarantine_recommended,
                        is_duplicate, duplicate_reason, duplicate_of_email_id, is_flood_suspected,
                        received_at, ingested_at, status, latency_breakdown_json, total_processing_ms,
                        ground_truth_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        email_id, recv.receipt_id, norm.message_id, norm.content_hash, norm.raw_sha256, thread_id,
                        norm.in_reply_to, json.dumps(list(norm.references)), norm.source_channel,
                        norm.sender_email_masked, norm.sender_name_masked, norm.sender_domain, norm.recipient_email,
                        norm.subject_normalized, norm.subject_redacted, norm.body_redacted, norm.quoted_history_redacted,
                        f"Duplicate message suppressed ({effective_dup_reason}).", "{}",
                        json.dumps(norm.pii_summary), int(norm.has_pii), int(norm.has_html), norm.quoted_lines_removed, int(norm.has_attachments),
                        auth.auth_status, auth.risk_score, json.dumps(effective_risk_flags), int(auth.quarantine_recommended),
                        1, effective_dup_reason, effective_dup_of, int(effective_is_flood),
                        norm.received_at, norm.ingested_at, EmailStatus.DUPLICATE.value, json.dumps(latencies), total_ms,
                        json.dumps(norm.labels) if norm.labels else None, now,
                    ),
                )
                store.append_audit(
                    conn,
                    event_type=AuditEventType.EMAIL_DEDUPLICATED.value,
                    actor_type=ActorType.SYSTEM.value,
                    actor_id="dedupe-layer",
                    email_id=email_id,
                    thread_id=thread_id,
                    payload={
                        "message_id": norm.message_id,
                        "content_hash": norm.content_hash,
                        "duplicate_of_email_id": effective_dup_of,
                        "duplicate_reason": effective_dup_reason,
                        "simhash_distance": tc_decision.simhash_distance,
                        "pii_counts": norm.pii_summary,
                    },
                )
                return {
                    "status": EmailStatus.DUPLICATE.value,
                    "http_status": 200,
                    "email_id": email_id,
                    "duplicate_of_email_id": effective_dup_of,
                    "duplicate_reason": effective_dup_reason,
                    "latency_breakdown_ms": latencies,
                    "total_processing_ms": total_ms,
                }

        # --- Layer 5: Understand (includes long-thread key facts + attachment previews!) ---
        analysis_parts = [norm.body_redacted]
        if norm.extracted_key_facts:
            analysis_parts.append("Thread key facts: " + " ".join(norm.extracted_key_facts))
        if norm.attachment_context_summary:
            analysis_parts.append("Attachments: " + norm.attachment_context_summary)
        analysis_body = "\n".join(p for p in analysis_parts if p).strip()

        under = understand_email(
            sender_domain=norm.sender_domain,
            subject_redacted=norm.subject_redacted,
            body_redacted=analysis_body,
            received_at_iso=norm.received_at,
        )
        # Prefer core request (without "Hi Support Team,") for a sharper extractive summary.
        if norm.body_core_request and norm.body_core_request != norm.body_redacted:
            from .understand import summarize_redacted
            core_summary = summarize_redacted(norm.subject_redacted, norm.body_core_request)
        else:
            core_summary = under.short_summary
        latencies["understand_ms"] = under.latency_ms

        # --- Layer 6: Predict Priority ---
        prio = predict_priority(
            sender_domain=norm.sender_domain,
            subject_redacted=norm.subject_redacted,
            body_redacted=analysis_body,
            sender_type_confidence=under.sender_type_confidence,
            category_confidence=under.category_confidence,
            abuse_risk_score=auth.risk_score,
            quarantine_recommended=auth.quarantine_recommended,
            has_flagged_attachment=auth.has_flagged_attachment,
            extracted_amounts=under.extracted_entities.get("amounts_usd", []),
            nearest_deadline_hours=under.nearest_deadline_hours,
            sarcasm_detected=under.sarcasm_detected,
            is_ambiguous_intent=under.is_ambiguous_intent,
            drift_suspected=under.drift_suspected,
        )
        latencies["priority_ms"] = prio.latency_ms

        # --- Layer 8 (plan): Workflow Routing & Human Review Decision ---
        wf = plan_workflow(
            sender_type=under.sender_type,
            category=under.category,
            priority=prio.priority,
            overall_confidence=prio.overall_confidence,
            abuse_needs_review=auth.requires_human_review or inj.detected,
            quarantine_recommended=auth.quarantine_recommended or (inj.detected and inj.severity == "critical"),
            has_flagged_attachment=auth.has_flagged_attachment,
            is_flood_suspected=effective_is_flood,
            triggered_rules=list(prio.triggered_rules),
            auth_verdict="quarantine" if (inj.detected and inj.severity == "critical") else auth.verdict,
            auto_reply_allowed=auth.auto_reply_allowed and not inj.detected,
            is_ambiguous_intent=under.is_ambiguous_intent,
            created_at_iso=norm.received_at,
        )
        assert_safe_workflow_action(action_type=wf.action_type, target_queue=wf.target_queue)
        latencies["workflow_ms"] = wf.latency_ms

        # --- Layer 7: Explain + Grounded Summary Validation ---
        grounded_check = validate_grounded_summary(
            source_text=f"{norm.subject_redacted}\n{analysis_body}",
            candidate_summary=core_summary,
        )
        expl = build_explanation(
            sender_domain=norm.sender_domain,
            subject_redacted=norm.subject_redacted,
            body_redacted=analysis_body,
            sender_type=under.sender_type,
            category=under.category,
            priority=prio.priority,
            overall_confidence=prio.overall_confidence,
            confidence_threshold=settings.confidence_threshold,
            triggered_rules=list(prio.triggered_rules),
            auth_status=auth.auth_status,
            risk_flags=effective_risk_flags,
            pii_summary=norm.pii_summary,
            has_attachments=norm.has_attachments,
            thread_message_count=thread_msg_count,
            requires_human_review=wf.requires_human_review,
            review_reasons=wf.review_reasons,
            multi_intents=under.multi_intents,
            sarcasm_detected=under.sarcasm_detected,
            implicit_request_detected=under.implicit_request_detected,
            constraints=under.constraints,
            nearest_deadline_hours=under.nearest_deadline_hours,
            drift_suspected=under.drift_suspected,
            priority_score_100=prio.priority_score_100,
        )
        assert_explainable_decision(
            {
                "model_version": under.model_version,
                "overall_confidence": prio.overall_confidence,
                "reasons": expl.reasons or [expl.summary],
            }
        )
        safe_short_summary = grounded_check["summary"]
        department, department_reason, department_scores = resolve_department(
            sender_type=under.sender_type,
            category=under.category,
            target_queue=wf.target_queue,
            subject=norm.subject_redacted,
            body=analysis_body,
            quarantined=bool(auth.quarantine_recommended or (inj.detected and inj.severity == "critical")),
            priority=prio.priority,
        )
        # Also extract TKT-/INC- ticket IDs for inline entity highlighting
        extra_tickets = sorted(set(_TICKET_ID_RE.findall(f"{norm.subject_redacted}\n{analysis_body}")))
        merged_entities = dict(under.extracted_entities)
        if extra_tickets:
            merged_entities["ticket_ids"] = extra_tickets
        urgency_criteria = build_urgency_criteria(
            subject=norm.subject_redacted,
            body=analysis_body,
            nearest_deadline_hours=under.nearest_deadline_hours,
            triggered_rules=list(prio.triggered_rules),
            abuse_risk_score_100=auth.risk_score_100,
            priority_score_100=prio.priority_score_100,
            extracted_amounts=merged_entities.get("amounts_usd", []),
            sarcasm_detected=under.sarcasm_detected,
        )
        idempotency_key = compute_idempotency_key(
            message_id=norm.message_id,
            thread_key=norm.thread_key,
            content_hash=norm.content_hash,
        )
        latencies["explain_ms"] = expl.latency_ms

        total_ms = round((time.perf_counter() - t_start) * 1000, 3)
        latencies["total_ms"] = total_ms
        pred_id = str(uuid4())

        with store.connect() as conn:
            conn.execute(
                """
                INSERT INTO emails (
                    id, receipt_id, message_id, content_hash, raw_sha256, thread_id,
                    in_reply_to, references_json, source_channel,
                    sender_email_masked, sender_name_masked, sender_domain, recipient_email,
                    subject_normalized, subject_redacted, body_redacted, quoted_history_redacted,
                    short_summary, extracted_entities_json,
                    pii_summary_json, has_pii, has_html, quoted_lines_removed, has_attachments,
                    auth_status, abuse_risk_score, risk_flags_json, quarantine_recommended,
                    is_duplicate, duplicate_reason, duplicate_of_email_id, is_flood_suspected,
                    received_at, ingested_at, status, latency_breakdown_json, total_processing_ms,
                    ground_truth_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    email_id, recv.receipt_id, norm.message_id, norm.content_hash, norm.raw_sha256, thread_id,
                    norm.in_reply_to, json.dumps(list(norm.references)), norm.source_channel,
                    norm.sender_email_masked, norm.sender_name_masked, norm.sender_domain, norm.recipient_email,
                    norm.subject_normalized, norm.subject_redacted, norm.body_redacted, norm.quoted_history_redacted,
                    safe_short_summary, json.dumps(merged_entities),
                    json.dumps(norm.pii_summary), int(norm.has_pii), int(norm.has_html), norm.quoted_lines_removed, int(norm.has_attachments),
                    auth.auth_status, auth.risk_score, json.dumps(effective_risk_flags), int(auth.quarantine_recommended or (inj.detected and inj.severity == "critical")),
                    0, None, None, int(dedupe.is_flood_suspected),
                    norm.received_at, norm.ingested_at, wf.email_status, json.dumps(latencies), total_ms,
                    json.dumps(norm.labels) if norm.labels else None, now,
                ),
            )
            for scan in auth.attachment_scans:
                conn.execute(
                    """
                    INSERT INTO attachments
                        (id, email_id, filename, extension, mime_type, size_bytes, sha256,
                         scan_status, scan_notes, extracted_preview_redacted, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid4()), email_id, scan.filename, scan.extension, scan.mime_type,
                        scan.size_bytes, scan.sha256, scan.scan_status, scan.scan_notes,
                        scan.extracted_preview_redacted, now,
                    ),
                )
            conn.execute(
                """
                INSERT INTO predictions (
                    id, email_id, model_version,
                    sender_type, sender_type_confidence, category, category_confidence,
                    priority, priority_confidence, overall_confidence,
                    requires_human_review, review_reasons_json,
                    recommended_action, recommended_queue, probabilities_json, explanation_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pred_id, email_id, under.model_version,
                    under.sender_type, under.sender_type_confidence, under.category, under.category_confidence,
                    prio.priority, prio.priority_confidence, prio.overall_confidence,
                    int(wf.requires_human_review), json.dumps(wf.review_reasons),
                    wf.action_type, wf.target_queue,
                    json.dumps(
                        {
                            "sender_type": under.sender_type_probs,
                            "category": under.category_probs,
                            "priority": prio.priority_probs,
                        }
                    ),
                    json.dumps(
                        {
                            "summary": expl.summary,
                            "reasons": expl.reasons,
                            "top_terms": expl.top_terms,
                            "triggered_rules": expl.triggered_rules,
                            "context_signals": expl.context_signals,
                            "priority_score_100": prio.priority_score_100,
                            "department": department,
                            "department_reason": department_reason,
                            "department_scores": department_scores,
                            "urgency_criteria": urgency_criteria,
                            "multi_intents": under.multi_intents,
                            "extracted_key_facts": list(norm.extracted_key_facts),
                            "grounded": grounded_check["grounded"],
                            "citations": grounded_check["citations"],
                        }
                    ),
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO workflow_runs
                    (id, email_id, prediction_id, target_queue, action_type, execution_mode,
                     status, payload_json, executed_by, executed_at, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid4()), email_id, pred_id, wf.target_queue, wf.action_type, wf.execution_mode,
                    wf.workflow_status,
                    json.dumps(
                        {
                            "idempotency_key": idempotency_key,
                            "fsm_state": wf.fsm_state,
                            "review_reasons": wf.review_reasons,
                            "auto_reply_allowed": wf.auto_reply_allowed,
                            "fraud_action_blocked": wf.fraud_action_blocked,
                            "requires_identity_verification": wf.requires_identity_verification,
                            "enabled_automations": wf.enabled_automations,
                            "suppressed_automations": wf.suppressed_automations,
                            "sla": wf.sla,
                        }
                    ),
                    "workflow-engine" if wf.workflow_status == "executed" else None,
                    now if wf.workflow_status == "executed" else None,
                    now, now,
                ),
            )

            # Append immutable hash-chained PII-safe audit trail events.
            store.append_audit(
                conn,
                event_type=AuditEventType.EMAIL_INGESTED.value,
                actor_type=ActorType.SYSTEM.value,
                actor_id="pipeline",
                email_id=email_id,
                thread_id=thread_id,
                payload={
                    "message_id": norm.message_id,
                    "sender_domain": norm.sender_domain,
                    "has_pii": norm.has_pii,
                    "pii_counts": norm.pii_summary,
                    "auth_status": auth.auth_status,
                    "abuse_risk_score": auth.risk_score,
                    "attachment_count": len(auth.attachment_scans),
                },
            )
            store.append_audit(
                conn,
                event_type=AuditEventType.PREDICTION_CREATED.value,
                actor_type=ActorType.MODEL.value,
                actor_id=under.model_version,
                email_id=email_id,
                thread_id=thread_id,
                payload={
                    "sender_type": under.sender_type,
                    "category": under.category,
                    "priority": prio.priority,
                    "overall_confidence": prio.overall_confidence,
                    "requires_human_review": wf.requires_human_review,
                    "triggered_rules": list(prio.triggered_rules),
                },
            )
            store.append_audit(
                conn,
                event_type=(
                    AuditEventType.WORKFLOW_HELD_FOR_REVIEW.value
                    if wf.requires_human_review
                    else AuditEventType.WORKFLOW_EXECUTED.value
                ),
                actor_type=ActorType.SYSTEM.value,
                actor_id="workflow-engine",
                email_id=email_id,
                thread_id=thread_id,
                payload={
                    "target_queue": wf.target_queue,
                    "action_type": wf.action_type,
                    "review_reasons": wf.review_reasons,
                    "total_processing_ms": total_ms,
                },
            )

        return {
            "status": wf.email_status,
            "http_status": 201,
            "email_id": email_id,
            "thread_id": thread_id,
            "sender_type": under.sender_type,
            "category": under.category,
            "department": department,
            "department_reason": department_reason,
            "department_scores": department_scores,
            "priority": prio.priority,
            "priority_score_100": prio.priority_score_100,
            "overall_confidence": prio.overall_confidence,
            "requires_human_review": wf.requires_human_review,
            "recommended_queue": wf.target_queue,
            "recommended_action": wf.action_type,
            "auto_reply_allowed": wf.auto_reply_allowed,
            "fraud_action_blocked": wf.fraud_action_blocked,
            "sla_first_response_min": wf.sla.get("first_response_min"),
            "reasons": expl.reasons,
            "pii_summary": norm.pii_summary,
            "latency_breakdown_ms": latencies,
            "total_processing_ms": total_ms,
        }
