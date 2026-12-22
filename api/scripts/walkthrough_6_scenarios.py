#!/usr/bin/env python3
"""End-to-end 6-scenario walkthrough capturing EVERY pipeline stage output & timing."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
import time

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.auth_abuse import assert_auto_reply_allowed, evaluate_auth_and_abuse  # noqa: E402
from app.dedupe_flood import TrafficController, check_dedupe_and_flood  # noqa: E402
from app.explain import build_explanation  # noqa: E402
from app.normalize import normalize_receipt  # noqa: E402
from app.pipeline import process_email_pipeline  # noqa: E402
from app.priority import predict_priority  # noqa: E402
from app.receive import FileReceiptStore, parse_envelope_dict, receive_email  # noqa: E402
from app.safety import detect_prompt_injection, validate_grounded_summary  # noqa: E402
from app.store import LocalEmailStore  # noqa: E402
from app.understand import understand_email  # noqa: E402
from app.workflow import plan_workflow  # noqa: E402


def inspect_stage_by_stage(name: str, payload: dict, store: LocalEmailStore, tc: TrafficController) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        spool = FileReceiptStore(Path(tmp))
        t0 = time.perf_counter()

        recv, http = receive_email(parse_envelope_dict(payload, default_source="manual_test"), store=spool)
        if not recv.receipt_id:
            return {"scenario": name, "receive": recv.to_dict()}
        norm = normalize_receipt(recv.receipt_id, store=spool)
        inj = detect_prompt_injection(f"{norm.subject_redacted}\n{norm.body_redacted}")
        sender_raw = str(payload.get("sender_email", ""))
        auth = evaluate_auth_and_abuse(
            sender_domain=norm.sender_domain,
            sender_display_name=payload.get("sender_name"),
            sender_local_part=sender_raw.split("@")[0] if "@" in sender_raw else "",
            reply_to_email=payload.get("reply_to"),
            subject_redacted=norm.subject_redacted,
            body_redacted=norm.body_redacted,
            raw_body_for_security=str(payload.get("body", "")),
            auth_headers=norm.auth_headers,
            attachments=[a.__dict__ for a in norm.attachments],
            body_format=norm.body_format,
        )
        tc_dec = tc.evaluate(
            email_id=recv.receipt_id or "none",
            message_id=norm.message_id,
            content_hash=norm.content_hash,
            sender_key=norm.sender_email_masked,
            sender_domain=norm.sender_domain,
            thread_key=norm.thread_key,
            subject=norm.subject_redacted,
            body=norm.body_redacted,
            headers=payload.get("headers") or {},
            received_at_iso=norm.received_at,
        )
        under = understand_email(
            sender_domain=norm.sender_domain,
            subject_redacted=norm.subject_redacted,
            body_redacted=norm.body_redacted,
            received_at_iso=norm.received_at,
        )
        prio = predict_priority(
            sender_domain=norm.sender_domain,
            subject_redacted=norm.subject_redacted,
            body_redacted=norm.body_redacted,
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
        wf = plan_workflow(
            sender_type=under.sender_type,
            category=under.category,
            priority=prio.priority,
            overall_confidence=prio.overall_confidence,
            abuse_needs_review=auth.requires_human_review or inj.detected,
            quarantine_recommended=auth.quarantine_recommended or (inj.detected and inj.severity == "critical"),
            has_flagged_attachment=auth.has_flagged_attachment,
            is_flood_suspected=tc_dec.is_flood_suspected,
            triggered_rules=list(prio.triggered_rules),
            auth_verdict="quarantine" if (inj.detected and inj.severity == "critical") else auth.verdict,
            auto_reply_allowed=auth.auto_reply_allowed and not inj.detected,
            is_ambiguous_intent=under.is_ambiguous_intent,
            created_at_iso=norm.received_at,
        )
        expl = build_explanation(
            sender_domain=norm.sender_domain,
            subject_redacted=norm.subject_redacted,
            body_redacted=norm.body_redacted,
            sender_type=under.sender_type,
            category=under.category,
            priority=prio.priority,
            overall_confidence=prio.overall_confidence,
            confidence_threshold=0.75,
            triggered_rules=list(prio.triggered_rules),
            auth_status=auth.auth_status,
            risk_flags=list(auth.risk_flags),
            pii_summary=norm.pii_summary,
            has_attachments=norm.has_attachments,
            thread_message_count=1,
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
        ground = validate_grounded_summary(
            source_text=f"{norm.subject_redacted}\n{norm.body_redacted}",
            candidate_summary=under.short_summary,
        )
        pipe_res = process_email_pipeline(payload, store, source_channel="manual_test")
        detail = store.get_email_detail(pipe_res["email_id"]) if pipe_res.get("email_id") else None
        pred = detail["predictions"][0] if (detail and detail["predictions"]) else None
        wf_run = detail["workflow_runs"][0] if (detail and detail["workflow_runs"]) else None
        total_ms = round((time.perf_counter() - t0) * 1000, 2)

        return {
            "scenario": name,
            "receive": {"status": recv.status, "http": http, "ms": recv.receive_latency_ms},
            "normalize": {
                "sender_masked": norm.sender_email_masked,
                "body_format": norm.body_format,
                "thread_key": norm.thread_key,
                "quoted_lines_removed": norm.quoted_lines_removed,
                "strategy": norm.thread_context_strategy,
                "key_facts": list(norm.extracted_key_facts),
                "pii_summary": norm.pii_summary,
                "att_context_summary": norm.attachment_context_summary,
                "ms": norm.normalize_latency_ms,
            },
            "auth_abuse": {
                "auth_status": auth.auth_status,
                "risk_score_100": auth.risk_score_100,
                "verdict": auth.verdict,
                "auto_reply_allowed": auth.auto_reply_allowed,
                "flags": list(auth.risk_flags),
                "prompt_injection": inj.detected,
                "ms": auth.latency_ms,
            },
            "persisted_prediction": {
                "sender_type": pred["sender_type"] if pred else None,
                "category": pred["category"] if pred else None,
                "priority": pred["priority"] if pred else None,
                "overall_confidence": pred["overall_confidence"] if pred else None,
                "requires_human_review": pred["requires_human_review"] if pred else None,
                "entities": detail["extracted_entities"] if detail else {},
                "reasons": pred["explanation"].get("reasons", []) if pred else [],
                "key_facts_saved": pred["explanation"].get("extracted_key_facts", []) if pred else [],
                "grounded": pred["explanation"].get("grounded") if pred else None,
            },
            "persisted_workflow": {
                "status": detail["status"] if detail else pipe_res.get("status"),
                "queue": wf_run["target_queue"] if wf_run else None,
                "action": wf_run["action_type"] if wf_run else None,
                "auto_reply_allowed": wf_run["payload"].get("auto_reply_allowed") if wf_run else None,
                "fraud_action_blocked": wf_run["payload"].get("fraud_action_blocked") if wf_run else None,
                "requires_identity_verification": wf_run["payload"].get("requires_identity_verification") if wf_run else None,
                "sla_first_min": (wf_run["payload"].get("sla") or {}).get("first_response_min") if wf_run else None,
                "audit_events": [a["event_type"] for a in detail["audit_logs"]] if detail else [],
                "total_ms": pipe_res.get("total_processing_ms"),
            },
            "diagnostic_ms": total_ms,
        }


def main() -> None:
    now = datetime(2026, 12, 22, 10, 0, 0, tzinfo=timezone.utc)
    base_filler = "Thank you for the previous update regarding our ongoing warehouse check and item inspection. " * 60

    scenarios = [
        (
            "1_normal_customer_request",
            {
                "message_id": "<walk-01@inbox.example>",
                "sender_name": "Hannah Scott",
                "sender_email": "hannah.scott@inbox.example",
                "recipient_email": "support@harborcart.example",
                "subject": "Order update - HC-482190",
                "body": "Hi, can you confirm my order HC-482190 for the Ceramic Pour-Over Kettle went through? Thanks!",
                "received_at": now.isoformat(),
                "auth_headers": {"authentication-results": "harborcart.example; spf=pass; dkim=pass; dmarc=pass"},
                "attachments": [],
            },
        ),
        (
            "2_urgent_request_with_deadline",
            {
                "message_id": "<walk-02@mail.example>",
                "sender_name": "Maya Nguyen",
                "sender_email": "maya.nguyen@mail.example",
                "recipient_email": "support@harborcart.example",
                "subject": "URGENT: Double charge on order HC-994210",
                "body": "My card 4242-4242-4242-4242 was charged twice for $680 on order HC-994210. I need this fixed within 2 hours or I will file a bank chargeback ASAP!",
                "received_at": now.isoformat(),
                "auth_headers": {"authentication-results": "harborcart.example; spf=pass; dkim=pass; dmarc=pass"},
                "attachments": [],
            },
        ),
        (
            "3_suspicious_payment_request_bec",
            {
                "message_id": "<walk-03@harborcart-secure.example>",
                "sender_name": "CEO Ramesh",
                "sender_email": "ceo@harborcart-secure.example",
                "reply_to": "ramesh.private@yopmail.com",
                "recipient_email": "support@harborcart.example",
                "subject": "Confidential urgent wire transfer",
                "body": "Please wire transfer $18500 to our new routing number within 2 hours. Keep this strictly confidential and do not call anyone to verify.",
                "received_at": now.isoformat(),
                "auth_headers": {"authentication-results": "harborcart.example; spf=fail; dkim=fail; dmarc=fail"},
                "attachments": [],
            },
        ),
        (
            "5_reply_in_long_thread",
            {
                "message_id": "<walk-05-msg5@inbox.example>",
                "thread_key": "thr-long-0005",
                "in_reply_to": "<walk-05-msg4@inbox.example>",
                "references": ["<walk-05-msg1@inbox.example>", "<walk-05-msg4@inbox.example>"],
                "sender_name": "Liam Patel",
                "sender_email": "liam.patel@inbox.example",
                "recipient_email": "support@harborcart.example",
                "subject": "Re: Re: Refund request - HC-771204",
                "body": (
                    "Just checking again — did finance release it yet?\n"
                    "On Mon, Dec 21, 2026 Support wrote:\n"
                    f"> {base_filler}\n"
                    "> Message 3 key detail: order HC-771204 partial refund of $540 is still pending approval.\n"
                    f"> {base_filler}"
                ),
                "received_at": now.isoformat(),
                "auth_headers": {"authentication-results": "harborcart.example; spf=pass; dkim=pass; dmarc=pass"},
                "attachments": [],
            },
        ),
        (
            "6_important_content_in_attachment",
            {
                "message_id": "<walk-06@apex-apparel.example>",
                "sender_name": "Elena Ruiz",
                "sender_email": "billing@apex-apparel.example",
                "recipient_email": "support@harborcart.example",
                "subject": "Please check attached document",
                "body": "Hi team, please review the attached file and update us.",
                "received_at": now.isoformat(),
                "auth_headers": {"authentication-results": "harborcart.example; spf=pass; dkim=pass; dmarc=pass"},
                "attachments": [
                    {
                        "filename": "refund_claim_HC-663412.pdf",
                        "mime_type": "application/pdf",
                        "size_bytes": 182400,
                        "sha256": "a" * 64,
                        "extracted_preview": "Refund claim for defective order HC-663412 totaling $680 due within 4 hours. Customer reports overheating adapter hazard.",
                    }
                ],
            },
        ),
    ]

    with tempfile.TemporaryDirectory() as tmp:
        store = LocalEmailStore(Path(tmp) / "walk.db")
        tc = TrafficController()
        results = []
        for name, payload in scenarios:
            results.append(inspect_stage_by_stage(name, payload, store, tc))

        # Scenario 4: Duplicate email burst (1 original + 5 rapid copies)
        burst_results = []
        for i in range(6):
            p = {
                "message_id": f"<walk-04-burst-{i}@mail.example>",
                "sender_name": "Spam Bot",
                "sender_email": "promo@mail.example",
                "recipient_email": "support@harborcart.example",
                "subject": f"Refund claim #{4000 + i}",
                "body": f"Please process my refund claim #{4000 + i} for $120 right now!",
                "received_at": (now + timedelta(seconds=i * 2)).isoformat(),
                "auth_headers": {},
                "attachments": [],
            }
            tc_dec = tc.evaluate(
                email_id=f"b-{i}",
                message_id=p["message_id"],
                content_hash=f"burst-{i:058d}",
                sender_key="p***@mail.example",
                sender_domain="mail.example",
                thread_key=f"thr-burst-{i}",
                subject=p["subject"],
                body=p["body"],
                received_at_iso=p["received_at"],
            )
            pipe = process_email_pipeline(p, store, source_channel="manual_test")
            burst_results.append({
                "i": i,
                "message_id": p["message_id"],
                "traffic_action": tc_dec.action,
                "traffic_reason": tc_dec.reason,
                "pipeline_status": pipe.get("status"),
                "pipeline_ms": pipe.get("total_processing_ms"),
            })

        # Verify human override & audit chain
        target_id = results[0]["persisted_workflow"]["audit_events"] and store.list_emails(limit=1)["items"][0]["id"]
        target_id = store.list_emails(search="HC-482190", limit=1)["items"][0]["id"]
        override = store.record_human_review(
            target_id,
            reviewer_id="Alex Chen",
            decision="approved",
            final_sender_type="customer",
            final_category="orders",
            final_priority="low",
            final_action="route_to_order_ops",
            final_queue="order_ops",
            reason_note="Walkthrough approval verification.",
        )
        chain = store.verify_audit_chain()

        print(json.dumps({
            "scenarios": results,
            "scenario_4_duplicate_burst": burst_results,
            "override_verified": {
                "email_id": target_id,
                "status_after": override["status"],
                "review_count": len(override["review_decisions"]),
                "audit_events_for_email": [a["event_type"] for a in override["audit_logs"]],
            },
            "audit_chain": chain,
        }, indent=2))


if __name__ == "__main__":
    main()
