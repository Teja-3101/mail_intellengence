#!/usr/bin/env python3
"""Export real Python 8-layer pipeline outputs for the static GitHub Pages demo (docs/data.js)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.pipeline import process_email_pipeline, reset_traffic_controller  # noqa: E402
from app.store import LocalEmailStore  # noqa: E402


def main() -> None:
    docs_dir = REPO_ROOT / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    samples = json.loads((REPO_ROOT / "data" / "sample_emails.json").read_text(encoding="utf-8"))

    with tempfile.TemporaryDirectory() as tmp:
        store = LocalEmailStore(Path(tmp) / "pages.db")
        reset_traffic_controller(store)
        for item in samples:
            process_email_pipeline(item, store, source_channel="sample_seed")

        # Also include the iconic LIVE-0881 Technical Support example
        live_demo = {
            "message_id": "<LIVE-0881@harborcart.example>",
            "sender_name": "Elena Vance (VP of Engineering)",
            "sender_email": "elena.vance@apexcloud.example",
            "recipient_email": "support@harborcart.example",
            "subject": "URGENT: Production API 502 errors & TLS certificate expiry (TKT-88412)",
            "body": (
                "Hi Support Team,\n\n"
                "Production is blocked! Our engineering lead Marcus Patel is seeing 502/TLS handshake failures "
                "on webhook endpoints under TKT-88412 and INC-9021. Please investigate the server logs, deploy "
                "a hotfix within 4 hours, and confirm status to Marcus Patel. This impacts our $48,500 enterprise SLA.\n\n"
                "Thanks,\nElena Vance\nVP of Engineering, Apex Cloud Corp"
            ),
            "received_at": "2026-12-22T15:45:00Z",
            "source_channel": "manual_test",
            "attachments": [],
        }
        process_email_pipeline(live_demo, store, source_channel="manual_test")

        metrics = store.get_dashboard_metrics()
        all_items = []
        offset = 0
        while True:
            page = store.list_emails(limit=200, offset=offset)
            batch = page["items"]
            if not batch:
                break
            all_items.extend(batch)
            offset += len(batch)
            if len(batch) < 200:
                break

        details = {}
        for row in all_items:
            d = store.get_email_detail(row["id"])
            if d:
                pred = d["predictions"][0] if d["predictions"] else None
                wf = d["workflow_runs"][0] if d["workflow_runs"] else None
                details[row["id"]] = {
                    "id": d["id"],
                    "message_id": d["message_id"],
                    "thread_key": d["thread"]["thread_key"],
                    "thread_count": d["thread"]["message_count"],
                    "source_channel": d["source_channel"],
                    "sender_name_masked": d["sender_name_masked"],
                    "sender_email_masked": d["sender_email_masked"],
                    "sender_domain": d["sender_domain"],
                    "subject_redacted": d["subject_redacted"],
                    "body_redacted": d["body_redacted"],
                    "short_summary": d["short_summary"],
                    "received_at": d["received_at"],
                    "status": d["status"],
                    "auth_status": d["auth_status"],
                    "abuse_risk_score": d["abuse_risk_score"],
                    "risk_flags": d["risk_flags"],
                    "pii_summary": d["pii_summary"],
                    "extracted_entities": d["extracted_entities"],
                    "total_processing_ms": d["total_processing_ms"],
                    "attachments": [
                        {
                            "filename": a["filename"],
                            "scan_status": a["scan_status"],
                            "extracted_preview_redacted": a["extracted_preview_redacted"],
                        }
                        for a in d["attachments"]
                    ],
                    "prediction": {
                        "sender_type": pred["sender_type"],
                        "category": pred["category"],
                        "priority": pred["priority"],
                        "overall_confidence": pred["overall_confidence"],
                        "probabilities": pred["probabilities"],
                        "explanation": pred["explanation"],
                        "recommended_queue": pred["recommended_queue"],
                        "recommended_action": pred["recommended_action"],
                    } if pred else None,
                    "workflow": {
                        "auto_reply_allowed": wf["payload"].get("auto_reply_allowed"),
                        "fraud_action_blocked": wf["payload"].get("fraud_action_blocked"),
                        "requires_identity_verification": wf["payload"].get("requires_identity_verification"),
                        "sla": wf["payload"].get("sla"),
                    } if wf else None,
                }
        audit_items = store.list_audit_logs(limit=120)
        model_metrics_path = REPO_ROOT / "api" / "models" / "model_metrics.json"
        model_metrics = json.loads(model_metrics_path.read_text(encoding="utf-8")) if model_metrics_path.exists() else {}

        payload = {
            "metrics": metrics,
            "modelMetrics": model_metrics,
            "emails": all_items,
            "details": details,
            "audit": audit_items,
        }
        (docs_dir / "data.js").write_text(
            "window.EMAIL_AI_DATA = " + json.dumps(payload, separators=(",", ":")) + ";\n",
            encoding="utf-8",
        )
        print(f"Exported docs/data.js: emails={len(all_items)}, details={len(details)}, audit={len(audit_items)}, bytes={(docs_dir / 'data.js').stat().st_size}")


if __name__ == "__main__":
    main()
