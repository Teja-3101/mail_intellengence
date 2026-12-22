"""Tests for Layer 6 (Workflow Orchestration): all 7 problems, FSM, SLA, idempotency, DLQ."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.workflow import (  # noqa: E402
    WorkflowExecutor,
    check_sla_escalation,
    compute_idempotency_key,
    compute_sla,
    plan_workflow,
    resolve_automation_conflicts,
    transition_email_state,
)


class WorkflowLayerSixTests(unittest.TestCase):
    def test_01_low_confidence_routes_to_triage_queue_and_sensitive_requires_id_check(self) -> None:
        wf = plan_workflow(
            sender_type="customer",
            category="payments",
            priority="medium",
            overall_confidence=0.61,
            abuse_needs_review=False,
            quarantine_recommended=False,
            has_flagged_attachment=False,
            is_flood_suspected=False,
            triggered_rules=[],
        )
        self.assertEqual(wf.target_queue, "triage_queue")
        self.assertEqual(wf.fsm_state, "human_review")
        self.assertTrue(wf.requires_identity_verification)
        self.assertFalse(wf.auto_reply_allowed)

    def test_02_idempotency_prevents_duplicate_tickets_across_retries(self) -> None:
        key = compute_idempotency_key(
            message_id="<hc-00317@harborcart.example>",
            thread_key="thr-0179",
            content_hash="abc123",
        )
        wf = plan_workflow(
            sender_type="customer",
            category="orders",
            priority="medium",
            overall_confidence=0.89,
            abuse_needs_review=False,
            quarantine_recommended=False,
            has_flagged_attachment=False,
            is_flood_suspected=False,
            triggered_rules=[],
        )
        contract = wf.to_action_contract(
            idempotency_key=key,
            email_id="em-1",
            message_id="<hc-00317@harborcart.example>",
            thread_key="thr-0179",
            category="orders",
            priority="medium",
            summary="Order status check",
        )
        created: list[str] = []

        def fake_api(_c: dict) -> str:
            tid = f"TKT-{len(created) + 1}"
            created.append(tid)
            return tid

        exec_ = WorkflowExecutor(max_retries=3, base_backoff_s=0.0)
        r1 = exec_.execute(contract, fake_api)
        r2 = exec_.execute(contract, fake_api)
        r3 = exec_.execute(contract, fake_api)
        self.assertEqual(len(created), 1)
        self.assertEqual(r1["ticket_id"], "TKT-1")
        self.assertTrue(r2["idempotent_replay"])
        self.assertEqual(r3["ticket_id"], "TKT-1")

    def test_03_bec_fraud_never_creates_payment_approval_action(self) -> None:
        wf = plan_workflow(
            sender_type="vendor",
            category="payments",
            priority="critical",
            overall_confidence=0.92,
            abuse_needs_review=True,
            quarantine_recommended=True,
            has_flagged_attachment=False,
            is_flood_suspected=False,
            triggered_rules=["critical:chargeback_or_fraud"],
            auth_verdict="quarantine",
            auto_reply_allowed=False,
        )
        self.assertEqual(wf.target_queue, "security_quarantine")
        self.assertEqual(wf.fsm_state, "quarantined")
        self.assertTrue(wf.fraud_action_blocked)
        self.assertFalse(wf.auto_reply_allowed)

        contract = wf.to_action_contract(
            idempotency_key="k-bec",
            email_id="em-bec",
            message_id="<bec@fake.example>",
            thread_key="thr-bec",
            category="payments",
            priority="critical",
            summary="Wire request",
        )
        called = False

        def must_not_call(_c: dict) -> str:
            nonlocal called
            called = True
            return "TKT-BAD"

        res = WorkflowExecutor().execute(contract, must_not_call)
        self.assertFalse(called)
        self.assertEqual(res["status"], "blocked_fraud_action")

    def test_04_sla_timers_and_escalation_levels(self) -> None:
        sla = compute_sla("critical", created_at_iso="2026-12-22T10:00:00+00:00")
        self.assertEqual(sla["first_response_min"], 15)
        self.assertEqual(check_sla_escalation(sla, 5)["status"], "ok")
        self.assertEqual(check_sla_escalation(sla, 11)["status"], "warning")
        breach = check_sla_escalation(sla, 16)
        self.assertEqual(breach["status"], "breached")
        self.assertEqual(breach["alert_level"], "page")
        self.assertEqual(breach["escalate_to"], "oncall_lead")

    def test_05_retry_backoff_dlq_and_idempotent_reconciliation(self) -> None:
        attempts = 0

        def flaky_api(_c: dict) -> str:
            nonlocal attempts
            attempts += 1
            if attempts <= 3:
                raise RuntimeError("ticketing API 503")
            return "TKT-RECOVERED-1"

        exec_ = WorkflowExecutor(max_retries=3, base_backoff_s=0.0)
        contract = {"idempotency_key": "k-dlq", "fraud_action_blocked": False}
        res = exec_.execute(contract, flaky_api)
        self.assertEqual(res["status"], "dlq_pending_reconcile")
        self.assertEqual(len(exec_.dlq), 1)

        rec = exec_.reconcile_dlq(flaky_api)
        self.assertEqual(rec["recovered"], 1)
        self.assertEqual(rec["remaining_dlq"], 0)
        self.assertEqual(exec_.executed_tickets["k-dlq"]["ticket_id"], "TKT-RECOVERED-1")

    def test_06_state_machine_allows_quarantine_recovery_and_blocks_illegal_jump(self) -> None:
        self.assertEqual(transition_email_state("received", "normalized"), "normalized")
        self.assertEqual(transition_email_state("quarantined", "human_review"), "human_review")
        self.assertEqual(transition_email_state("human_review", "routed"), "routed")
        with self.assertRaises(ValueError):
            transition_email_state("received", "resolved")
        with self.assertRaises(ValueError):
            transition_email_state("blocked", "routed")

    def test_07_conflicting_automations_resolved_by_precedence(self) -> None:
        kept, suppressed = resolve_automation_conflicts(
            requested_actions=["auto_reply", "auto_assign", "auto_close"],
            auth_verdict="allow",
            auto_reply_allowed=True,
            requires_human_review=False,
            priority="high",
            is_assigned=True,
        )
        self.assertIn("auto_assign", kept)
        self.assertIn("auto_reply", kept)
        self.assertNotIn("auto_close", kept)
        self.assertTrue(any("auto_close" in s for s in suppressed))


if __name__ == "__main__":
    unittest.main()
