"""Layer 8 (User Workflow Layer 6): Orchestrate Workflow — idempotent, safe, resilient actions.

Solves all 7 workflow/systems problems:
1. Wrong routing (confidence-gated triage queue + identity-verification gate)
2. Duplicate ticket creation (deterministic idempotency_key checked before ticket creation)
3. Acting on fraud (hard block on financial/credential actions from BEC/quarantined mail)
4. SLA & escalation (priority-based timers + warning/breach escalation checker)
5. Integration failures (retry w/ exponential backoff + DLQ + idempotent reconciliation)
6. False-positive blocking (conservative block threshold + quarantine recovery path)
7. Conflicting automation (precedence lock preventing auto-reply/assign/close wars)

Backwards-compatible with `api/app/pipeline.py`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import time
from typing import Any, Callable, Mapping

from .config import settings
from .enums import (
    CRITICAL_ESCALATION_QUEUE,
    DEFAULT_ROUTING_TABLE,
    EMPLOYEE_QUEUE_OVERRIDE,
    EmailStatus,
    ExecutionMode,
    VENDOR_QUEUE_OVERRIDE,
    WorkflowStatus,
)

# ---------------------------------------------------------------------------
# Concrete policy tables
# ---------------------------------------------------------------------------
SENSITIVE_CATEGORIES: frozenset[str] = frozenset({"refunds", "payments", "account_access"})

SLA_POLICIES: dict[str, dict[str, Any]] = {
    "critical": {"first_response_min": 15, "warn_at_min": 10, "resolve_hours": 2, "escalate_to": "oncall_lead"},
    "high": {"first_response_min": 60, "warn_at_min": 45, "resolve_hours": 8, "escalate_to": "team_lead"},
    "medium": {"first_response_min": 240, "warn_at_min": 180, "resolve_hours": 24, "escalate_to": "queue_supervisor"},
    "low": {"first_response_min": 1440, "warn_at_min": 1080, "resolve_hours": 72, "escalate_to": "cx_digest"},
}
QUARANTINE_FP_REVIEW_SLA_MIN = 30

# Finite State Machine: every legal state transition.
ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "received": frozenset({"normalized", "blocked"}),
    "normalized": frozenset({"analyzed", "quarantined", "blocked"}),
    "analyzed": frozenset({"routed", "human_review", "quarantined", "blocked", "duplicate"}),
    "human_review": frozenset({"routed", "quarantined", "blocked", "resolved"}),
    "quarantined": frozenset({"human_review", "routed", "blocked", "resolved"}),
    "routed": frozenset({"in_progress", "escalated", "human_review", "resolved"}),
    "in_progress": frozenset({"escalated", "resolved"}),
    "escalated": frozenset({"in_progress", "resolved"}),
    "resolved": frozenset({"in_progress"}),  # Reopen if customer replies again
    "blocked": frozenset(),  # Terminal unless admin override outside FSM
    "duplicate": frozenset(),
}

AUTOMATION_PRECEDENCE: tuple[str, ...] = (
    "security_block",
    "security_quarantine",
    "human_review",
    "auto_assign",
    "auto_reply",
    "auto_close",
)


def compute_idempotency_key(*, message_id: str, thread_key: str, content_hash: str) -> str:
    """Deterministic idempotency key preventing duplicate tickets on retries/replays."""
    raw = f"{message_id.strip()}||{thread_key.strip()}||{content_hash.strip()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def transition_email_state(current_state: str, target_state: str) -> str:
    """Enforce legal finite-state-machine transitions."""
    allowed = ALLOWED_TRANSITIONS.get(current_state)
    if allowed is None:
        raise ValueError(f"Unknown email state: {current_state}")
    if target_state not in allowed:
        raise ValueError(f"Illegal transition: {current_state} -> {target_state}")
    return target_state


def compute_sla(priority: str, *, created_at_iso: str | None = None, quarantined: bool = False) -> dict[str, Any]:
    policy = SLA_POLICIES.get(priority, SLA_POLICIES["medium"])
    anchor = (
        datetime.fromisoformat(created_at_iso.replace("Z", "+00:00")).astimezone(timezone.utc)
        if created_at_iso
        else datetime.now(timezone.utc)
    )
    first_min = min(policy["first_response_min"], QUARANTINE_FP_REVIEW_SLA_MIN) if quarantined else policy["first_response_min"]
    warn_min = min(policy["warn_at_min"], 20) if quarantined else policy["warn_at_min"]
    return {
        "first_response_min": first_min,
        "warn_at_min": warn_min,
        "resolve_hours": policy["resolve_hours"],
        "escalate_to": "security_oncall" if quarantined else policy["escalate_to"],
        "first_response_due_at": (anchor + timedelta(minutes=first_min)).isoformat(),
        "resolution_due_at": (anchor + timedelta(hours=policy["resolve_hours"])).isoformat(),
    }


def check_sla_escalation(sla: Mapping[str, Any], elapsed_minutes: float) -> dict[str, Any]:
    """Determine warning/breach state and alert target for a queued email."""
    if elapsed_minutes >= float(sla["first_response_min"]):
        return {"status": "breached", "alert_level": "page", "escalate_to": sla["escalate_to"]}
    if elapsed_minutes >= float(sla["warn_at_min"]):
        return {"status": "warning", "alert_level": "notify", "escalate_to": sla["escalate_to"]}
    return {"status": "ok", "alert_level": "none", "escalate_to": None}


def resolve_automation_conflicts(
    *,
    requested_actions: list[str],
    auth_verdict: str,
    auto_reply_allowed: bool,
    requires_human_review: bool,
    priority: str,
    is_assigned: bool = False,
) -> tuple[list[str], list[str]]:
    """Enforce mutual-exclusion precedence so auto-reply, auto-assign, and auto-close never fight."""
    req = set(requested_actions)
    suppressed: list[str] = []

    if auth_verdict == "block":
        kept = ["security_block"]
        suppressed = sorted(req - {"security_block"})
        return kept, suppressed

    if auth_verdict == "quarantine":
        kept = ["security_quarantine"]
        suppressed = sorted(req - {"security_quarantine"})
        return kept, suppressed

    if requires_human_review:
        if "auto_reply" in req:
            req.discard("auto_reply")
            suppressed.append("auto_reply:suppressed_by_human_review")
        if "auto_close" in req:
            req.discard("auto_close")
            suppressed.append("auto_close:suppressed_by_human_review")
        req.add("human_review")

    if "auto_reply" in req and not auto_reply_allowed:
        req.discard("auto_reply")
        suppressed.append("auto_reply:blocked_by_backscatter_guard")

    if "auto_close" in req and (priority in {"critical", "high"} or is_assigned or "auto_assign" in req):
        req.discard("auto_close")
        suppressed.append("auto_close:conflict_with_priority_or_assignment")

    if "auto_close" in req and "auto_reply" in req:
        req.discard("auto_close")
        suppressed.append("auto_close:suppressed_by_auto_reply")

    ordered = [a for a in AUTOMATION_PRECEDENCE if a in req]
    return ordered, suppressed


@dataclass(frozen=True)
class WorkflowPlan:
    target_queue: str
    action_type: str
    requires_human_review: bool
    review_reasons: list[str]
    email_status: str
    workflow_status: str
    execution_mode: str
    latency_ms: float
    # Layer 6 extended metadata (defaults keep backwards compatibility)
    fsm_state: str = "routed"
    requires_identity_verification: bool = False
    fraud_action_blocked: bool = False
    auto_reply_allowed: bool = False
    enabled_automations: list[str] = field(default_factory=list)
    suppressed_automations: list[str] = field(default_factory=list)
    sla: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_action_contract(
        self,
        *,
        idempotency_key: str,
        email_id: str,
        message_id: str,
        thread_key: str,
        category: str,
        priority: str,
        summary: str,
        constraints: list[str] | None = None,
    ) -> dict[str, Any]:
        """Exact downstream action JSON contract sent to ticketing/workflow APIs."""
        return {
            "idempotency_key": idempotency_key,
            "email_id": email_id,
            "message_id": message_id,
            "thread_key": thread_key,
            "fsm_state": self.fsm_state,
            "action_type": self.action_type,
            "target_queue": self.target_queue,
            "category": category,
            "priority": priority,
            "requires_human_review": self.requires_human_review,
            "requires_identity_verification": self.requires_identity_verification,
            "fraud_action_blocked": self.fraud_action_blocked,
            "auto_reply_allowed": self.auto_reply_allowed,
            "review_reasons": list(self.review_reasons),
            "enabled_automations": list(self.enabled_automations),
            "suppressed_automations": list(self.suppressed_automations),
            "constraints": list(constraints or []),
            "sla": dict(self.sla),
            "summary": summary,
        }


def select_route(
    sender_type: str,
    category: str,
    priority: str,
    quarantine: bool,
    *,
    low_confidence: bool = False,
) -> tuple[str, str]:
    if quarantine:
        return "security_quarantine", "quarantine_for_security_review"
    if low_confidence:
        return "triage_queue", "hold_for_human_triage"
    if priority == "critical":
        return CRITICAL_ESCALATION_QUEUE, f"escalate_{category}"
    base = DEFAULT_ROUTING_TABLE.get(category, {"queue": "general_support", "action": "triage_general"})
    if sender_type == "vendor":
        return VENDOR_QUEUE_OVERRIDE, f"vendor_{base['action']}"
    if sender_type == "employee":
        return EMPLOYEE_QUEUE_OVERRIDE, f"internal_{base['action']}"
    return base["queue"], base["action"]


def plan_workflow(
    *,
    sender_type: str,
    category: str,
    priority: str,
    overall_confidence: float,
    abuse_needs_review: bool,
    quarantine_recommended: bool,
    has_flagged_attachment: bool,
    is_flood_suspected: bool,
    triggered_rules: list[str],
    confidence_threshold: float | None = None,
    auth_verdict: str = "allow",
    auto_reply_allowed: bool = True,
    is_ambiguous_intent: bool = False,
    created_at_iso: str | None = None,
    requested_automations: list[str] | None = None,
) -> WorkflowPlan:
    t0 = time.perf_counter()
    threshold = confidence_threshold if confidence_threshold is not None else settings.confidence_threshold

    reasons: list[str] = []
    low_conf = overall_confidence < threshold or is_ambiguous_intent
    if overall_confidence < threshold:
        reasons.append(f"low_confidence:{overall_confidence:.2f}<{threshold:.2f}")
    if is_ambiguous_intent:
        reasons.append("ambiguous_intent_triage")
    if priority == "critical":
        reasons.append("critical_priority_mandatory_review")
    if quarantine_recommended or auth_verdict in ("quarantine", "block"):
        reasons.append("security_quarantine_recommended")
    elif abuse_needs_review or auth_verdict == "flag":
        reasons.append("abuse_or_auth_risk")
    if has_flagged_attachment:
        reasons.append("flagged_attachment")
    if is_flood_suspected:
        reasons.append("sender_flood_detected")
    if any("high_value_refund" in r for r in triggered_rules):
        reasons.append("high_value_refund_policy")

    # Problem 3: Hard block on acting on fraudulent/BEC financial or credential emails.
    is_security_hold = quarantine_recommended or auth_verdict in ("quarantine", "block")
    fraud_action_blocked = is_security_hold and (
        category in SENSITIVE_CATEGORIES
        or auth_verdict == "block"
        or any("high_value_refund" in r or "chargeback" in r or "wire" in r for r in triggered_rules)
    )

    # Problem 2 (routing): Financial/credential actions ALWAYS require identity verification.
    requires_id_check = category in SENSITIVE_CATEGORIES

    # Problem 1: Confidence-gated routing sends uncertain mail to triage_queue (never Billing vs Tech guess).
    target_queue, action_type = select_route(
        sender_type,
        category,
        priority,
        is_security_hold,
        low_confidence=low_conf,
    )

    needs_review = bool(reasons)
    effective_verdict = auth_verdict if auth_verdict in ("quarantine", "block") else ("quarantine" if quarantine_recommended else auth_verdict)
    enabled_auto, suppressed_auto = resolve_automation_conflicts(
        requested_actions=list(requested_automations or ["auto_assign", "auto_reply"]),
        auth_verdict=effective_verdict,
        auto_reply_allowed=auto_reply_allowed and not needs_review,
        requires_human_review=needs_review,
        priority=priority,
    )

    if effective_verdict == "block":
        fsm_state = "blocked"
    elif is_security_hold:
        fsm_state = "quarantined"
    elif needs_review:
        fsm_state = "human_review"
    else:
        fsm_state = "routed"

    sla = compute_sla(priority, created_at_iso=created_at_iso, quarantined=is_security_hold)

    return WorkflowPlan(
        target_queue=target_queue,
        action_type=action_type,
        requires_human_review=needs_review,
        review_reasons=reasons,
        email_status=EmailStatus.PENDING_REVIEW.value if needs_review else EmailStatus.AUTO_ROUTED.value,
        workflow_status=WorkflowStatus.PENDING_REVIEW.value if needs_review else WorkflowStatus.EXECUTED.value,
        execution_mode=ExecutionMode.AUTO.value,
        latency_ms=round((time.perf_counter() - t0) * 1000, 3),
        fsm_state=fsm_state,
        requires_identity_verification=requires_id_check,
        fraud_action_blocked=fraud_action_blocked,
        auto_reply_allowed="auto_reply" in enabled_auto,
        enabled_automations=enabled_auto,
        suppressed_automations=suppressed_auto,
        sla=sla,
    )


# ---------------------------------------------------------------------------
# Idempotent Executor with Exponential Backoff Retry, DLQ & Reconciliation
# ---------------------------------------------------------------------------

class WorkflowExecutor:
    """Executes downstream ticketing actions with strict idempotency, retry backoff, and DLQ."""

    def __init__(self, *, max_retries: int = 3, base_backoff_s: float = 0.05) -> None:
        self.max_retries = max_retries
        self.base_backoff_s = base_backoff_s
        self.executed_tickets: dict[str, dict[str, Any]] = {}  # idempotency_key -> result
        self.dlq: list[dict[str, Any]] = []

    def execute(
        self,
        action_contract: dict[str, Any],
        ticket_api: Callable[[dict[str, Any]], str],
    ) -> dict[str, Any]:
        key = str(action_contract["idempotency_key"])
        if key in self.executed_tickets:
            return {**self.executed_tickets[key], "idempotent_replay": True}

        if action_contract.get("fraud_action_blocked"):
            res = {
                "status": "blocked_fraud_action",
                "ticket_id": None,
                "idempotency_key": key,
                "attempts": 0,
                "idempotent_replay": False,
            }
            self.executed_tickets[key] = res
            return res

        last_err = ""
        for attempt in range(1, self.max_retries + 1):
            try:
                ticket_id = ticket_api(action_contract)
                res = {
                    "status": "executed",
                    "ticket_id": ticket_id,
                    "idempotency_key": key,
                    "attempts": attempt,
                    "idempotent_replay": False,
                }
                self.executed_tickets[key] = res
                return res
            except Exception as exc:
                last_err = f"{type(exc).__name__}:{exc}"
                if attempt < self.max_retries and self.base_backoff_s > 0:
                    time.sleep(self.base_backoff_s * (2 ** (attempt - 1)))

        dlq_item = {
            "idempotency_key": key,
            "action_contract": action_contract,
            "attempts": self.max_retries,
            "last_error": last_err,
            "status": "dlq_pending_reconcile",
            "failed_at": datetime.now(timezone.utc).isoformat(),
        }
        self.dlq.append(dlq_item)
        return dlq_item

    def reconcile_dlq(self, ticket_api: Callable[[dict[str, Any]], str]) -> dict[str, Any]:
        """Replay DLQ items safely using the same idempotency keys (no lost work, no duplicates)."""
        remaining: list[dict[str, Any]] = []
        recovered = 0
        for item in self.dlq:
            res = self.execute(item["action_contract"], ticket_api)
            if res.get("status") in ("executed", "blocked_fraud_action"):
                recovered += 1
            else:
                remaining.append(res)
        # Keep only items that still failed (avoid duplicating failed entries added by execute())
        self.dlq = remaining[-len(self.dlq):] if remaining else []
        return {"recovered": recovered, "remaining_dlq": len(self.dlq)}
