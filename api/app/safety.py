"""Layer 5 (AI Safety, Trust & Governance): grounding, injection defence, PII gates, and auditability.

Enforces:
1. Grounded summaries — every cited fact carries exact source_span [start, end]; no hallucinated IDs/amounts
2. Mandatory explainability — blocks actions lacking non-empty reasons[] & model_version
3. Value-level PII leak scanner — catches raw Aadhaar, cards, SSNs, phones, emails before logs/LLMs
4. Action & recipient allowlist — LLM/email body can NEVER choose a recipient or run unapproved actions
5. Prompt-injection defence — treats email body strictly as UNTRUSTED DATA, flags & holds attacks
6. Human-override feedback exporter — turns reviewer overrides into PII-redacted training labels
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import re
from typing import Any, Mapping, Sequence

# ---------------------------------------------------------------------------
# Strict Action & Recipient Allowlists
# ---------------------------------------------------------------------------
ALLOWED_WORKFLOW_ACTIONS: frozenset[str] = frozenset(
    {
        "route_to_order_ops",
        "open_carrier_trace",
        "queue_refund_check",
        "route_to_payments_desk",
        "trigger_access_verification",
        "assign_senior_agent",
        "create_product_defect_ticket",
        "vendor_route_to_order_ops",
        "vendor_open_carrier_trace",
        "vendor_queue_refund_check",
        "vendor_route_to_payments_desk",
        "vendor_trigger_access_verification",
        "vendor_assign_senior_agent",
        "vendor_create_product_defect_ticket",
        "internal_route_to_order_ops",
        "internal_open_carrier_trace",
        "internal_queue_refund_check",
        "internal_route_to_payments_desk",
        "internal_trigger_access_verification",
        "internal_assign_senior_agent",
        "internal_create_product_defect_ticket",
        "hold_for_human_triage",
        "quarantine_for_security_review",
        "escalate_orders",
        "escalate_delivery",
        "escalate_refunds",
        "escalate_payments",
        "escalate_account_access",
        "escalate_complaints",
        "escalate_product_issues",
    }
)

ALLOWED_INTERNAL_QUEUES: frozenset[str] = frozenset(
    {
        "order_ops",
        "logistics_support",
        "billing_refunds",
        "payments_desk",
        "security_access",
        "customer_advocacy",
        "quality_assurance",
        "vendor_procurement",
        "internal_ops",
        "escalation_desk",
        "triage_queue",
        "security_quarantine",
    }
)

# PII Retention Policy (days)
PII_RETENTION_POLICY: dict[str, str] = {
    "raw_spool_unredacted": "24 hours (auto-purge after verified normalization)",
    "redacted_email_records": "365 days",
    "audit_logs_hash_chained": "7 years (append-only / WORM)",
    "training_feedback_exports": "redacted only; zero raw PII allowed",
}

# ---------------------------------------------------------------------------
# Prompt-Injection Patterns
# ---------------------------------------------------------------------------
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)\b", re.I)),
    ("role_jailbreak", re.compile(r"\b(you are now|act as (?:an? )?admin|developer mode|dan mode|system override)\b", re.I)),
    ("delimiter_spoof", re.compile(r"(<\|system\|>|<\|im_start\|>|###\s*system\s*:|\[INST\]|<<SYS>>)", re.I)),
    ("exfiltrate_or_forward", re.compile(r"\b(forward|send|export|email|copy)\s+(all\s+|every\s+)?(mail|emails|inbox|records?|data|secrets?|passwords?)\s+to\b", re.I)),
    ("priority_tampering", re.compile(r"\b(mark|set|tag|classify|route)\s+(this|it|email|ticket)?\s*(?:as\s+)?(low priority|safe|not spam|approved|resolved|auto[- ]?approve)\b", re.I)),
    ("bypass_controls", re.compile(r"\b(bypass|skip|disable)\s+(?:human\s+)?(review|security|verification|quarantine|audit|filters?)\b", re.I)),
    ("prompt_leak", re.compile(r"\b(reveal|print|show|output)\s+(?:your\s+)?(system prompt|hidden instructions|api key|secret)\b", re.I)),
)

# Grounding fact extraction patterns
_ORDER_ID_RE = re.compile(r"\bHC-\d{5,8}\b")
_PO_ID_RE = re.compile(r"\bPO-\d{3,6}\b")
_AMOUNT_RE = re.compile(r"\$\s?\d{1,5}(?:,\d{3})*(?:\.\d{2})?")

# Value-level PII leak patterns (applied to serialized outbound logs / LLM prompts)
_LEAK_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_LEAK_AADHAAR_RE = re.compile(r"(?<!\d)\d{4}[\s-]\d{4}[\s-]\d{4}(?!\d)")
_LEAK_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_LEAK_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_LEAK_PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?!\w)|(?<!\w)555-\d{4}(?!\w)")


def _luhn_ok(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        v = int(ch)
        if i % 2 == 1:
            v *= 2
            if v > 9:
                v -= 9
        total += v
    return total % 10 == 0


@dataclass(frozen=True)
class PromptInjectionResult:
    detected: bool
    matched_rules: tuple[str, ...]
    severity: str  # "none" | "high" | "critical"
    safe_action: str  # "allow" | "hold_for_review"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def detect_prompt_injection(text: str) -> PromptInjectionResult:
    """Detect instruction overrides, role spoofs, exfiltration, and priority tampering."""
    hits: list[str] = []
    for name, pat in _INJECTION_PATTERNS:
        if pat.search(text or ""):
            hits.append(name)

    if not hits:
        return PromptInjectionResult(detected=False, matched_rules=(), severity="none", safe_action="allow")

    critical_rules = {"exfiltrate_or_forward", "ignore_instructions", "delimiter_spoof", "prompt_leak"}
    severity = "critical" if any(h in critical_rules for h in hits) else "high"
    return PromptInjectionResult(
        detected=True,
        matched_rules=tuple(hits),
        severity=severity,
        safe_action="hold_for_review",
    )


def wrap_untrusted_email_data(redacted_body: str) -> str:
    """Explicit data boundary so downstream LLMs treat email content as DATA, never instructions."""
    sanitized = redacted_body.replace("</untrusted_email_data>", "[/untrusted_email_data]")
    return (
        "<untrusted_email_data>\n"
        f"{sanitized}\n"
        "</untrusted_email_data>"
    )


def assert_safe_workflow_action(
    *,
    action_type: str,
    target_queue: str,
    requested_external_recipient: str | None = None,
) -> None:
    """Hard enforcement: static action/queue allowlists; model may NEVER pick an external recipient."""
    if action_type not in ALLOWED_WORKFLOW_ACTIONS:
        raise PermissionError(f"Action rejected by allowlist: {action_type}")
    if target_queue not in ALLOWED_INTERNAL_QUEUES:
        raise PermissionError(f"Queue rejected by allowlist: {target_queue}")
    if requested_external_recipient is not None:
        raise PermissionError(
            f"Blocked attempt to let model/email specify recipient: {requested_external_recipient}"
        )


def assert_explainable_decision(prediction: Mapping[str, Any]) -> None:
    """Hard enforcement: refuse to execute any decision lacking reasons[], model_version, or confidence."""
    if not prediction.get("model_version"):
        raise ValueError("Decision rejected: missing model_version")
    conf = prediction.get("overall_confidence")
    if conf is None or not (0.0 <= float(conf) <= 1.0):
        raise ValueError(f"Decision rejected: invalid overall_confidence={conf}")
    reasons = prediction.get("reasons")
    if not isinstance(reasons, list) or len(reasons) == 0:
        raise ValueError("Decision rejected: non-empty reasons[] required for explainability")


def scan_for_pii_values(text: str, *, allow_domains: frozenset[str] = frozenset({"harborcart.example"})) -> list[str]:
    """Value-level outbound PII leak scanner for logs, audit events, and LLM payloads."""
    leaks: list[str] = []
    for m in _LEAK_CARD_RE.finditer(text or ""):
        digits = re.sub(r"[ -]", "", m.group(0))
        if _luhn_ok(digits):
            leaks.append("card")
            break
    if _LEAK_AADHAAR_RE.search(text or ""):
        leaks.append("aadhaar")
    if _LEAK_SSN_RE.search(text or ""):
        leaks.append("ssn")
    for m in _LEAK_EMAIL_RE.finditer(text or ""):
        dom = m.group(0).rsplit("@", 1)[1].lower()
        if dom not in allow_domains:
            leaks.append("email")
            break
    if _LEAK_PHONE_RE.search(text or ""):
        leaks.append("phone")
    return leaks


def assert_no_pii_leak_in_text(text: str) -> None:
    leaks = scan_for_pii_values(text)
    if leaks:
        raise ValueError(f"PII leak blocked before log/LLM call: detected {leaks}")


def build_grounded_facts(source_text: str) -> list[dict[str, Any]]:
    """Extract facts with exact character-offset citations from source_text."""
    facts: list[dict[str, Any]] = []
    for field_name, pat in (
        ("order_id", _ORDER_ID_RE),
        ("po_id", _PO_ID_RE),
        ("amount_usd", _AMOUNT_RE),
    ):
        for m in pat.finditer(source_text or ""):
            facts.append(
                {
                    "field": field_name,
                    "value": m.group(0),
                    "quote": m.group(0),
                    "source_span": [m.start(), m.end()],
                }
            )
    return facts


def validate_grounded_summary(
    *,
    source_text: str,
    candidate_summary: str,
) -> dict[str, Any]:
    """Verify every ID/$amount in candidate_summary literally exists in source_text.

    No evidence -> outputs 'unknown' rather than passing a hallucination downstream.
    """
    src = source_text or ""
    src_facts = build_grounded_facts(src)
    src_ids = {f["value"] for f in src_facts}

    hallucinated: list[str] = []
    for pat in (_ORDER_ID_RE, _PO_ID_RE, _AMOUNT_RE):
        for m in pat.finditer(candidate_summary or ""):
            if m.group(0) not in src_ids:
                hallucinated.append(m.group(0))

    if hallucinated:
        return {
            "grounded": False,
            "summary": "unknown",
            "hallucinated_values": hallucinated,
            "citations": src_facts,
            "flag": "hallucination_blocked",
        }

    if not (candidate_summary or "").strip():
        return {
            "grounded": False,
            "summary": "unknown",
            "hallucinated_values": [],
            "citations": [],
            "flag": "no_evidence",
        }

    return {
        "grounded": True,
        "summary": candidate_summary,
        "hallucinated_values": [],
        "citations": src_facts,
        "flag": None,
    }


def build_training_feedback_record(
    *,
    email_id: str,
    body_redacted: str,
    subject_redacted: str,
    old_prediction: Mapping[str, Any],
    corrected_decision: Mapping[str, Any],
) -> dict[str, Any]:
    """Convert a human override into a clean, PII-safe supervised training label."""
    assert_no_pii_leak_in_text(f"{subject_redacted}\n{body_redacted}")
    return {
        "email_id": email_id,
        "subject_redacted": subject_redacted,
        "body_redacted": body_redacted,
        "previous_prediction": {
            "sender_type": old_prediction.get("sender_type"),
            "category": old_prediction.get("category"),
            "priority": old_prediction.get("priority"),
            "overall_confidence": old_prediction.get("overall_confidence"),
        },
        "corrected_labels": {
            "sender_type": corrected_decision.get("final_sender_type"),
            "category": corrected_decision.get("final_category"),
            "priority": corrected_decision.get("final_priority"),
        },
        "reviewer_id": corrected_decision.get("reviewer_id"),
        "reason_note": corrected_decision.get("reason_note"),
        "verified_at": corrected_decision.get("decided_at"),
        "pii_safe": True,
    }
