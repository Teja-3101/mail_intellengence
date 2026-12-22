"""Layer 6 (User ML Layer 4): Predict Priority via 6-factor fusion + safety overrides.

Fusion formula (0–100 score):
    priority_score = 100 * (
        0.35 * text_signal
      + 0.15 * sender_vip
      + 0.15 * sla_contract
      + 0.15 * thread_age
      + 0.12 * deadline_proximity
      + 0.08 * past_response_time
    )

Mapping:
    >= 72  -> critical
    50–71  -> high
    28–49  -> medium
    <  28  -> low
Hard safety/fraud rules always floor at critical/high regardless of class imbalance.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
import time
from typing import Any

from .understand import build_feature_text, load_model_bundle, predict_with_probs

PRIORITY_WEIGHTS: dict[str, float] = {
    "text_signal": 0.35,
    "sender_vip": 0.15,
    "sla_contract": 0.15,
    "thread_age": 0.15,
    "deadline_proximity": 0.12,
    "past_response_time": 0.08,
}

_CRITICAL_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("chargeback_or_fraud", re.compile(r"\b(chargeback|fraud alert|account takeover|unauthorized|someone else may have logged)\b", re.I)),
    ("product_safety_hazard", re.compile(r"\b(safety hazard|recall|overheating|smells burnt|fire|shock)\b", re.I)),
    ("legal_or_bbb_threat", re.compile(r"\b(bbb report|attorney|lawyer|legal action|lawsuit)\b", re.I)),
    ("critical_sla_outage", re.compile(r"\b(critical sla|route outage|p1|sev-1|sev1|24 hours)\b", re.I)),
)

_HIGH_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("double_charge", re.compile(r"\b(charged twice|double[- ]charge)\b", re.I)),
    ("high_value_refund", re.compile(r"\$(?:[5-9]\d{2}|[1-9]\d{3,})", re.I)),
    ("urgent_language", re.compile(r"\b(urgent|time-sensitive|right away|deadline|sev-2|sev2|p2)\b", re.I)),
    ("account_locked", re.compile(r"\b(account was locked|locked myself out|access denied)\b", re.I)),
)

_PRIORITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_LABEL_BASE_SCORE = {"low": 0.15, "medium": 0.45, "high": 0.75, "critical": 1.0}


@dataclass(frozen=True)
class PriorityResult:
    priority: str
    priority_confidence: float
    priority_probs: dict[str, float]
    priority_score_100: int
    factor_scores: dict[str, float] = field(default_factory=dict)
    overall_confidence: float = 0.0
    triggered_rules: tuple[str, ...] = ()
    override_applied: bool = False
    latency_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _deadline_score(hours: float | None) -> float:
    if hours is None:
        return 0.10
    if hours <= 2:
        return 1.0
    if hours <= 8:
        return 0.80
    if hours <= 24:
        return 0.55
    if hours <= 72:
        return 0.30
    return 0.15


def _thread_age_score(hours: float) -> float:
    if hours >= 72:
        return 1.0
    if hours >= 24:
        return 0.70
    if hours >= 6:
        return 0.40
    return 0.15


def _past_response_score(hours: float) -> float:
    if hours >= 24:
        return 1.0
    if hours >= 8:
        return 0.65
    if hours >= 2:
        return 0.35
    return 0.10


def predict_priority(
    *,
    sender_domain: str,
    subject_redacted: str,
    body_redacted: str,
    sender_type_confidence: float,
    category_confidence: float,
    abuse_risk_score: float,
    quarantine_recommended: bool,
    has_flagged_attachment: bool,
    extracted_amounts: list[str],
    # Optional fusion context inputs
    is_vip_sender: bool = False,
    sla_tier: str = "standard",  # "enterprise" | "vendor_sla" | "standard"
    thread_age_hours: float = 0.0,
    nearest_deadline_hours: float | None = None,
    past_response_time_hours: float = 0.0,
    sarcasm_detected: bool = False,
    is_ambiguous_intent: bool = False,
    drift_suspected: bool = False,
    model_path: Path | None = None,
) -> PriorityResult:
    t0 = time.perf_counter()
    bundle = load_model_bundle(model_path)
    feat_text = build_feature_text(sender_domain, subject_redacted, body_redacted)
    ml_priority, ml_conf, ml_probs = predict_with_probs(bundle["priority"], feat_text)

    combined_text = f"{subject_redacted}\n{body_redacted}"
    rules: list[str] = []

    # --- 6-Factor Fusion Score (0–100) ---
    expected_text = sum(ml_probs.get(lbl, 0.0) * _LABEL_BASE_SCORE[lbl] for lbl in _LABEL_BASE_SCORE)
    if sarcasm_detected:
        expected_text = min(1.0, expected_text + 0.25)
        rules.append("sentiment:sarcasm_negative_boost")
    high_amt = any(
        float(re.sub(r"[^0-9.]", "", a) or 0) >= 500
        for a in extracted_amounts
    )
    sender_vip_score = 1.0 if is_vip_sender else (0.75 if high_amt else (0.60 if sender_domain == "harborcart.example" else 0.30))
    sla_score = {"enterprise": 1.0, "vendor_sla": 0.75}.get(sla_tier, 0.40)
    age_score = _thread_age_score(thread_age_hours)
    deadline_score = _deadline_score(nearest_deadline_hours)
    resp_score = _past_response_score(past_response_time_hours)

    factor_scores = {
        "text_signal": round(expected_text, 3),
        "sender_vip": round(sender_vip_score, 3),
        "sla_contract": round(sla_score, 3),
        "thread_age": round(age_score, 3),
        "deadline_proximity": round(deadline_score, 3),
        "past_response_time": round(resp_score, 3),
    }
    fusion_100 = int(round(100 * sum(factor_scores[k] * PRIORITY_WEIGHTS[k] for k in PRIORITY_WEIGHTS)))

    if fusion_100 >= 72:
        final_priority = "critical"
    elif fusion_100 >= 50:
        final_priority = "high"
    elif fusion_100 >= 28:
        final_priority = "medium"
    else:
        final_priority = "low"

    # Keep ML prediction when higher if fusion context is absent
    if _PRIORITY_RANK[ml_priority] > _PRIORITY_RANK[final_priority] and thread_age_hours == 0 and nearest_deadline_hours is None:
        final_priority = ml_priority

    # --- Hard Safety / Risk Floors (handles <1% class imbalance on criticals) ---
    for rule_name, pat in _CRITICAL_RULES:
        if pat.search(combined_text):
            rules.append(f"critical:{rule_name}")
            final_priority = "critical"
            fusion_100 = max(fusion_100, 85)

    if quarantine_recommended or abuse_risk_score >= 0.70:
        rules.append("critical:abuse_quarantine_recommended")
        final_priority = "critical"
        fusion_100 = max(fusion_100, 90)

    for rule_name, pat in _HIGH_RULES:
        if pat.search(combined_text):
            rules.append(f"high:{rule_name}")
            if _PRIORITY_RANK[final_priority] < _PRIORITY_RANK["high"]:
                final_priority = "high"
                fusion_100 = max(fusion_100, 60)

    if has_flagged_attachment:
        rules.append("high:flagged_attachment_review")
        if _PRIORITY_RANK[final_priority] < _PRIORITY_RANK["high"]:
            final_priority = "high"
            fusion_100 = max(fusion_100, 60)

    # Conservative confidence gating for human-in-the-loop review
    weakest = min(sender_type_confidence, category_confidence, ml_conf)
    if abuse_risk_score >= 0.30 and not quarantine_recommended:
        weakest = min(weakest, 0.72)
    if is_ambiguous_intent:
        weakest = min(weakest, 0.64)
        rules.append("review:ambiguous_intent_low_margin")
    if drift_suspected:
        weakest = min(weakest, 0.60)
        rules.append("review:concept_drift_high_oov")

    override_applied = final_priority != ml_priority
    return PriorityResult(
        priority=final_priority,
        priority_confidence=ml_conf,
        priority_probs=ml_probs,
        priority_score_100=min(100, max(0, fusion_100)),
        factor_scores=factor_scores,
        overall_confidence=round(float(weakest), 4),
        triggered_rules=tuple(rules),
        override_applied=override_applied,
        latency_ms=round((time.perf_counter() - t0) * 1000, 3),
    )
