"""Layer 7 (User ML Layer 4): Explain — trustworthy, human-readable reasons[] for support agents."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
import time
from typing import Any

from .understand import build_feature_text, load_model_bundle


@dataclass(frozen=True)
class ExplainResult:
    summary: str
    reasons: list[str]
    top_terms: list[dict[str, Any]]
    triggered_rules: list[str]
    context_signals: list[str]
    latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _top_linear_terms(pipeline: Any, text: str, target_label: str, target_name: str, top_k: int = 4) -> list[dict[str, Any]]:
    vec = pipeline.named_steps["tfidf"]
    clf = pipeline.named_steps["clf"]
    classes = list(clf.classes_)
    if target_label not in classes:
        return []
    class_idx = classes.index(target_label)
    row = vec.transform([text])
    if row.nnz == 0:
        return []
    feature_names = vec.get_feature_names_out()
    coefs = clf.coef_[0] if len(classes) == 2 else clf.coef_[class_idx]
    if len(classes) == 2 and class_idx == 0:
        coefs = -coefs

    scored = []
    for col_idx, val in zip(row.indices, row.data):
        contrib = float(val * coefs[col_idx])
        if contrib > 0:
            scored.append((str(feature_names[col_idx]), round(contrib, 4)))
    scored.sort(key=lambda item: item[1], reverse=True)
    return [{"term": t, "weight": w, "target": target_name} for t, w in scored[:top_k]]


def build_explanation(
    *,
    sender_domain: str,
    subject_redacted: str,
    body_redacted: str,
    sender_type: str,
    category: str,
    priority: str,
    overall_confidence: float,
    confidence_threshold: float,
    triggered_rules: list[str],
    auth_status: str,
    risk_flags: list[str],
    pii_summary: dict[str, int],
    has_attachments: bool,
    thread_message_count: int,
    requires_human_review: bool,
    review_reasons: list[str],
    # Optional richer Layer 4 signals
    multi_intents: list[str] | None = None,
    sarcasm_detected: bool = False,
    implicit_request_detected: bool = False,
    constraints: list[str] | None = None,
    nearest_deadline_hours: float | None = None,
    drift_suspected: bool = False,
    priority_score_100: int | None = None,
    model_path: Path | None = None,
) -> ExplainResult:
    t0 = time.perf_counter()
    bundle = load_model_bundle(model_path)
    feat_text = build_feature_text(sender_domain, subject_redacted, body_redacted)

    top_terms: list[dict[str, Any]] = []
    top_terms.extend(_top_linear_terms(bundle["category"], feat_text, category, "category", top_k=4))
    top_terms.extend(_top_linear_terms(bundle["priority"], feat_text, priority, "priority", top_k=3))
    top_terms.extend(_top_linear_terms(bundle["sender_type"], feat_text, sender_type, "sender_type", top_k=2))

    reasons: list[str] = []
    cat_terms = [t["term"] for t in top_terms if t["target"] == "category"][:3]
    if cat_terms:
        reasons.append(f"Category '{category.replace('_', ' ')}' driven by terms: {', '.join(cat_terms)}.")
    if priority_score_100 is not None:
        reasons.append(f"Priority '{priority}' (fusion score {priority_score_100}/100).")
    if multi_intents and len(multi_intents) > 1:
        reasons.append(f"Multiple intents detected: {', '.join(i.replace('_', ' ') for i in multi_intents)}.")
    if sarcasm_detected:
        reasons.append("Sarcastic/negative tone detected — prevented low-priority misclassification.")
    if implicit_request_detected:
        reasons.append("Polite/indirect request detected and treated as actionable.")
    if nearest_deadline_hours is not None:
        reasons.append(f"Time-sensitive deadline detected (~{nearest_deadline_hours:g}h window).")
    if constraints:
        reasons.append(f"Respect customer constraints: {', '.join(constraints)}.")
    if drift_suspected:
        reasons.append("High out-of-vocabulary rate detected — possible new issue/product (drift).")
    for r in triggered_rules:
        reasons.append(f"Rule triggered: {r}.")

    signals: list[str] = [f"auth_status:{auth_status}"]
    if pii_summary:
        parts = ", ".join(f"{v} {k}" for k, v in sorted(pii_summary.items()))
        signals.append(f"pii_masked:{parts}")
    if has_attachments:
        signals.append("has_attachments:true")
    if thread_message_count >= 2:
        signals.append(f"thread_depth:{thread_message_count}")
    for rf in risk_flags:
        signals.append(f"abuse_flag:{rf}")

    terms_phrase = f"key terms ({', '.join(cat_terms)})" if cat_terms else "combined message signals"
    rule_phrase = f" Triggered rules: {', '.join(triggered_rules)}." if triggered_rules else ""
    review_phrase = (
        f" Held for human review because: {', '.join(review_reasons)}."
        if requires_human_review and review_reasons
        else f" Auto-routed (confidence {overall_confidence:.0%} ≥ threshold {confidence_threshold:.0%})."
    )
    summary = (
        f"Classified as {sender_type} / {category.replace('_', ' ')} at {priority} priority "
        f"based on {terms_phrase}.{rule_phrase}{review_phrase}"
    )

    return ExplainResult(
        summary=summary,
        reasons=reasons,
        top_terms=top_terms,
        triggered_rules=list(triggered_rules),
        context_signals=signals,
        latency_ms=round((time.perf_counter() - t0) * 1000, 3),
    )
