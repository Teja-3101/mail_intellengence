"""Layer 5 (User ML Layer 4): Understand — classify, extract, summarize, detect drift & ambiguity.

Handles:
 - Ambiguous intent (top1-top2 margin < 0.15)
 - Multi-intent detection (secondary labels >= 0.25 or keyword hits)
 - Implicit / polite requests ("it would be great if...")
 - Sarcasm & negative sentiment ("Great, another outage 🙄")
 - Negation & contact/action constraints ("Do NOT call me, email only")
 - Relative time expressions ("by EOD", "next Friday", "ASAP", "within 2 hours")
 - Domain jargon / acronyms ("P1 Sev-2 RCA ETA?")
 - Concept drift detection (TF-IDF OOV ratio > 0.55)
 - Temperature-scaled probability calibration
 - Bias guard (never feeds sender name or personal email local-part into ML)
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import math
from pathlib import Path
import pickle
import re
import time
from typing import Any

from .config import BASE_DIR

DEFAULT_MODEL_PATH = BASE_DIR / "api" / "models" / "harborcart_models.pkl"

AMBIGUITY_MARGIN_THRESHOLD = 0.15
MULTI_INTENT_PROB_THRESHOLD = 0.25
DRIFT_OOV_THRESHOLD = 0.55
DEFAULT_CALIBRATION_TEMP = 1.25

_ORDER_ID_RE = re.compile(r"\bHC-\d{5,8}\b")
_PO_ID_RE = re.compile(r"\bPO-\d{3,6}\b")
_AMOUNT_RE = re.compile(r"\$\s?\d{1,5}(?:,\d{3})*(?:\.\d{2})?")
_CARRIER_RE = re.compile(r"\b(SwiftFreight|NorthStar Express|HarborParcel|MetroCourier)\b", re.I)

# (11) Domain jargon & acronym expansion
_JARGON_MAP: dict[str, str] = {
    "p1": "critical priority one outage",
    "p2": "high priority two incident",
    "sev-1": "severity one critical",
    "sev1": "severity one critical",
    "sev-2": "severity two high",
    "sev2": "severity two high",
    "rca": "root cause analysis",
    "eta": "estimated delivery time",
    "rma": "return merchandise refund",
    "ach": "bank payment transfer",
    "sla": "service level agreement deadline",
    "mfa": "two factor account access",
    "2fa": "two factor account access",
    "sso": "single sign on account access",
    "cod": "cash on delivery payment",
    "doa": "dead on arrival defective product",
    "sku": "product item",
    "bbb": "formal complaint escalation",
}

# (2) Multi-intent secondary keyword cues
_INTENT_CUES: dict[str, re.Pattern[str]] = {
    "orders": re.compile(r"\b(order|cancel order|reorder|modify|shipping speed|purchase order|po-\d+)\b", re.I),
    "delivery": re.compile(r"\b(deliver|delivery|tracking|parcel|package|carrier|porch|transit|eta)\b", re.I),
    "refunds": re.compile(r"\b(refund|store credit|rma|money back|return my)\b", re.I),
    "payments": re.compile(r"\b(payment|invoice|chargeback|charged twice|card|ach|promo code|declined|billing)\b", re.I),
    "account_access": re.compile(r"\b(password|login|sign in|mfa|2fa|sso|locked|access denied|account takeover)\b", re.I),
    "complaints": re.compile(r"\b(complaint|unacceptable|bbb|disappointed|rude|third email|nobody followed up)\b", re.I),
    "product_issues": re.compile(r"\b(defect|defective|broken|cracked|bug|outage|safety hazard|recall|overheating|doa|warranty)\b", re.I),
}

# (3) Implicit / polite requests
_IMPLICIT_REQUEST_RE = re.compile(
    r"\b(it would be great if|would (?:really )?appreciate (?:it )?if|whenever you (?:get|have) a (?:chance|moment)|could someone (?:please )?(?:look|check)|kindly look into|might want to check|wondering if you could)\b",
    re.I,
)

# (4) Sarcasm & negative sentiment
_SARCASM_POS_RE = re.compile(r"\b(great|wonderful|awesome|brilliant|love (?:it|how)|fantastic|thanks a lot|oh joy|just great)\b", re.I)
_NEGATIVE_EVENT_RE = re.compile(r"\b(outage|down|broken|failed|cracked|another|again|still waiting|missing|lost|charged twice|late|delayed|locked|error|bug|worst|awful|useless|disappointed)\b", re.I)
_SARCASM_EMOJI_RE = re.compile(r"(🙄|😒|😑|🤦|\[emoji:(?:angry|furious|upset|broken)\])")
_POSITIVE_RE = re.compile(r"\b(thank you|thanks|appreciate|happy|resolved|fixed|works great|awesome)\b", re.I)

# (5) Negation & constraints
_NEGATION_RE = re.compile(
    r"\b(do not|don't|never|please don't|no longer|without|not interested in|stop)\s+[^.!?\n]{3,45}",
    re.I,
)
_EMAIL_ONLY_RE = re.compile(r"\b(?:do not|don't|never)\s+call\s+me\b|\bemail\s+only\b|\bno\s+phone\s+calls?\b", re.I)
_CONDITIONAL_RE = re.compile(r"\b(?:if|unless)\s+[^.!?\n]{6,60}", re.I)

# (6) Relative time expressions
_REL_HOURS_RE = re.compile(r"\bwithin\s+(\d{1,2})\s*(?:hours?|hrs?)\b", re.I)
_REL_DAYS_RE = re.compile(r"\bwithin\s+(\d{1,2})\s*days?\b", re.I)
_NEXT_WEEKDAY_RE = re.compile(r"\bnext\s+(monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b", re.I)
_WEEKDAYS = {"monday": 0, "tuesday": 1, "wednesday": 2, "thursday": 3, "friday": 4, "saturday": 5, "sunday": 6}

_MODEL_CACHE: dict[str, Any] | None = None


@dataclass(frozen=True)
class UnderstandResult:
    model_version: str
    sender_type: str
    sender_type_confidence: float
    sender_type_probs: dict[str, float]
    category: str
    category_confidence: float
    category_probs: dict[str, float]
    multi_intents: list[str]
    is_ambiguous_intent: bool
    top2_margin: float
    implicit_request_detected: bool
    sentiment: str  # "positive" | "neutral" | "negative" | "negative_sarcastic"
    sentiment_score: float  # -1.0 .. 1.0
    sarcasm_detected: bool
    negations: list[str]
    constraints: list[str]
    extracted_deadlines: list[dict[str, Any]]
    nearest_deadline_hours: float | None
    expanded_jargon: list[str]
    oov_rate: float
    drift_suspected: bool
    calibration_method: str
    extracted_entities: dict[str, list[str]]
    short_summary: str
    latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_model_bundle(model_path: Path | None = None) -> dict[str, Any]:
    global _MODEL_CACHE
    target = Path(model_path or DEFAULT_MODEL_PATH)
    if _MODEL_CACHE is not None and _MODEL_CACHE.get("_path") == str(target):
        return _MODEL_CACHE
    with target.open("rb") as fh:
        bundle = pickle.load(fh)
    bundle["_path"] = str(target)
    _MODEL_CACHE = bundle
    return bundle


def reset_model_cache() -> None:
    global _MODEL_CACHE
    _MODEL_CACHE = None


def expand_domain_jargon(text: str) -> tuple[str, list[str]]:
    """(11) Expand acronyms/jargon so TF-IDF sees canonical meaning."""
    found: list[str] = []
    additions: list[str] = []
    for token in re.findall(r"\b[A-Za-z0-9-]{2,6}\b", text):
        key = token.lower()
        if key in _JARGON_MAP and key not in found:
            found.append(key)
            additions.append(_JARGON_MAP[key])
    expanded = f"{text} {' '.join(additions)}".strip() if additions else text
    return expanded, found


def build_feature_text(sender_domain: str, subject_redacted: str, body_redacted: str) -> str:
    """Bias-safe feature builder: never includes person names or raw email local-parts."""
    domain_token = f"DOMAIN_{sender_domain.replace('.', '_').replace('-', '_')}" if sender_domain else ""
    expanded_subj, _ = expand_domain_jargon(subject_redacted)
    expanded_body, _ = expand_domain_jargon(body_redacted)
    return f"{domain_token} {expanded_subj} {expanded_subj} {expanded_body}".strip()


def temperature_scale_probs(probs: dict[str, float], temperature: float = DEFAULT_CALIBRATION_TEMP) -> dict[str, float]:
    """(9) Temperature scaling calibration on class probability vector."""
    if temperature <= 0 or abs(temperature - 1.0) < 1e-6:
        return probs
    eps = 1e-9
    logits = {k: math.log(max(eps, v)) / temperature for k, v in probs.items()}
    max_l = max(logits.values())
    exps = {k: math.exp(v - max_l) for k, v in logits.items()}
    total = sum(exps.values()) or 1.0
    return {k: round(v / total, 4) for k, v in exps.items()}


def predict_with_probs(
    pipeline: Any,
    text: str,
    *,
    temperature: float = DEFAULT_CALIBRATION_TEMP,
) -> tuple[str, float, dict[str, float]]:
    probs_arr = pipeline.predict_proba([text])[0]
    classes = list(pipeline.classes_)
    raw_probs = {str(c): float(p) for c, p in zip(classes, probs_arr)}
    cal_probs = temperature_scale_probs(raw_probs, temperature=temperature)
    best_label = max(cal_probs, key=cal_probs.get)
    return best_label, cal_probs[best_label], cal_probs


def compute_oov_rate(pipeline: Any, text: str) -> float:
    """(10) Concept drift signal: ratio of unseen tokens vs. fitted TF-IDF vocabulary."""
    vec = pipeline.named_steps.get("tfidf")
    if vec is None:
        return 0.0
    vocab = vec.vocabulary_
    tokens = [t.lower() for t in re.findall(r"[A-Za-z][A-Za-z0-9_]{2,}", text) if not t.startswith("DOMAIN_")]
    if not tokens:
        return 0.0
    unseen = sum(1 for t in tokens if t not in vocab)
    return round(unseen / len(tokens), 4)


def detect_sentiment_and_sarcasm(text: str) -> tuple[str, float, bool]:
    """(4) Detect sarcasm ('Great, another outage 🙄') and polarity."""
    has_pos = bool(_SARCASM_POS_RE.search(text))
    has_neg = bool(_NEGATIVE_EVENT_RE.search(text))
    has_sarc_emoji = bool(_SARCASM_EMOJI_RE.search(text))

    if (has_pos and has_neg) or (has_pos and has_sarc_emoji):
        return "negative_sarcastic", -0.8, True
    if has_neg:
        return "negative", -0.55, False
    if _POSITIVE_RE.search(text):
        return "positive", 0.5, False
    return "neutral", 0.0, False


def extract_negations_and_constraints(text: str) -> tuple[list[str], list[str]]:
    """(5) Extract negations & conditionals so workflows don't violate user wishes."""
    negations = [m.group(0).strip() for m in _NEGATION_RE.finditer(text)][:6]
    constraints: list[str] = []
    if _EMAIL_ONLY_RE.search(text):
        constraints.append("contact_preference:email_only")
    for m in _CONDITIONAL_RE.finditer(text):
        constraints.append(f"conditional:{m.group(0).strip()[:60]}")
    return negations, constraints[:6]


def resolve_relative_deadlines(text: str, received_at_iso: str | None = None) -> tuple[list[dict[str, Any]], float | None]:
    """(6) Resolve relative time phrases against email received_at timestamp."""
    if received_at_iso:
        try:
            anchor = datetime.fromisoformat(received_at_iso.replace("Z", "+00:00")).astimezone(timezone.utc)
        except ValueError:
            anchor = datetime.now(timezone.utc)
    else:
        anchor = datetime.now(timezone.utc)

    deadlines: list[dict[str, Any]] = []
    low = text.lower()

    if re.search(r"\b(asap|immediately|right away)\b", low):
        target = anchor + timedelta(hours=2)
        deadlines.append({"phrase": "ASAP/immediately", "resolved_iso": target.isoformat(), "hours_until": 2.0})
    for m in _REL_HOURS_RE.finditer(low):
        hrs = float(m.group(1))
        target = anchor + timedelta(hours=hrs)
        deadlines.append({"phrase": m.group(0), "resolved_iso": target.isoformat(), "hours_until": hrs})
    if re.search(r"\b(by eod|end of day|before end of day)\b", low):
        eod = anchor.replace(hour=17, minute=0, second=0, microsecond=0)
        if eod <= anchor:
            eod = anchor + timedelta(hours=4)
        hrs = round((eod - anchor).total_seconds() / 3600, 1)
        deadlines.append({"phrase": "by EOD", "resolved_iso": eod.isoformat(), "hours_until": hrs})
    if "tomorrow" in low:
        target = anchor + timedelta(hours=24)
        deadlines.append({"phrase": "tomorrow", "resolved_iso": target.isoformat(), "hours_until": 24.0})
    for m in _REL_DAYS_RE.finditer(low):
        days = int(m.group(1))
        target = anchor + timedelta(days=days)
        deadlines.append({"phrase": m.group(0), "resolved_iso": target.isoformat(), "hours_until": float(days * 24)})
    for m in _NEXT_WEEKDAY_RE.finditer(low):
        want = _WEEKDAYS[m.group(1).lower()]
        delta = (want - anchor.weekday()) % 7
        delta = delta if delta > 0 else 7
        target = (anchor + timedelta(days=delta)).replace(hour=17, minute=0, second=0, microsecond=0)
        hrs = round((target - anchor).total_seconds() / 3600, 1)
        deadlines.append({"phrase": m.group(0), "resolved_iso": target.isoformat(), "hours_until": hrs})

    nearest = min((d["hours_until"] for d in deadlines), default=None)
    return deadlines, nearest


def detect_multi_intents(category_probs: dict[str, float], primary: str, text: str) -> list[str]:
    """(2) Surface secondary intents via probability threshold or explicit domain cues."""
    intents: list[str] = [primary]
    for label, prob in sorted(category_probs.items(), key=lambda item: item[1], reverse=True):
        if label != primary and prob >= MULTI_INTENT_PROB_THRESHOLD:
            intents.append(label)
    for label, pat in _INTENT_CUES.items():
        if label not in intents and pat.search(text):
            intents.append(label)
    return intents


def extract_entities(subject_redacted: str, body_redacted: str) -> dict[str, list[str]]:
    text = f"{subject_redacted}\n{body_redacted}"
    return {
        "order_ids": sorted(set(_ORDER_ID_RE.findall(text))),
        "po_ids": sorted(set(_PO_ID_RE.findall(text))),
        "amounts_usd": sorted(set(_AMOUNT_RE.findall(text))),
        "carriers": sorted({m.group(1) for m in _CARRIER_RE.finditer(text)}),
    }


def summarize_redacted(subject_redacted: str, body_redacted: str, max_chars: int = 180) -> str:
    first_sentence = re.split(r"(?<=[.!?])\s+", body_redacted.strip(), maxsplit=1)[0]
    candidate = first_sentence if len(first_sentence) >= 24 else f"{subject_redacted} — {body_redacted}".strip()
    candidate = re.sub(r"\s+", " ", candidate)
    if len(candidate) <= max_chars:
        return candidate
    return candidate[: max_chars - 1].rstrip() + "…"


def understand_email(
    *,
    sender_domain: str,
    subject_redacted: str,
    body_redacted: str,
    received_at_iso: str | None = None,
    model_path: Path | None = None,
) -> UnderstandResult:
    t0 = time.perf_counter()
    bundle = load_model_bundle(model_path)
    combined = f"{subject_redacted}\n{body_redacted}"
    _expanded, expanded_jargon = expand_domain_jargon(combined)
    feat_text = build_feature_text(sender_domain, subject_redacted, body_redacted)

    sender_label, sender_conf, sender_probs = predict_with_probs(bundle["sender_type"], feat_text)
    cat_label, cat_conf, cat_probs = predict_with_probs(bundle["category"], feat_text)

    # (1) Ambiguity check using top1 - top2 margin
    sorted_cat = sorted(cat_probs.values(), reverse=True)
    top2_margin = round((sorted_cat[0] - sorted_cat[1]) if len(sorted_cat) >= 2 else sorted_cat[0], 4)
    is_ambiguous = top2_margin < AMBIGUITY_MARGIN_THRESHOLD or cat_conf < 0.55

    # (2) Multi-intent extraction
    multi_intents = detect_multi_intents(cat_probs, cat_label, combined)
    # (3) Implicit / polite request detection
    implicit_req = bool(_IMPLICIT_REQUEST_RE.search(combined))
    # (4) Sarcasm & negative sentiment
    sentiment, sentiment_score, sarcasm = detect_sentiment_and_sarcasm(combined)
    # (5) Negation & conditionals
    negations, constraints = extract_negations_and_constraints(combined)
    # (6) Relative deadlines
    deadlines, nearest_hours = resolve_relative_deadlines(combined, received_at_iso)
    # (10) Concept drift signal (OOV rate)
    oov_rate = compute_oov_rate(bundle["category"], feat_text)
    drift_suspected = oov_rate > DRIFT_OOV_THRESHOLD

    entities = extract_entities(subject_redacted, body_redacted)
    summary = summarize_redacted(subject_redacted, body_redacted)

    return UnderstandResult(
        model_version=str(bundle["model_version"]),
        sender_type=sender_label,
        sender_type_confidence=sender_conf,
        sender_type_probs=sender_probs,
        category=cat_label,
        category_confidence=cat_conf,
        category_probs=cat_probs,
        multi_intents=multi_intents,
        is_ambiguous_intent=is_ambiguous,
        top2_margin=top2_margin,
        implicit_request_detected=implicit_req,
        sentiment=sentiment,
        sentiment_score=sentiment_score,
        sarcasm_detected=sarcasm,
        negations=negations,
        constraints=constraints,
        extracted_deadlines=deadlines,
        nearest_deadline_hours=nearest_hours,
        expanded_jargon=expanded_jargon,
        oov_rate=oov_rate,
        drift_suspected=drift_suspected,
        calibration_method=f"temperature_scaling(T={DEFAULT_CALIBRATION_TEMP})",
        extracted_entities=entities,
        short_summary=summary,
        latency_ms=round((time.perf_counter() - t0) * 1000, 3),
    )
