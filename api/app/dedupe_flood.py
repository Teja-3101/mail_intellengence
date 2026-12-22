"""Layer 4 (User Traffic Control Layer 3): Dedupe, Flood Control & Campaign Defense.

Stops floods, exact/near duplicates, rotating-domain campaigns, reply-all storms,
auto-reply loops, bulk newsletters, mailing lists, and adversarial evasions BEFORE
expensive ML/LLM inference runs.

Stdlib-only, deterministic, fast (< 1 ms/email), and backwards-compatible with
`check_dedupe_and_flood(...)` in `api/app/pipeline.py`.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import re
import time
from typing import Any, Mapping
import unicodedata

# ---------------------------------------------------------------------------
# Concrete thresholds & policy constants
# ---------------------------------------------------------------------------
RATE_LIMITS: dict[str, dict[str, int]] = {
    "per_sender_1m": {"limit": 10, "window_s": 60},
    "per_sender_1h": {"limit": 40, "window_s": 3600},
    "per_domain_1m": {"limit": 60, "window_s": 60},
    "per_domain_1h": {"limit": 250, "window_s": 3600},
    "per_ip_1m": {"limit": 30, "window_s": 60},
    "per_ip_1h": {"limit": 120, "window_s": 3600},
    "global_1m": {"limit": 200, "window_s": 60},
}

SHARED_WEBMAIL_OR_INTERNAL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "yahoo.com",
        "outlook.com",
        "hotmail.com",
        "mail.example",
        "inbox.example",
        "home.example",
        "web.example",
        "harborcart.example",
    }
)

SIMHASH_NEAR_DUP_MAX_DIST = 6        # <= 6/64 bits (~90%+ similar) => near-duplicate
SIMHASH_CAMPAIGN_MAX_DIST = 8        # <= 8/64 bits across >= 3 domains => campaign cluster
CAMPAIGN_MIN_DISTINCT_DOMAINS = 3
CAMPAIGN_WINDOW_S = 3600

CC_STORM_WINDOW_S = 600              # 10 min
CC_STORM_THRESHOLD = 10              # >= 10 msgs on same thread in 10 min => collapse to digest
LOOP_WINDOW_S = 3600                 # 1 hour
LOOP_MAX_AUTO_REPLIES = 2            # >= 2 auto-replies on same thread+sender => drop loop
MAILING_LIST_RECIPIENT_THRESHOLD = 15

# Compiled normalization/detection patterns
_ZW_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
_URL_RE = re.compile(r"https?://\S+", re.I)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_NUM_RE = re.compile(r"\b\d+\b")
_PUNCT_RE = re.compile(r"[^a-z0-9<>\s]+")
_MULTI_SPACE_RE = re.compile(r"\s+")
_ELONG_RE = re.compile(r"([a-z])\1{2,}")
_STOPWORDS: frozenset[str] = frozenset(
    {"the", "and", "for", "that", "this", "with", "from", "your", "have", "are", "was", "been", "will", "you", "our", "not", "but", "all", "can"}
)

_NOREPLY_LOCAL_RE = re.compile(
    r"^(?:no[-_.]?reply|noreply|newsletter|notifications?|digest|updates?|marketing|promo|mailer[-_]?daemon|auto[-_]?reply)$",
    re.I,
)
_OOO_SUBJECT_RE = re.compile(r"\b(?:automatic reply|auto[- ]?reply|out of office|ooo:|vacation response)\b", re.I)
_UNSUBSCRIBE_BODY_RE = re.compile(r"\b(?:unsubscribe|manage (?:email )?preferences|view in browser)\b", re.I)


# ---------------------------------------------------------------------------
# Fingerprinting: Exact + SimHash (64-bit) + Template Skeleton Hash
# ---------------------------------------------------------------------------

def canonicalize_for_fingerprint(text: str) -> str:
    """Adversarial-resistant canonical text: defeats ZW chars, leetspeak, URL/number tweaks."""
    t = unicodedata.normalize("NFKC", text or "").lower()
    t = _ZW_RE.sub("", t)
    t = _URL_RE.sub(" <url> ", t)
    t = _EMAIL_RE.sub(" <email> ", t)
    # Replace pure standalone numbers BEFORE leetspeak fold; fold 1 -> i inside mixed words
    # when surrounded by letters/known leetspeak ("1nvo1c3" -> "invoice", "c0nf1rm" -> "confirm").
    t = _NUM_RE.sub(" <num> ", t)
    t = t.replace("0", "o").replace("3", "e").replace("5", "s").replace("@", "a").replace("$", "s")
    t = t.replace("1", "i")
    t = _PUNCT_RE.sub(" ", t)
    t = _ELONG_RE.sub(r"\1", t)
    tokens = [w for w in t.split() if len(w) > 1 and w not in _STOPWORDS]
    return " ".join(tokens)


def compute_template_hash(subject: str, body: str) -> str:
    """Template skeleton SHA-256 hash invariant to digits, URLs, emails, and punctuation."""
    canon = canonicalize_for_fingerprint(f"{subject} {body}")
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def compute_simhash(text: str, bits: int = 64) -> int:
    """64-bit SimHash over canonical tokens + word 2-shingles (near-duplicate fingerprinting)."""
    tokens = canonicalize_for_fingerprint(text).split()
    if not tokens:
        return 0
    shingles = tokens + [f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1)]
    weights = [0] * bits
    for feat in shingles:
        digest = int.from_bytes(hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest(), "big")
        for b in range(bits):
            weights[b] += 1 if (digest >> b) & 1 else -1
    fingerprint = 0
    for b in range(bits):
        if weights[b] > 0:
            fingerprint |= 1 << b
    return fingerprint


def hamming_distance(a: int, b: int) -> int:
    return (a ^ b).bit_count()


# ---------------------------------------------------------------------------
# Persistent Sender Reputation Model
# ---------------------------------------------------------------------------

@dataclass
class SenderReputation:
    sender_key: str
    total_seen: int = 0
    exact_dups: int = 0
    near_dups: int = 0
    flood_events: int = 0
    quarantines: int = 0
    legit_resolved: int = 0
    score: float = 50.0  # 0 (worst) .. 100 (most trusted)
    last_seen_ts: float = 0.0

    @property
    def tier(self) -> str:
        if self.score >= 75:
            return "trusted"
        if self.score >= 40:
            return "neutral"
        if self.score >= 20:
            return "suspect"
        return "blocked"

    def record_event(self, kind: str, ts: float) -> None:
        self.total_seen += 1
        self.last_seen_ts = ts
        if kind == "exact_dup":
            self.exact_dups += 1
            self.score -= 3.0
        elif kind == "near_dup":
            self.near_dups += 1
            self.score -= 5.0
        elif kind == "flood":
            self.flood_events += 1
            self.score -= 10.0
        elif kind == "quarantine":
            self.quarantines += 1
            self.score -= 15.0
        elif kind == "legit_resolved":
            self.legit_resolved += 1
            self.score += 4.0
        self.score = round(max(0.0, min(100.0, self.score)), 2)

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "tier": self.tier}


# ---------------------------------------------------------------------------
# Results (backwards-compatible + rich Layer 3 traffic decision)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DedupeFloodResult:
    is_duplicate: bool
    duplicate_reason: str | None  # "message_id" | "content_hash" | "near_dup_simhash" | None
    duplicate_of_email_id: str | None
    sender_recent_count: int
    flood_threshold: int
    is_flood_suspected: bool
    latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TrafficDecision:
    action: str  # "allow" | "drop" | "collapse" | "digest" | "throttle" | "defer" | "quarantine" | "route_to_queue" | "block"
    reason: str
    target_queue: str | None
    is_duplicate: bool
    duplicate_reason: str | None
    duplicate_of_email_id: str | None
    simhash: str
    template_hash: str
    simhash_distance: int | None
    campaign_cluster_domains: int
    thread_storm_count: int
    is_flood_suspected: bool
    is_loop_detected: bool
    is_bulk_low_value: bool
    is_mailing_list: bool
    sender_reputation_score: float
    sender_reputation_tier: str
    rate_limit_hit: str | None
    latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _parse_ts(received_at_iso: str | None) -> float:
    if not received_at_iso:
        return time.time()
    try:
        return datetime.fromisoformat(received_at_iso.replace("Z", "+00:00")).astimezone(timezone.utc).timestamp()
    except ValueError:
        return time.time()


def _prune(dq: deque[float], cutoff: float) -> None:
    while dq and dq[0] < cutoff:
        dq.popleft()


class TrafficController:
    """In-memory / Redis-mirrorable engine enforcing all 8 Layer 3 traffic controls."""

    def __init__(self) -> None:
        self.message_ids: dict[str, str] = {}
        self.content_hashes: dict[str, str] = {}
        # Recent fingerprints: (ts, simhash_int, template_hash, domain, email_id)
        self.recent_fingerprints: deque[tuple[float, int, str, str, str]] = deque()
        # Campaign clusters: template_hash -> list of (ts, domain, email_id)
        self.campaign_buckets: dict[str, deque[tuple[float, str, str]]] = defaultdict(deque)
        # Sliding-window rate limit buckets
        self.sender_1m: dict[str, deque[float]] = defaultdict(deque)
        self.sender_1h: dict[str, deque[float]] = defaultdict(deque)
        self.domain_1m: dict[str, deque[float]] = defaultdict(deque)
        self.domain_1h: dict[str, deque[float]] = defaultdict(deque)
        self.ip_1m: dict[str, deque[float]] = defaultdict(deque)
        self.ip_1h: dict[str, deque[float]] = defaultdict(deque)
        self.global_1m: deque[float] = deque()
        # Thread CC storm & loop tracking
        self.thread_recent: dict[str, deque[float]] = defaultdict(deque)
        self.loop_recent: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        # Persistent sender reputation
        self.reputation: dict[str, SenderReputation] = {}

    def _get_rep(self, sender_key: str) -> SenderReputation:
        if sender_key not in self.reputation:
            self.reputation[sender_key] = SenderReputation(sender_key=sender_key)
        return self.reputation[sender_key]

    def evaluate(
        self,
        *,
        email_id: str,
        message_id: str,
        content_hash: str,
        sender_key: str,
        sender_domain: str,
        sender_local_part: str = "",
        source_ip: str | None = None,
        thread_key: str = "",
        subject: str = "",
        body: str = "",
        headers: Mapping[str, str] | None = None,
        recipient_count: int = 1,
        received_at_iso: str | None = None,
    ) -> TrafficDecision:
        t0 = time.perf_counter()
        ts = _parse_ts(received_at_iso)
        hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        rep = self._get_rep(sender_key)
        dom = sender_domain.lower().strip()

        sh = compute_simhash(f"{subject} {body}")
        sh_hex = f"{sh:016x}"
        tmpl_hash = compute_template_hash(subject, body)

        def _finish(
            action: str,
            reason: str,
            *,
            target_queue: str | None = None,
            is_dup: bool = False,
            dup_reason: str | None = None,
            dup_of: str | None = None,
            sh_dist: int | None = None,
            camp_domains: int = 0,
            storm_cnt: int = 0,
            is_flood: bool = False,
            is_loop: bool = False,
            is_bulk: bool = False,
            is_list: bool = False,
            rate_hit: str | None = None,
        ) -> TrafficDecision:
            return TrafficDecision(
                action=action,
                reason=reason,
                target_queue=target_queue,
                is_duplicate=is_dup,
                duplicate_reason=dup_reason,
                duplicate_of_email_id=dup_of,
                simhash=sh_hex,
                template_hash=tmpl_hash,
                simhash_distance=sh_dist,
                campaign_cluster_domains=camp_domains,
                thread_storm_count=storm_cnt,
                is_flood_suspected=is_flood,
                is_loop_detected=is_loop,
                is_bulk_low_value=is_bulk,
                is_mailing_list=is_list,
                sender_reputation_score=rep.score,
                sender_reputation_tier=rep.tier,
                rate_limit_hit=rate_hit,
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
            )

        # ------------------------------------------------------------------
        # 5. Auto-Reply / Out-of-Office Loop Breaker (RFC 3834 headers)
        # ------------------------------------------------------------------
        auto_sub = hdrs.get("auto-submitted", "").lower()
        x_auto = hdrs.get("x-autoreply", "").lower() or hdrs.get("x-autorespond", "").lower()
        precedence = hdrs.get("precedence", "").lower()
        is_auto_reply = (
            auto_sub in {"auto-replied", "auto-generated", "auto-notified"}
            or x_auto in {"yes", "true", "1"}
            or precedence == "auto_reply"
            or bool(_OOO_SUBJECT_RE.search(subject))
        )
        if is_auto_reply:
            lkey = (sender_key, thread_key)
            ldq = self.loop_recent[lkey]
            _prune(ldq, ts - LOOP_WINDOW_S)
            ldq.append(ts)
            if len(ldq) >= LOOP_MAX_AUTO_REPLIES:
                rep.record_event("flood", ts)
                return _finish("drop", "auto_reply_loop_breaker", is_loop=True)
            return _finish("route_to_queue", "auto_reply_no_llm", target_queue="auto_ack_log", is_loop=True)

        # ------------------------------------------------------------------
        # 2. Exact Duplicates (message_id & content_hash)
        # ------------------------------------------------------------------
        if message_id in self.message_ids:
            rep.record_event("exact_dup", ts)
            return _finish(
                "drop",
                "exact_duplicate_message_id",
                is_dup=True,
                dup_reason="message_id",
                dup_of=self.message_ids[message_id],
            )
        if content_hash in self.content_hashes:
            rep.record_event("exact_dup", ts)
            return _finish(
                "drop",
                "exact_duplicate_content_hash",
                is_dup=True,
                dup_reason="content_hash",
                dup_of=self.content_hashes[content_hash],
            )

        # ------------------------------------------------------------------
        # 4. Reply-All / CC Storm Detection (legit thread collapse, NOT block!)
        # ------------------------------------------------------------------
        if thread_key:
            tdq = self.thread_recent[thread_key]
            _prune(tdq, ts - CC_STORM_WINDOW_S)
            tdq.append(ts)
            storm_count = len(tdq)
            if storm_count >= CC_STORM_THRESHOLD:
                self.message_ids[message_id] = email_id
                return _finish(
                    "collapse",
                    f"reply_all_cc_storm:{storm_count}_in_10m",
                    target_queue="thread_digest",
                    storm_cnt=storm_count,
                )
        else:
            storm_count = 1

        # ------------------------------------------------------------------
        # 1. Sliding-Window Rate Limiting (Sender / Domain / IP / Global)
        # ------------------------------------------------------------------
        s1m = self.sender_1m[sender_key]
        s1h = self.sender_1h[sender_key]
        _prune(s1m, ts - 60)
        _prune(s1h, ts - 3600)
        s1m.append(ts)
        s1h.append(ts)

        d1m = self.domain_1m[dom]
        d1h = self.domain_1h[dom]
        _prune(d1m, ts - 60)
        _prune(d1h, ts - 3600)
        d1m.append(ts)
        d1h.append(ts)

        _prune(self.global_1m, ts - 60)
        self.global_1m.append(ts)

        if len(s1m) > RATE_LIMITS["per_sender_1m"]["limit"]:
            rep.record_event("flood", ts)
            return _finish("throttle", "per_sender_1m_exceeded", target_queue="deferred_retry", is_flood=True, rate_hit="per_sender_1m", storm_cnt=storm_count)
        if len(s1h) > RATE_LIMITS["per_sender_1h"]["limit"]:
            rep.record_event("flood", ts)
            return _finish("quarantine", "per_sender_1h_exceeded", target_queue="flood_quarantine", is_flood=True, rate_hit="per_sender_1h", storm_cnt=storm_count)

        if dom not in SHARED_WEBMAIL_OR_INTERNAL_DOMAINS:
            if len(d1m) > RATE_LIMITS["per_domain_1m"]["limit"]:
                rep.record_event("flood", ts)
                return _finish("throttle", "per_domain_1m_exceeded", target_queue="deferred_retry", is_flood=True, rate_hit="per_domain_1m", storm_cnt=storm_count)
            if len(d1h) > RATE_LIMITS["per_domain_1h"]["limit"]:
                rep.record_event("flood", ts)
                return _finish("defer", "per_domain_1h_exceeded", target_queue="deferred_retry", is_flood=True, rate_hit="per_domain_1h", storm_cnt=storm_count)

        if source_ip:
            i1m = self.ip_1m[source_ip]
            i1h = self.ip_1h[source_ip]
            _prune(i1m, ts - 60)
            _prune(i1h, ts - 3600)
            i1m.append(ts)
            i1h.append(ts)
            if len(i1m) > RATE_LIMITS["per_ip_1m"]["limit"]:
                return _finish("throttle", "per_ip_1m_exceeded", target_queue="deferred_retry", is_flood=True, rate_hit="per_ip_1m", storm_cnt=storm_count)
            if len(i1h) > RATE_LIMITS["per_ip_1h"]["limit"]:
                return _finish("block", "per_ip_1h_exceeded", is_flood=True, rate_hit="per_ip_1h", storm_cnt=storm_count)

        if len(self.global_1m) > RATE_LIMITS["global_1m"]["limit"] and rep.tier != "trusted":
            return _finish("defer", "global_load_shed_overflow", target_queue="low_priority_overflow", is_flood=True, rate_hit="global_1m", storm_cnt=storm_count)

        # ------------------------------------------------------------------
        # 2b & 3 & 8. Near-Duplicate SimHash + Rotating-Domain Campaign Clustering
        # ------------------------------------------------------------------
        while self.recent_fingerprints and self.recent_fingerprints[0][0] < ts - 86400:
            self.recent_fingerprints.popleft()

        cb = self.campaign_buckets[tmpl_hash]
        while cb and cb[0][0] < ts - CAMPAIGN_WINDOW_S:
            cb.popleft()
        cb.append((ts, dom, email_id))
        distinct_domains = len({d for _t, d, _eid in cb})

        if distinct_domains >= CAMPAIGN_MIN_DISTINCT_DOMAINS:
            rep.record_event("quarantine", ts)
            self.message_ids[message_id] = email_id
            return _finish(
                "quarantine",
                f"rotating_domain_campaign:{distinct_domains}_domains",
                target_queue="spam_campaign_quarantine",
                is_dup=True,
                dup_reason="campaign_template_cluster",
                camp_domains=distinct_domains,
                storm_cnt=storm_count,
            )

        best_dist: int | None = None
        best_match_id: str | None = None
        for _rts, r_sh, r_tmpl, _rdom, r_eid in self.recent_fingerprints:
            if r_tmpl == tmpl_hash:
                best_dist = 0
                best_match_id = r_eid
                break
            d = hamming_distance(sh, r_sh)
            if best_dist is None or d < best_dist:
                best_dist = d
                best_match_id = r_eid

        if best_dist is not None and best_dist <= SIMHASH_NEAR_DUP_MAX_DIST and best_match_id is not None:
            rep.record_event("near_dup", ts)
            self.message_ids[message_id] = email_id
            return _finish(
                "collapse",
                f"near_duplicate_simhash_dist_{best_dist}",
                target_queue="duplicate_collapsed",
                is_dup=True,
                dup_reason="near_dup_simhash",
                dup_of=best_match_id,
                sh_dist=best_dist,
                camp_domains=distinct_domains,
                storm_cnt=storm_count,
            )

        # Record clean fingerprint before bulk/list classification.
        self.message_ids[message_id] = email_id
        self.content_hashes[content_hash] = email_id
        self.recent_fingerprints.append((ts, sh, tmpl_hash, dom, email_id))

        # ------------------------------------------------------------------
        # 7. Mailing Lists / Distribution Lists (500 recipients, no single owner)
        # ------------------------------------------------------------------
        is_list = (
            bool(hdrs.get("list-id") or hdrs.get("list-post") or hdrs.get("x-mailing-list"))
            or precedence == "list"
            or recipient_count >= MAILING_LIST_RECIPIENT_THRESHOLD
        )
        if is_list:
            return _finish(
                "digest",
                "mailing_list_or_distribution_list",
                target_queue="mailing_list_digest",
                is_list=True,
                storm_cnt=storm_count,
            )

        # ------------------------------------------------------------------
        # 6. Newsletters / Marketing / System Notifications (legit, low work value)
        # ------------------------------------------------------------------
        is_bulk = (
            bool(hdrs.get("list-unsubscribe"))
            or precedence == "bulk"
            or bool(_NOREPLY_LOCAL_RE.match(sender_local_part or ""))
            or bool(_UNSUBSCRIBE_BODY_RE.search(body))
        )
        if is_bulk:
            return _finish(
                "route_to_queue",
                "newsletter_or_automated_notification",
                target_queue="bulk_low_value",
                is_bulk=True,
                storm_cnt=storm_count,
            )

        # Otherwise allow through to expensive ML/LLM layers.
        rep.total_seen += 1
        rep.last_seen_ts = ts
        return _finish("allow", "passed_traffic_control", camp_domains=distinct_domains, storm_cnt=storm_count)


# ---------------------------------------------------------------------------
# Backwards-compatible wrapper used by api/app/pipeline.py
# ---------------------------------------------------------------------------

def check_dedupe_and_flood(
    *,
    message_id: str,
    content_hash: str,
    sender_email_masked: str,
    received_at_iso: str,
    existing_by_message_id: str | None,
    existing_by_content_hash: str | None,
    sender_recent_count: int,
    flood_threshold: int = 10,
) -> DedupeFloodResult:
    t0 = time.perf_counter()

    if existing_by_message_id:
        return DedupeFloodResult(
            is_duplicate=True,
            duplicate_reason="message_id",
            duplicate_of_email_id=existing_by_message_id,
            sender_recent_count=sender_recent_count,
            flood_threshold=flood_threshold,
            is_flood_suspected=sender_recent_count >= flood_threshold,
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
        )

    if existing_by_content_hash:
        return DedupeFloodResult(
            is_duplicate=True,
            duplicate_reason="content_hash",
            duplicate_of_email_id=existing_by_content_hash,
            sender_recent_count=sender_recent_count,
            flood_threshold=flood_threshold,
            is_flood_suspected=sender_recent_count >= flood_threshold,
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
        )

    return DedupeFloodResult(
        is_duplicate=False,
        duplicate_reason=None,
        duplicate_of_email_id=None,
        sender_recent_count=sender_recent_count,
        flood_threshold=flood_threshold,
        is_flood_suspected=sender_recent_count >= flood_threshold,
        latency_ms=round((time.perf_counter() - t0) * 1000, 3),
    )
