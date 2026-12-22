"""Layer 3 (User Security Layer 2): Authenticate / Detect Abuse.

Evaluates whether an incoming email is genuine, suspicious, or fraudulent using
10 concrete security checks, producing a 0–100 risk score, tiered verdict
(`allow` | `flag` | `quarantine` | `block`), explainable reasons[], structured
signals{}, and a strict `auto_reply_allowed` backscatter guard.

Backwards-compatible with api/app/pipeline.py (`risk_score` normalized 0..1 AND
`risk_score_100` integer 0..100).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import math
import re
import time
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse

from .config import settings
from .enums import AttachmentScanStatus, DISALLOWED_ATTACHMENT_EXTENSIONS

# Protected domains & display-name brand tokens for spoofing/typosquat checks.
PROTECTED_DOMAINS: tuple[str, ...] = (
    "harborcart.example",
    "northstar-logistics.example",
    "apex-apparel.example",
    "swiftfreight.example",
    "brightline-tech.example",
    "paypal.com",
    "microsoft.com",
    "stripe.com",
)

EXECUTIVE_OR_BRAND_TOKENS: tuple[str, ...] = (
    "harborcart",
    "ceo",
    "cfo",
    "cto",
    "vp finance",
    "president",
    "director",
    "billing department",
    "accounts payable",
    "security team",
    "it admin",
    "payroll",
)

FREE_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "yahoo.com",
        "outlook.com",
        "hotmail.com",
        "mail.example",
        "inbox.example",
        "home.example",
        "web.example",
    }
)

DISPOSABLE_DOMAINS: frozenset[str] = frozenset(
    {
        "mailinator.com",
        "tempmail.com",
        "guerrillamail.com",
        "10minutemail.com",
        "yopmail.com",
        "trashmail.com",
        "throwaway.example",
        "sharklasers.com",
    }
)

RISKY_TLDS: frozenset[str] = frozenset({".xyz", ".top", ".click", ".tk", ".zip", ".mov", ".loan", ".gq", ".cf"})
SHORTENER_HOSTS: frozenset[str] = frozenset({"bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly"})

MACRO_EXTENSIONS: frozenset[str] = frozenset({".docm", ".xlsm", ".pptm", ".dotm", ".xltm"})
SCRIPT_OR_EXE_EXTENSIONS: frozenset[str] = frozenset(
    {".exe", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".sh", ".scr", ".msi", ".hta", ".jar"}
)
HTML_ATTACHMENT_EXTENSIONS: frozenset[str] = frozenset({".html", ".htm", ".svg"})

# Tiered action thresholds on 0–100 integer score.
FLAG_THRESHOLD = 25
QUARANTINE_THRESHOLD = 50
BLOCK_THRESHOLD = 80

# Regexes
_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)
_HTML_LINK_RE = re.compile(r"<a\s+[^>]*href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.I | re.S)
_IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_REDIRECT_PARAM_RE = re.compile(r"[?&](?:url|redirect|next|dest|target|q)=https?", re.I)
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/])")
_QR_HINT_RE = re.compile(r"\b(scan (?:the |this )?qr|qr code|qrcode)\b", re.I)
_DIGITS_RUN_RE = re.compile(r"\d{6,}")

_BEC_URGENCY_RE = re.compile(r"\b(urgent|immediately|asap|right away|within \d+ hours|today before \d|time[- ]sensitive)\b", re.I)
_BEC_SECRECY_RE = re.compile(r"\b(confidential|keep (?:this )?(?:quiet|between us)|do not (?:call|tell|share|discuss)|discreet|strictly private)\b", re.I)
_BEC_PAYMENT_RE = re.compile(r"\b(wire transfer|gift card|bank transfer|updated ach|new routing|change (?:our )?bank|transfer \$?\d|send payment|bitcoin|crypto)\b", re.I)
_CRED_HARVEST_RE = re.compile(r"\b(verify your password|confirm your password|reset your password|enter your card|send (?:your )?(?:otp|pin|cvv)|account (?:will be )?suspended)\b", re.I)
_SUSPICIOUS_URL_TERMS: tuple[str, ...] = (
    "login-verify",
    "reset-now",
    "secure-pay",
    "verify-account",
    "claim-refund",
    "signin-update",
    "xn--",
)


@dataclass(frozen=True)
class AttachmentScanResult:
    filename: str
    extension: str
    mime_type: str
    size_bytes: int
    sha256: str
    scan_status: str
    scan_notes: str | None
    extracted_preview_redacted: str | None


@dataclass(frozen=True)
class AuthAbuseResult:
    auth_status: str  # "pass" | "softfail" | "fail" | "missing"
    spf_result: str
    dkim_result: str
    dmarc_result: str
    # Backwards-compatible float 0.0..1.0 AND concrete integer 0..100
    risk_score: float
    risk_score_100: int
    verdict: str  # "allow" | "flag" | "quarantine" | "block"
    auto_reply_allowed: bool
    reasons: tuple[str, ...]
    risk_flags: tuple[str, ...]
    signals: dict[str, Any]
    attachment_scans: tuple[AttachmentScanResult, ...]
    has_flagged_attachment: bool
    quarantine_recommended: bool
    requires_human_review: bool
    latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_layer_json(self) -> dict[str, Any]:
        """Exact compact contract: {risk_score, verdict, reasons[], signals{}, auto_reply_allowed}."""
        return {
            "risk_score": self.risk_score_100,
            "verdict": self.verdict,
            "auto_reply_allowed": self.auto_reply_allowed,
            "reasons": list(self.reasons),
            "signals": self.signals,
        }


def assert_auto_reply_allowed(result: AuthAbuseResult) -> None:
    """Hard backscatter guard: raises PermissionError if code tries to auto-reply to risky mail."""
    if not result.auto_reply_allowed:
        raise PermissionError(
            f"Auto-reply forbidden (backscatter protection): verdict={result.verdict}, "
            f"risk_score={result.risk_score_100}, reasons={list(result.reasons)}"
        )


def _extract_header_result(auth_header: str, mechanism: str) -> str:
    m = re.search(rf"\b{mechanism}=(pass|fail|softfail|neutral|none|temperror|permerror)\b", auth_header, re.I)
    return m.group(1).lower() if m else "missing"


def _normalize_homoglyphs(domain: str) -> str:
    d = domain.lower().strip().rstrip(".")
    d = d.replace("rn", "m").replace("vv", "w").replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s")
    return d


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _registrable_label(domain: str) -> tuple[str, str]:
    parts = domain.lower().strip().split(".")
    if len(parts) < 2:
        return domain.lower(), ""
    return parts[-2], parts[-1]


def _check_lookalike(sender_domain: str) -> tuple[bool, str | None]:
    dom = sender_domain.lower().strip()
    if not dom or dom in PROTECTED_DOMAINS:
        return False, None
    s_label, s_tld = _registrable_label(dom)
    s_norm = _normalize_homoglyphs(s_label)

    for protected in PROTECTED_DOMAINS:
        p_label, p_tld = _registrable_label(protected)
        p_norm = _normalize_homoglyphs(p_label)

        # Exact brand inside another domain (e.g., harborcart-secure.example)
        if p_label in dom and dom != protected and not dom.endswith(f".{protected}"):
            return True, f"brand_substring:{protected}"
        # Same label, different TLD (e.g., paypal.co vs paypal.com)
        if s_label == p_label and s_tld != p_tld:
            return True, f"tld_swap:{protected}"
        # Homoglyph match (e.g., rnicrosoft.com -> microsoft, paypa1.com -> paypal)
        if s_norm == p_norm and s_label != p_label:
            return True, f"homoglyph:{protected}"
        # Edit distance 1–2 for typosquats (ignore very short names)
        if len(p_label) >= 5 and 1 <= _levenshtein(s_label, p_label) <= 2:
            return True, f"typosquat_dist{_levenshtein(s_label, p_label)}:{protected}"
    return False, None


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def evaluate_auth_and_abuse(
    *,
    sender_domain: str,
    sender_name_masked: str | None = None,
    sender_display_name: str | None = None,
    sender_local_part: str | None = None,
    reply_to_email: str | None = None,
    subject_redacted: str,
    body_redacted: str,
    raw_body_for_security: str | None = None,
    auth_headers: Mapping[str, str],
    attachments: Sequence[Mapping[str, Any]],
    body_format: str = "plain",
    is_new_geo: bool = False,
    is_new_device: bool = False,
    sender_recent_count: int = 0,
    bulk_threshold: int = 10,
) -> AuthAbuseResult:
    """Run all 10 security/authenticity checks and produce a 0–100 risk score + verdict."""
    t0 = time.perf_counter()
    score = 0
    reasons: list[str] = []
    flags: list[str] = []
    signals: dict[str, Any] = {}

    dom = (sender_domain or "").strip().lower()
    raw_text = raw_body_for_security if raw_body_for_security is not None else body_redacted
    combined_text = f"{subject_redacted}\n{body_redacted}"
    combined_raw = f"{subject_redacted}\n{raw_text}"

    # ------------------------------------------------------------------
    # Base Authentication Headers (SPF / DKIM / DMARC)
    # ------------------------------------------------------------------
    combined_auth = " ; ".join(str(v) for v in auth_headers.values())
    spf = _extract_header_result(combined_auth, "spf")
    dkim = _extract_header_result(combined_auth, "dkim")
    dmarc = _extract_header_result(combined_auth, "dmarc")
    signals["auth"] = {"spf": spf, "dkim": dkim, "dmarc": dmarc}

    fail_count = sum(1 for v in (spf, dkim, dmarc) if v == "fail")
    if not combined_auth.strip():
        auth_status = "missing"
        score += 5
        flags.append("auth_missing")
    elif fail_count >= 1:
        auth_status = "fail"
        pts = min(45, 30 + (fail_count - 1) * 8)
        score += pts
        reasons.append(f"Email authentication failed (SPF={spf}, DKIM={dkim}, DMARC={dmarc}) [+{pts}]")
        flags.append(f"auth_fail:spf={spf},dkim={dkim},dmarc={dmarc}")
    elif "softfail" in (spf, dkim, dmarc):
        auth_status = "softfail"
        score += 12
        reasons.append(f"Email authentication softfail (SPF={spf}, DKIM={dkim}, DMARC={dmarc}) [+12]")
        flags.append(f"auth_softfail:spf={spf},dkim={dkim},dmarc={dmarc}")
    elif spf == "pass" and (dkim == "pass" or dmarc == "pass"):
        auth_status = "pass"
    else:
        auth_status = "missing"
        score += 5
        flags.append("auth_missing")

    # ------------------------------------------------------------------
    # 1. Display-Name Spoofing ("CEO Ramesh" <ceo@gmail.com>)
    # ------------------------------------------------------------------
    display = (sender_display_name or sender_name_masked or "").lower()
    spoof_tokens = [t for t in EXECUTIVE_OR_BRAND_TOKENS if t in display]
    is_internal = dom == "harborcart.example"
    display_spoof = bool(spoof_tokens and not is_internal and (dom in FREE_EMAIL_DOMAINS or dom in DISPOSABLE_DOMAINS))
    # Also catch explicit internal brand impersonation in body when sent from free mail.
    if not display_spoof and dom in FREE_EMAIL_DOMAINS and re.search(r"\b(official harborcart|billing department|security team)\b", combined_text, re.I):
        display_spoof = True
        spoof_tokens.append("body_brand_claim")
    signals["display_name_spoof"] = {"detected": display_spoof, "matched_tokens": spoof_tokens}
    if display_spoof:
        score += 25
        reasons.append(f"Display-name/executive spoofing on external domain '{dom}' [+25]")
        flags.append("display_name_spoof")

    # ------------------------------------------------------------------
    # 2. Lookalike / Typosquatted Domains
    # ------------------------------------------------------------------
    lookalike_hit, lookalike_reason = _check_lookalike(dom)
    signals["lookalike_domain"] = {"detected": lookalike_hit, "detail": lookalike_reason}
    if lookalike_hit:
        score += 35
        reasons.append(f"Lookalike/typosquatted domain '{dom}' ({lookalike_reason}) [+35]")
        flags.append(f"lookalike_domain:{dom}")

    # ------------------------------------------------------------------
    # 3. Business Email Compromise (BEC): urgency + secrecy + payment
    # ------------------------------------------------------------------
    bec_urgency = bool(_BEC_URGENCY_RE.search(combined_text))
    bec_secrecy = bool(_BEC_SECRECY_RE.search(combined_text))
    bec_payment = bool(_BEC_PAYMENT_RE.search(combined_text))
    bec_pillars = sum((bec_urgency, bec_secrecy, bec_payment))
    signals["bec"] = {
        "urgency": bec_urgency,
        "secrecy": bec_secrecy,
        "payment_request": bec_payment,
        "pillar_count": bec_pillars,
    }
    if bec_pillars == 3:
        score += 45
        reasons.append("BEC pattern: urgency + secrecy + payment/wire request [+45]")
        flags.append("bec_all_three_pillars")
    elif bec_pillars == 2 and bec_payment:
        score += 30
        reasons.append("BEC pattern: payment request combined with urgency/secrecy [+30]")
        flags.append("bec_two_pillars_payment")
    elif bec_payment:
        score += 15
        reasons.append("Sensitive payment/wire/ACH-change language detected [+15]")
        flags.append("payment_change_cue")

    # ------------------------------------------------------------------
    # 4. Phishing Links (text != href, redirect chains, risky TLDs, IP URLs)
    # ------------------------------------------------------------------
    mismatch_links = 0
    redirect_links = 0
    risky_url_hits = 0
    for href, visible in _HTML_LINK_RE.findall(raw_text):
        vis_clean = re.sub(r"<[^>]+>", "", visible).strip().lower()
        href_host = (urlparse(href).hostname or "").lower()
        if ("." in vis_clean or vis_clean.startswith("http")) and href_host:
            vis_host = (urlparse(vis_clean if vis_clean.startswith("http") else f"http://{vis_clean}").hostname or "").lower()
            if vis_host and vis_host != href_host and not href_host.endswith(f".{vis_host}"):
                mismatch_links += 1

    urls = _URL_RE.findall(combined_raw)
    for url in urls:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        u_low = url.lower()
        if host in SHORTENER_HOSTS or _REDIRECT_PARAM_RE.search(u_low):
            redirect_links += 1
        if (
            _IP_HOST_RE.match(host)
            or any(term in u_low for term in _SUSPICIOUS_URL_TERMS)
            or any(host.endswith(tld) for tld in RISKY_TLDS)
        ):
            risky_url_hits += 1

    has_cred_harvest = bool(_CRED_HARVEST_RE.search(combined_text))
    signals["phishing_links"] = {
        "url_count": len(urls),
        "text_href_mismatch": mismatch_links,
        "redirect_or_shortener": redirect_links,
        "risky_url_hits": risky_url_hits,
        "credential_harvest_language": has_cred_harvest,
    }
    if mismatch_links > 0:
        score += 30
        reasons.append(f"Link mismatch: visible text differs from href destination ({mismatch_links}) [+30]")
        flags.append("link_text_href_mismatch")
    if redirect_links > 0:
        score += 18
        reasons.append(f"Redirect/shortened link detected ({redirect_links}) [+18]")
        flags.append("redirect_or_shortener_url")
    if risky_url_hits > 0:
        score += 22
        reasons.append(f"Suspicious/newly-registered/IP URL indicator ({risky_url_hits}) [+22]")
        flags.append("suspicious_url_indicator")
    if has_cred_harvest:
        score += 25
        reasons.append("Credential harvesting or account-suspension threat language [+25]")
        flags.append("credential_harvest_text")

    # ------------------------------------------------------------------
    # 5. Malicious Attachments (.docm, .exe in .zip, .html harvesters)
    # ------------------------------------------------------------------
    scans: list[AttachmentScanResult] = []
    has_flagged_att = False
    malicious_att_hit = False
    for att in attachments:
        fname = str(att.get("filename", ""))
        fname_low = fname.lower()
        ext = str(att.get("extension", "")).lower() or (f".{fname_low.rsplit('.', 1)[1]}" if "." in fname_low else "")
        size = int(att.get("size_bytes", 0))
        preview_low = str(att.get("extracted_preview_redacted") or att.get("extracted_preview") or "").lower()
        parts = fname_low.split(".")
        is_double_ext = len(parts) >= 3 and f".{parts[-1]}" in SCRIPT_OR_EXE_EXTENSIONS

        if is_double_ext or ext in SCRIPT_OR_EXE_EXTENSIONS:
            status = AttachmentScanStatus.QUARANTINED.value
            note = f"Executable/script attachment '{fname}' blocked by malware policy."
            score += 45
            has_flagged_att = True
            malicious_att_hit = True
            reasons.append(f"Malicious executable/script attachment '{fname}' [+45]")
            flags.append(f"malicious_attachment_exe:{ext}")
        elif ext in MACRO_EXTENSIONS:
            status = AttachmentScanStatus.QUARANTINED.value
            note = f"Macro-enabled Office document '{fname}' quarantined."
            score += 35
            has_flagged_att = True
            malicious_att_hit = True
            reasons.append(f"Macro-enabled attachment '{fname}' [+35]")
            flags.append(f"malicious_attachment_macro:{ext}")
        elif ext in HTML_ATTACHMENT_EXTENSIONS:
            status = AttachmentScanStatus.QUARANTINED.value
            note = f"HTML/SVG attachment '{fname}' flagged as possible credential harvester."
            score += 35
            has_flagged_att = True
            malicious_att_hit = True
            reasons.append(f"HTML/SVG harvester attachment '{fname}' [+35]")
            flags.append(f"malicious_attachment_html:{ext}")
        elif ext == ".zip" and any(e in preview_low for e in (".exe", ".js", ".bat", ".vbs", ".ps1", "executable")):
            status = AttachmentScanStatus.QUARANTINED.value
            note = f"Archive '{fname}' appears to contain executable content."
            score += 40
            has_flagged_att = True
            malicious_att_hit = True
            reasons.append(f"Archive containing executable hint '{fname}' [+40]")
            flags.append("malicious_zip_with_exe")
        elif ext in DISALLOWED_ATTACHMENT_EXTENSIONS:
            status = AttachmentScanStatus.FLAGGED_EXTENSION.value
            note = f"Extension '{ext}' requires manual security review."
            score += 20
            has_flagged_att = True
            reasons.append(f"Disallowed archive/extension '{fname}' [+20]")
            flags.append(f"flagged_attachment_ext:{ext}")
        elif size > settings.max_attachment_bytes:
            status = AttachmentScanStatus.OVERSIZED.value
            note = f"Size {size} bytes exceeds {settings.max_attachment_bytes} byte threshold."
            score += 10
            has_flagged_att = True
            reasons.append(f"Oversized attachment '{fname}' [+10]")
            flags.append("oversized_attachment")
        else:
            status = AttachmentScanStatus.CLEAN.value
            note = None

        scans.append(
            AttachmentScanResult(
                filename=fname,
                extension=ext,
                mime_type=str(att.get("mime_type", "")),
                size_bytes=size,
                sha256=str(att.get("sha256", "")),
                scan_status=status,
                scan_notes=note,
                extracted_preview_redacted=att.get("extracted_preview_redacted"),
            )
        )
    signals["attachments"] = {
        "count": len(scans),
        "has_flagged": has_flagged_att,
        "has_malicious": malicious_att_hit,
    }

    # ------------------------------------------------------------------
    # 6. Compromised Legitimate Account Sending Malware (auth PASSES!)
    # ------------------------------------------------------------------
    compromised_anomaly = (
        auth_status == "pass"
        and (malicious_att_hit or mismatch_links > 0 or (risky_url_hits > 0 and has_cred_harvest) or bec_pillars == 3)
    )
    signals["compromised_account_anomaly"] = compromised_anomaly
    if compromised_anomaly:
        score += 20
        reasons.append("Auth passed, yet payload carries malware/phishing/BEC — possible compromised account [+20]")
        flags.append("compromised_account_anomaly")

    # ------------------------------------------------------------------
    # 7. Obfuscation (zero-width chars, base64 blobs, text-in-image, QR codes)
    # ------------------------------------------------------------------
    zw_count = len(_ZERO_WIDTH_RE.findall(raw_text))
    b64_hits = len(_BASE64_BLOB_RE.findall(raw_text))
    qr_hit = bool(_QR_HINT_RE.search(combined_text))
    text_in_image = body_format == "image_only"
    signals["obfuscation"] = {
        "zero_width_chars": zw_count,
        "base64_blobs": b64_hits,
        "qr_code_hint": qr_hit,
        "image_only": text_in_image,
    }
    if zw_count >= 3:
        score += 15
        reasons.append(f"Obfuscation: {zw_count} zero-width characters detected [+15]")
        flags.append("obfuscation_zero_width")
    if b64_hits > 0:
        score += 15
        reasons.append(f"Obfuscation: encoded base64 blob detected ({b64_hits}) [+15]")
        flags.append("obfuscation_base64")
    if qr_hit:
        score += 22
        reasons.append("Obfuscation: QR code scan lure detected (quishing) [+22]")
        flags.append("obfuscation_qr_code")
    if text_in_image:
        score += 12
        reasons.append("Obfuscation risk: image-only body hides text from inspection [+12]")
        flags.append("obfuscation_image_only")

    # ------------------------------------------------------------------
    # 8. Fake / Throwaway Senders, Disposable Domains, Bot Signups
    # ------------------------------------------------------------------
    is_disposable = dom in DISPOSABLE_DOMAINS
    local_clean = (sender_local_part or "").lower().split("+")[0]
    bot_local = bool(local_clean and (_DIGITS_RUN_RE.search(local_clean) or (len(local_clean) >= 10 and _shannon_entropy(local_clean) >= 3.4)))
    signals["throwaway_sender"] = {"disposable_domain": is_disposable, "bot_like_local_part": bot_local}
    if is_disposable:
        score += 20
        reasons.append(f"Disposable/throwaway sender domain '{dom}' [+20]")
        flags.append("disposable_domain")
    if bot_local:
        score += 12
        reasons.append("Bot-like high-entropy or long-digit sender address [+12]")
        flags.append("bot_like_sender")

    # ------------------------------------------------------------------
    # 9. Account-Takeover (ATO) Patterns (new geo + new device + bulk mail)
    # ------------------------------------------------------------------
    ato_burst = is_new_geo and is_new_device and sender_recent_count >= bulk_threshold
    signals["account_takeover"] = {
        "is_new_geo": is_new_geo,
        "is_new_device": is_new_device,
        "sender_recent_count": sender_recent_count,
        "bulk_burst_detected": ato_burst,
    }
    if ato_burst:
        score += 35
        reasons.append(f"ATO pattern: new geo + new device + bulk burst ({sender_recent_count} msgs) [+35]")
        flags.append("ato_bulk_burst")
    elif is_new_geo or is_new_device:
        score += 10
        reasons.append("Sender activity from new geo or new device [+10]")
        flags.append("new_geo_or_device")

    # ------------------------------------------------------------------
    # 10. Reply-To Mismatch (From looks fine, Reply-To goes to attacker)
    # ------------------------------------------------------------------
    reply_mismatch = False
    reply_domain = None
    if reply_to_email and "@" in reply_to_email:
        reply_domain = reply_to_email.rsplit("@", 1)[1].strip().lower()
        if reply_domain and dom and reply_domain != dom and not reply_domain.endswith(f".{dom}") and not dom.endswith(f".{reply_domain}"):
            reply_mismatch = True
            pts = 35 if (reply_domain in FREE_EMAIL_DOMAINS or reply_domain in DISPOSABLE_DOMAINS) and dom not in FREE_EMAIL_DOMAINS else 25
            score += pts
            reasons.append(f"Reply-To mismatch: From '{dom}' vs Reply-To '{reply_domain}' [+{pts}]")
            flags.append(f"reply_to_mismatch:{reply_domain}")
    signals["reply_to"] = {"mismatch": reply_mismatch, "reply_domain": reply_domain}

    # ------------------------------------------------------------------
    # Combined 0–100 Risk Score -> Tiered Action Verdict + Backscatter Guard
    # ------------------------------------------------------------------
    risk_score_100 = min(100, max(0, int(score)))
    if risk_score_100 >= BLOCK_THRESHOLD:
        verdict = "block"
    elif risk_score_100 >= QUARANTINE_THRESHOLD:
        verdict = "quarantine"
    elif risk_score_100 >= FLAG_THRESHOLD:
        verdict = "flag"
    else:
        verdict = "allow"

    # Backscatter rule: NEVER auto-reply to anything suspected of fraud/spoofing.
    auto_reply_allowed = (
        verdict == "allow"
        and auth_status != "fail"
        and not reply_mismatch
        and not lookalike_hit
        and not display_spoof
        and not malicious_att_hit
    )

    quarantine_recommended = verdict in ("quarantine", "block")
    requires_human_review = verdict != "allow" or has_flagged_att

    return AuthAbuseResult(
        auth_status=auth_status,
        spf_result=spf,
        dkim_result=dkim,
        dmarc_result=dmarc,
        risk_score=round(risk_score_100 / 100.0, 3),
        risk_score_100=risk_score_100,
        verdict=verdict,
        auto_reply_allowed=auto_reply_allowed,
        reasons=tuple(reasons),
        risk_flags=tuple(flags),
        signals=signals,
        attachment_scans=tuple(scans),
        has_flagged_attachment=has_flagged_att,
        quarantine_recommended=quarantine_recommended,
        requires_human_review=requires_human_review,
        latency_ms=round((time.perf_counter() - t0) * 1000, 3),
    )
