"""Layer 2: Normalize (Input-Quality Layer) — turns raw RFC-822/HTML emails into clean records.

Handles all 11 email input-quality problems BEFORE any AI/downstream layer reads the email:
 1. Unstructured free-form text (strip pleasantries/openers -> core request)
 2. Boilerplate noise (signatures, legal disclaimers, mobile footers, logos, tracking pixels)
 3. Quoted reply chains & forwards (split old text; extract forwarded_from_masked)
 4. Very long threads / long bodies (context budget + key-fact sentence extraction)
 5. HTML-only or image-only emails (HTML stripping + image-only / needs_ocr flag)
 6. Typos, SMS-speak, emojis, leetspeak (lightweight deterministic normalization)
 7. Missing key information (empty body, blank subject, missing order/PO reference)
 8. Multilingual / code-mixed emails (script detection + Hinglish hint tags)
 9. Attachments (kind classification, extraction status, redacted preview summary)
10. Encrypted / S/MIME / PGP emails (detect unreadable ciphertext -> manual decryption flag)
11. Encoding breakage / mojibake (cp1252/latin1 -> UTF-8 repair + replacement-char count)

Strictly scoped to input quality & PII redaction. Does NOT perform SPF/DKIM/DMARC/abuse
scoring (Layer 3), dedupe/flood control (Layer 4), classification/ML (Layers 5–6),
explanation (Layer 7), or workflow routing (Layer 8).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from html import unescape
from html.parser import HTMLParser
import hashlib
import json
from pathlib import Path
import re
import time
from typing import Any, Mapping, Sequence
import unicodedata

from .config import settings
from .enums import AuditEventType
from .queue import compute_content_hash, enqueue_email_job
from .receive import FileReceiptStore, _write_audit

# ---------------------------------------------------------------------------
# Compiled patterns
# ---------------------------------------------------------------------------
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
_HTML_TAG_HINT_RE = re.compile(
    r"<(html|body|p|br|div|span|a|table|tr|td|ul|ol|li|script|style|img|meta)\b",
    re.I,
)
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")
_MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")
_SUBJECT_PREFIX_RE = re.compile(r"^\s*(?:(?:re|fwd|fw|urgent)\s*:\s*)+", re.I)

# (1) Pleasantries / filler openers stripped for body_core_request.
_PLEASANTRY_LINE_RE = re.compile(
    r"^(?:hi|hello|hey|dear|good\s+(?:morning|afternoon|evening))\b.{0,45}[,!.]?$"
    r"|^(?:hope\s+(?:you(?:'re|\s+are)\s+(?:doing\s+)?well|this\s+(?:email\s+)?finds\s+you\s+well).{0,60})$"
    r"|^(?:how\s+are\s+you\b.{0,30})$",
    re.I,
)

# (2) Boilerplate: signatures, legal disclaimers, mobile footers, CID logo markers.
_SIGNATURE_START_RE = re.compile(
    r"^(?:--\s*$|__\s*$"
    r"|sent from my (?:iphone|ipad|android|galaxy|pixel|mobile device)"
    r"|get outlook for (?:ios|android)"
    r"|best regards,|warm regards,|kind regards,|sincerely,|cheers,|thanks & regards,)",
    re.I,
)
_DISCLAIMER_RE = re.compile(
    r"(?:confidentiality notice|this (?:email|message) (?:and any attachments )?(?:is|are) intended (?:solely|only) for|if you received this (?:email|message) in error|do not print this email|unsubscribe here)",
    re.I,
)
_CID_IMAGE_RE = re.compile(r"\[(?:cid|image):[^\]]*\]", re.I)

# (3) Reply & Forward boundaries.
_REPLY_BOUNDARY_RE = re.compile(
    r"^(?:On .+ wrote:|-----Original Message-----|From:\s+.+|Sent:\s+.+|_{5,})$",
    re.I,
)
_FORWARD_BOUNDARY_RE = re.compile(
    r"^(?:-{3,}\s*Forwarded message\s*-{3,}|Begin forwarded message:|-----Forwarded Message-----)$",
    re.I,
)
_FORWARDED_FROM_RE = re.compile(r"^From:\s*(?:[^<]*<)?([^>\s]+@[^>\s]+)>?", re.I)
_FORWARDED_SUBJECT_RE = re.compile(r"^Subject:\s*(.+)$", re.I)
_FORWARDED_DATE_RE = re.compile(r"^Date:\s*(.+)$", re.I)

# (4) Key-fact sentence markers for long-thread/long-body preservation.
_KEY_FACT_RE = re.compile(
    r"(?:\bHC-\d{5,8}\b|\bPO-\d{3,6}\b|\$\s?\d+|\b(?:refund|chargeback|damaged|broken|missing|lost|urgent|recall|hazard|locked|unauthorized|cancel|delayed|deadline)\b)",
    re.I,
)
LLM_CONTEXT_CHAR_BUDGET = 4000

# (6) SMS-speak, typos, leetspeak, elongations, emojis.
_SLANG_MAP: dict[str, str] = {
    "plz": "please",
    "pls": "please",
    "plzz": "please",
    "asap": "as soon as possible",
    "urgnt": "urgent",
    "urgt": "urgent",
    "rfnd": "refund",
    "refnd": "refund",
    "thx": "thanks",
    "thnx": "thanks",
    "tysm": "thank you",
    "acct": "account",
    "acc": "account",
    "msg": "message",
    "ordr": "order",
    "0rder": "order",
    "delivry": "delivery",
    "dlvry": "delivery",
    "rcv": "receive",
    "rcvd": "received",
    "pw": "password",
    "pwd": "password",
    "h3lp": "help",
    "1nvoice": "invoice",
    "b4": "before",
    "u": "you",
    "ur": "your",
    "r": "are",
    "wont": "will not",
    "cant": "cannot",
    "didnt": "did not",
    "doesnt": "does not",
    "idk": "i do not know",
    "btw": "by the way",
}
_ELONGATED_CHAR_RE = re.compile(r"([A-Za-z])\1{2,}")
_REPEATED_PUNCT_RE = re.compile(r"([!?])\1{1,}")
_EMOJI_MAP: dict[str, str] = {
    "🙏": "please",
    "😡": "angry",
    "😠": "angry",
    "🤬": "furious",
    "🚨": "urgent",
    "⚠": "warning",
    "💔": "broken",
    "🔥": "fire_hazard",
    "📦": "package",
    "💳": "card_payment",
    "😢": "upset",
    "😭": "upset",
    "✅": "confirmed",
    "❌": "failed",
    "👍": "approved",
}

# (7) Order / PO expectation check.
_ORDER_OR_PO_RE = re.compile(r"\b(?:HC-\d{5,8}|PO-\d{3,6}|order\s*#?\s*\d{4,})\b", re.I)
_REF_EXPECTED_RE = re.compile(r"\b(?:order|refund|delivery|package|shipment|invoice|payment|return|damaged)\b", re.I)

# (8) Script & Hinglish code-mix detection.
_DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")
_ARABIC_RE = re.compile(r"[\u0600-\u06FF]")
_CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")
_CJK_RE = re.compile(r"[\u4E00-\u9FFF]")
_LATIN_RE = re.compile(r"[A-Za-z]")
_HINGLISH_LEXICON: dict[str, str] = {
    "mera": "my",
    "meri": "my",
    "nahi": "not",
    "nahin": "not",
    "kardo": "please_do",
    "karo": "do",
    "wapas": "return_refund",
    "paisa": "money_payment",
    "paise": "money_payment",
    "abhi": "now_urgent",
    "aaya": "arrived",
    "galat": "wrong_item",
    "jaldi": "urgent",
    "kripya": "please",
    "shukriya": "thanks",
    "toota": "broken_damaged",
    "kharab": "defective",
    "bhai": "friend_casual",
}
_DEVANAGARI_HINTS: dict[str, str] = {
    "रिफंड": "refund",
    "पैसे": "money_payment",
    "ऑर्डर": "order",
    "डिलीवरी": "delivery",
    "नहीं": "not",
    "जल्दी": "urgent",
    "टूटा": "broken_damaged",
    "खराब": "defective",
    "गलत": "wrong_item",
    "वापस": "return_refund",
}

# (10) Encryption / S/MIME / PGP indicators.
_PGP_BLOCK_RE = re.compile(r"-----BEGIN PGP MESSAGE-----", re.I)
_SMIME_HINT_RE = re.compile(r"(?:application/pkcs7-mime|application/x-pkcs7-mime|multipart/encrypted|application/pgp-encrypted|smime\.p7m)", re.I)

# (11) Mojibake indicators.
_MOJIBAKE_RE = re.compile(r"(?:Ã[\x80-\xbf]|â€[\x90-\x9fœž™¢£¦§¨©ª«¬®¯°±²³´µ¶·¸¹º»¼½¾¿\x80-\xbf]?|Â[\xa0-\xbf]|\ufffd)")

# PII patterns (strict order: card -> aadhaar -> ssn -> email -> phone -> address).
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_AADHAAR_RE = re.compile(r"(?<!\d)\d{4}[\s-]\d{4}[\s-]\d{4}(?!\d)")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?!\w)"
    r"|(?<!\w)555-\d{4}(?!\w)"
)
_ADDRESS_RE = re.compile(
    r"\b\d{1,6}\s+[A-Z][A-Za-z0-9.\s]{1,35}\s+"
    r"(?:Ave|Avenue|Blvd|Boulevard|St|Street|Dr|Drive|Rd|Road|Way|Ln|Lane|Ct|Court|Pl|Place)\.?"
    r"(?:,\s*[A-Za-z.\s]{2,25},\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?",
)


class _SimpleHTMLToText(HTMLParser):
    """HTML-to-text stripper that drops <script>/<style>/<head> and 1x1 tracking pixels."""

    _BLOCK_TAGS = frozenset({"p", "br", "div", "li", "tr", "h1", "h2", "h3", "h4", "blockquote"})
    _SKIP_TAGS = frozenset({"script", "style", "head"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._skip_depth = 0
        self.tracking_pixels_stripped = 0
        self.inline_images_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        style = attr_map.get("style", "").lower()

        if t in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if t == "img":
            w = attr_map.get("width", "").strip("px ")
            h = attr_map.get("height", "").strip("px ")
            src = attr_map.get("src", "").lower()
            is_pixel = (w in {"0", "1"} and h in {"0", "1"}) or "track" in src or "/open?" in src or "display:none" in style
            if is_pixel:
                self.tracking_pixels_stripped += 1
            else:
                self.inline_images_count += 1
            return
        if "display:none" in style or "visibility:hidden" in style:
            return
        if t in self._BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif self._skip_depth == 0 and t in self._BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(data)

    def get_text(self) -> str:
        return "".join(self._chunks)


@dataclass(frozen=True)
class NormalizedAttachment:
    filename: str
    extension: str
    mime_type: str
    size_bytes: int
    sha256: str
    extracted_preview_redacted: str | None
    attachment_kind: str = "other"
    text_extraction_status: str = "unsupported"


@dataclass(frozen=True)
class NormalizedEmail:
    receipt_id: str
    message_id: str
    raw_sha256: str
    content_hash: str
    source_channel: str
    thread_key: str
    thread_resolution_method: str
    in_reply_to: str | None
    references: tuple[str, ...]
    sender_email_masked: str
    sender_name_masked: str | None
    sender_domain: str
    recipient_email: str
    subject_normalized: str
    subject_redacted: str
    body_redacted: str
    body_core_request: str
    body_ml_normalized: str
    quoted_history_redacted: str
    forwarded_from_masked: str | None
    forwarded_subject: str | None
    forwarded_date: str | None
    pii_summary: dict[str, int]
    has_pii: bool
    has_html: bool
    body_format: str  # "plain" | "html" | "image_only" | "encrypted" | "empty"
    needs_ocr: bool
    tracking_pixels_stripped: int
    boilerplate_removed_count: int
    quoted_lines_removed: int
    truncated_body: bool
    thread_context_strategy: str
    extracted_key_facts: tuple[str, ...]
    slang_fixes_count: int
    emoji_tags: tuple[str, ...]
    missing_fields: tuple[str, ...]
    needs_clarification: bool
    detected_languages: tuple[str, ...]
    is_code_mixed: bool
    multilingual_hints: tuple[str, ...]
    is_encrypted: bool
    encryption_type: str | None
    requires_manual_decryption: bool
    encoding_repaired: bool
    encoding_issues_count: int
    quality_flags: tuple[str, ...]
    char_count: int
    word_count: int
    attachments: tuple[NormalizedAttachment, ...]
    attachment_context_summary: str
    has_attachments: bool
    auth_headers: dict[str, str]
    labels: dict[str, Any] | None
    received_at: str
    ingested_at: str
    normalized_path: str | None
    queue_name: str | None
    queue_position: int | None
    queue_warning: str | None
    audit_event_id: str | None
    audit_event_hash: str | None
    normalize_latency_ms: float
    within_latency_budget: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Pure helper functions (11 input-quality fixes)
# ---------------------------------------------------------------------------

def luhn_is_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def repair_mojibake(raw: str) -> tuple[str, bool, int]:
    """(11) Repair classic UTF-8 decoded as Latin-1/CP1252 mojibake safely."""
    initial_hits = len(_MOJIBAKE_RE.findall(raw or ""))
    if initial_hits == 0:
        return raw or "", False, 0

    best = raw
    best_hits = initial_hits
    for encoding in ("latin-1", "cp1252"):
        try:
            candidate = raw.encode(encoding).decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            continue
        hits = len(_MOJIBAKE_RE.findall(candidate))
        if hits < best_hits:
            best = candidate
            best_hits = hits

    return best, (best != raw), initial_hits


def clean_text_detailed(raw: str) -> tuple[str, bool, int, int]:
    """(5) Clean unicode/whitespace and strip HTML + tracking pixels.

    Returns (cleaned_text, has_html, tracking_pixels_stripped, inline_images_count).
    """
    text = unicodedata.normalize("NFC", raw or "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _ZERO_WIDTH_RE.sub("", text)

    has_html = bool(_HTML_TAG_HINT_RE.search(text))
    pixels = 0
    inline_imgs = 0
    if has_html:
        parser = _SimpleHTMLToText()
        parser.feed(text)
        parser.close()
        text = unescape(parser.get_text())
        pixels = parser.tracking_pixels_stripped
        inline_imgs = parser.inline_images_count

    text = _CID_IMAGE_RE.sub("", text)
    lines = [_MULTI_SPACE_RE.sub(" ", ln).strip() for ln in text.split("\n")]
    cleaned = _MULTI_NEWLINE_RE.sub("\n\n", "\n".join(lines)).strip()
    return cleaned, has_html, pixels, inline_imgs


def clean_text(raw: str) -> tuple[str, bool]:
    """Backwards-compatible wrapper returning (cleaned_text, has_html)."""
    cleaned, has_html, _px, _imgs = clean_text_detailed(raw)
    return cleaned, has_html


def detect_encryption(subject: str, body: str, attachments: Sequence[Mapping[str, Any]]) -> tuple[bool, str | None]:
    """(10) Detect unreadable S/MIME or PGP encrypted payloads."""
    combined = f"{subject}\n{body}"
    if _PGP_BLOCK_RE.search(combined):
        return True, "pgp"
    if _SMIME_HINT_RE.search(combined):
        return True, "smime"
    for att in attachments:
        fname = str(att.get("filename", "")).lower()
        mime = str(att.get("mime_type", "")).lower()
        if fname.endswith((".p7m", ".p7c")) or "pkcs7-mime" in mime or "pgp-encrypted" in mime:
            return True, "smime" if "pkcs7" in mime or fname.endswith((".p7m", ".p7c")) else "pgp"
        if fname.endswith(".pgp") or fname.endswith(".gpg"):
            return True, "pgp"
    return False, None


def split_quoted_and_forwarded(text: str) -> tuple[str, str, int, dict[str, str | None]]:
    """(3) Split quoted replies and detect forwarded blocks + original sender metadata."""
    lines = text.split("\n")
    primary: list[str] = []
    quoted: list[str] = []
    in_quote = False
    is_forward = False
    fwd_meta: dict[str, str | None] = {"from": None, "subject": None, "date": None}

    for line in lines:
        stripped = line.strip()
        if not in_quote and _FORWARD_BOUNDARY_RE.match(stripped):
            in_quote = True
            is_forward = True
            quoted.append(line)
            continue
        if not in_quote and (_REPLY_BOUNDARY_RE.match(stripped) or line.lstrip().startswith(">")):
            in_quote = True
        if in_quote:
            quoted.append(line)
            if is_forward:
                if fwd_meta["from"] is None:
                    m = _FORWARDED_FROM_RE.match(stripped)
                    if m:
                        fwd_meta["from"] = m.group(1)
                if fwd_meta["subject"] is None:
                    m = _FORWARDED_SUBJECT_RE.match(stripped)
                    if m:
                        fwd_meta["subject"] = m.group(1).strip()
                if fwd_meta["date"] is None:
                    m = _FORWARDED_DATE_RE.match(stripped)
                    if m:
                        fwd_meta["date"] = m.group(1).strip()
        else:
            primary.append(line)

    body_clean = "\n".join(primary).strip()
    quoted_clean = "\n".join(quoted).strip()
    if not body_clean and quoted_clean:
        return quoted_clean, "", 0, fwd_meta
    return body_clean, quoted_clean, len(quoted), fwd_meta


def split_quoted_reply(text: str) -> tuple[str, str, int]:
    """Backwards-compatible wrapper returning (body_clean, quoted_clean, quoted_lines_removed)."""
    body_clean, quoted_clean, count, _fwd = split_quoted_and_forwarded(text)
    return body_clean, quoted_clean, count


def strip_boilerplate(text: str) -> tuple[str, int]:
    """(2) Remove email signatures, legal disclaimers, and mobile footers."""
    lines = text.split("\n")
    kept: list[str] = []
    removed = 0
    in_sig = False

    for line in lines:
        stripped = line.strip()
        if not stripped:
            if not in_sig:
                kept.append(line)
            continue
        if _DISCLAIMER_RE.search(stripped):
            in_sig = True
            removed += 1
            continue
        if _SIGNATURE_START_RE.match(stripped):
            in_sig = True
            removed += 1
            continue
        if in_sig:
            removed += 1
            continue
        kept.append(line)

    cleaned = "\n".join(kept).strip()
    return (cleaned if cleaned else text.strip()), (removed if cleaned else 0)


def extract_core_request(text: str) -> str:
    """(1) Strip leading pleasantries/filler lines so the real request stands out."""
    lines = [ln.strip() for ln in text.split("\n") if ln.strip()]
    idx = 0
    while idx < len(lines) and idx < 2 and _PLEASANTRY_LINE_RE.match(lines[idx]):
        idx += 1
    core = "\n".join(lines[idx:]).strip()
    return core if core else text.strip()


def normalize_slang_and_emojis(text: str) -> tuple[str, int, tuple[str, ...]]:
    """(6) Normalize SMS-speak, typos, leetspeak, elongations, and emojis for AI readability."""
    fixes = 0
    emoji_tags: list[str] = []

    out = text
    for emoji, label in _EMOJI_MAP.items():
        if emoji in out:
            out = out.replace(emoji, f" [emoji:{label}] ")
            emoji_tags.append(label)
            fixes += 1

    # Reduce repeated punctuation ("urgnt!!!" -> "urgnt!").
    def _punct_sub(m: re.Match[str]) -> str:
        nonlocal fixes
        fixes += 1
        return m.group(1)

    out = _REPEATED_PUNCT_RE.sub(_punct_sub, out)

    # Collapse 3+ repeated letters ("plzzz" -> "plz", "soooo" -> "so").
    def _elong_sub(m: re.Match[str]) -> str:
        nonlocal fixes
        fixes += 1
        return m.group(1)

    out = _ELONGATED_CHAR_RE.sub(_elong_sub, out)

    # Token-level slang / typo / leetspeak replacement (preserve PII placeholders & order IDs).
    tokens = out.split(" ")
    normalized_tokens: list[str] = []
    for tok in tokens:
        if not tok:
            continue
        if tok.startswith("[") and tok.endswith("]"):
            normalized_tokens.append(tok)
            continue
        m = re.match(r"^([^A-Za-z0-9]*)([A-Za-z0-9]+)([^A-Za-z0-9]*)$", tok)
        if m:
            lead, word, trail = m.groups()
            repl = _SLANG_MAP.get(word.lower())
            if repl:
                normalized_tokens.append(f"{lead}{repl}{trail}")
                fixes += 1
                continue
        normalized_tokens.append(tok)

    result = _MULTI_SPACE_RE.sub(" ", " ".join(normalized_tokens)).strip()
    return result, fixes, tuple(dict.fromkeys(emoji_tags))


def detect_languages_and_codemix(text: str) -> tuple[tuple[str, ...], bool, tuple[str, ...]]:
    """(8) Detect script languages + Hinglish/Devanagari code-mixed support hints."""
    langs: list[str] = []
    hints: list[str] = []

    if _LATIN_RE.search(text):
        langs.append("en")
    if _DEVANAGARI_RE.search(text):
        langs.append("hi")
        for word, gloss in _DEVANAGARI_HINTS.items():
            if word in text:
                hints.append(f"{word}->{gloss}")
    if _ARABIC_RE.search(text):
        langs.append("ar")
    if _CYRILLIC_RE.search(text):
        langs.append("ru")
    if _CJK_RE.search(text):
        langs.append("cjk")

    low_tokens = re.findall(r"[a-z]+", text.lower())
    hinglish_hits = [tok for tok in low_tokens if tok in _HINGLISH_LEXICON]
    if len(set(hinglish_hits)) >= 2:
        if "hi-Latn" not in langs:
            langs.append("hi-Latn")
        for tok in dict.fromkeys(hinglish_hits):
            hints.append(f"{tok}->{_HINGLISH_LEXICON[tok]}")

    is_code_mixed = len(langs) >= 2
    return tuple(langs or ("unknown",)), is_code_mixed, tuple(hints)


def extract_key_facts_for_long_context(body_redacted: str, quoted_redacted: str) -> tuple[tuple[str, ...], str]:
    """(4) Preserve order IDs, amounts, and risk facts when threads/bodies exceed context budget."""
    combined = f"{body_redacted}\n{quoted_redacted}".strip()
    if len(combined) <= LLM_CONTEXT_CHAR_BUDGET:
        return (), "full_context"

    sentences = re.split(r"(?<=[.!?\n])\s+", combined)
    key_facts: list[str] = []
    for s in sentences:
        clean_s = s.strip()
        if clean_s and _KEY_FACT_RE.search(clean_s) and clean_s not in key_facts:
            key_facts.append(clean_s[:220])
        if len(key_facts) >= 8:
            break
    return tuple(key_facts), "head_keyfacts_tail_window"


def detect_missing_fields(subject_normalized: str, body_core: str, quoted_history: str) -> tuple[tuple[str, ...], bool]:
    """(7) Flag blank subjects, empty/tiny bodies, and missing order/PO references."""
    missing: list[str] = []
    if not subject_normalized.strip() or subject_normalized.strip().lower() in {"(no subject)", "no subject"}:
        missing.append("blank_subject")
    if not body_core.strip():
        missing.append("empty_body")
    elif len(body_core.strip()) < 12:
        missing.append("body_too_short")

    combined = f"{subject_normalized} {body_core} {quoted_history}"
    if _REF_EXPECTED_RE.search(combined) and not _ORDER_OR_PO_RE.search(combined):
        missing.append("missing_order_or_po_id")

    needs_clarification = any(m in missing for m in ("empty_body", "body_too_short", "missing_order_or_po_id"))
    return tuple(missing), needs_clarification


def classify_attachment(extension: str, mime_type: str, has_preview: bool) -> tuple[str, str]:
    """(9) Classify attachment kind and text extraction status."""
    ext = extension.lower()
    mime = mime_type.lower()
    if ext == ".pdf" or "pdf" in mime:
        return "pdf", "preview_available" if has_preview else "needs_parser"
    if ext in {".csv", ".xlsx", ".xls", ".ods"} or "spreadsheet" in mime or "csv" in mime:
        return "spreadsheet", "preview_available" if has_preview else "needs_parser"
    if ext in {".jpg", ".jpeg", ".png", ".webp", ".tiff"} or mime.startswith("image/"):
        return "image_scan", "preview_available" if has_preview else "needs_ocr"
    if ext in {".txt", ".log", ".json"} or mime.startswith("text/"):
        return "text", "preview_available" if has_preview else "needs_parser"
    if ext in {".zip", ".rar", ".7z", ".tar", ".gz"}:
        return "archive", "unsupported"
    if ext in {".exe", ".bat", ".cmd", ".js", ".ps1", ".vbs"}:
        return "executable", "unsupported"
    return "other", "preview_available" if has_preview else "unsupported"


def normalize_subject(raw_subject: str) -> tuple[str, str]:
    cleaned, _ = clean_text(raw_subject)
    cleaned = cleaned.replace("\n", " ").strip()
    stripped = _SUBJECT_PREFIX_RE.sub("", cleaned).strip()
    return cleaned, stripped or cleaned


def mask_sender_email(email_addr: str) -> tuple[str, str]:
    addr = email_addr.strip()
    if "@" not in addr:
        return "[EMAIL_MASKED]", ""
    local, domain = addr.rsplit("@", 1)
    domain_clean = domain.strip().lower()
    prefix = local[:1] if local else "*"
    return f"{prefix}***@{domain_clean}", domain_clean


def mask_sender_name(name: str | None) -> str | None:
    if not name or not name.strip():
        return None
    parts = [p for p in name.strip().split() if p]
    return " ".join(f"{p[0]}***" for p in parts)


def redact_pii(text: str, *, counts: dict[str, int] | None = None) -> tuple[str, dict[str, int]]:
    totals: dict[str, int] = dict(counts) if counts is not None else {}

    def _bump(kind: str) -> str:
        totals[kind] = totals.get(kind, 0) + 1
        return f"[{kind.upper()}_{totals[kind]}]"

    def _replace_card(match: re.Match[str]) -> str:
        digits = re.sub(r"[ -]", "", match.group(0))
        if luhn_is_valid(digits):
            return _bump("card")
        return match.group(0)

    out = _CARD_CANDIDATE_RE.sub(_replace_card, text)
    out = _AADHAAR_RE.sub(lambda _m: _bump("aadhaar"), out)
    out = _SSN_RE.sub(lambda _m: _bump("ssn"), out)
    out = _EMAIL_RE.sub(lambda _m: _bump("email"), out)
    out = _PHONE_RE.sub(lambda _m: _bump("phone"), out)
    out = _ADDRESS_RE.sub(lambda _m: _bump("address"), out)
    return out, totals


def resolve_thread_key(
    *,
    explicit_thread_key: str | None,
    references: Sequence[str],
    in_reply_to: str | None,
    subject_normalized: str,
) -> tuple[str, str]:
    if explicit_thread_key and explicit_thread_key.strip():
        return explicit_thread_key.strip(), "explicit_header"
    if references:
        root_digest = hashlib.sha256(references[0].strip().encode("utf-8")).hexdigest()[:16]
        return f"ref:{root_digest}", "references_root"
    if in_reply_to and in_reply_to.strip():
        reply_digest = hashlib.sha256(in_reply_to.strip().encode("utf-8")).hexdigest()[:16]
        return f"reply:{reply_digest}", "in_reply_to"
    subj_digest = hashlib.sha256(subject_normalized.lower().encode("utf-8")).hexdigest()[:16]
    return f"subj:{subj_digest}", "subject_hash"


def _save_normalized(store: FileReceiptStore, receipt_id: str, data: Mapping[str, Any]) -> str:
    norm_dir = store.root_dir / "normalized"
    norm_dir.mkdir(parents=True, exist_ok=True)
    rid = store._safe_id(receipt_id)
    target = norm_dir / f"{rid}.json"
    tmp = norm_dir / f".{rid}.tmp"
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(target)
    return str(target)


def load_normalized(store: FileReceiptStore, receipt_id: str) -> dict[str, Any]:
    rid = store._safe_id(receipt_id)
    target = store.root_dir / "normalized" / f"{rid}.json"
    return json.loads(target.read_text(encoding="utf-8"))


def list_normalized(store: FileReceiptStore, limit: int = 50) -> list[dict[str, Any]]:
    norm_dir = store.root_dir / "normalized"
    if not norm_dir.exists():
        return []
    files = sorted(
        (p for p in norm_dir.glob("*.json") if not p.name.startswith(".")),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )[: max(1, min(limit, 200))]
    return [json.loads(p.read_text(encoding="utf-8")) for p in files]


def normalize_receipt(
    receipt_id: str,
    *,
    store: FileReceiptStore | None = None,
    spool_record: Mapping[str, Any] | None = None,
    redis_client: Any | None = None,
    db_session: Any | None = None,
    auth_queue_name: str | None = None,
    latency_budget_ms: float | None = None,
) -> NormalizedEmail:
    """Execute the full 11-problem input-quality normalization pipeline."""
    t0 = time.perf_counter()
    receipt_store = store or FileReceiptStore()
    record = dict(spool_record) if spool_record is not None else receipt_store.load_raw(receipt_id)
    envelope = record["envelope"]
    budget = latency_budget_ms or settings.normalize_latency_budget_ms
    target_queue = auth_queue_name or settings.redis_auth_queue_name
    quality_flags: list[str] = []

    raw_subject_in = str(envelope.get("subject", ""))
    raw_body_in = str(envelope.get("body", ""))
    raw_attachments = envelope.get("attachments") or []

    # Step 1 (Problem 11): Repair encoding breakage / mojibake first.
    subj_fixed, subj_repaired, subj_enc_hits = repair_mojibake(raw_subject_in)
    body_fixed, body_repaired, body_enc_hits = repair_mojibake(raw_body_in)
    encoding_repaired = subj_repaired or body_repaired
    encoding_issues_count = subj_enc_hits + body_enc_hits
    if encoding_repaired:
        quality_flags.append("encoding_repaired")
    elif encoding_issues_count > 0:
        quality_flags.append("encoding_issues_remaining")

    # Step 2 (Problem 10): Detect S/MIME or PGP encrypted emails.
    is_encrypted, encryption_type = detect_encryption(subj_fixed, body_fixed, raw_attachments)
    if is_encrypted:
        quality_flags.append("encrypted_unreadable_body")

    # Step 3 (Problem 5): Clean HTML, unicode, whitespace, tracking pixels.
    subject_clean, subject_normalized = normalize_subject(subj_fixed)
    raw_body_clean, has_html, tracking_pixels, inline_images = clean_text_detailed(body_fixed)
    if tracking_pixels > 0:
        quality_flags.append(f"tracking_pixels_stripped:{tracking_pixels}")

    # Step 4 (Problem 3): Split quoted replies & extract forwarded sender identity.
    body_turn, quoted_history, quoted_lines_removed, fwd_meta = split_quoted_and_forwarded(raw_body_clean)
    forwarded_from_masked = (
        mask_sender_email(fwd_meta["from"])[0] if fwd_meta["from"] else None
    )
    if forwarded_from_masked:
        quality_flags.append("forwarded_email")

    # Step 5 (Problem 2): Strip signatures, disclaimers, mobile footers.
    body_no_boiler, boilerplate_removed_count = strip_boilerplate(body_turn)

    # Step 6 (Problem 1): Strip pleasantries to isolate core request.
    body_core = extract_core_request(body_no_boiler)

    # Step 7 (Problem 4): Hard length cap + key-fact extraction for long contexts.
    max_chars = settings.max_normalized_body_chars
    truncated_body = len(body_no_boiler) > max_chars
    if truncated_body:
        body_no_boiler = body_no_boiler[:max_chars]
        body_core = body_core[:max_chars]
        quality_flags.append("truncated_body")

    # Step 8: Deterministic PII redaction across ALL text fields before storage/AI.
    pii_counts: dict[str, int] = {}
    subject_redacted, pii_counts = redact_pii(subject_clean, counts=pii_counts)
    body_redacted, pii_counts = redact_pii(body_no_boiler, counts=pii_counts)
    body_core_redacted, _ = redact_pii(body_core)
    quoted_redacted, pii_counts = (
        redact_pii(quoted_history, counts=pii_counts) if quoted_history else ("", pii_counts)
    )
    fwd_subject_redacted = redact_pii(fwd_meta["subject"])[0] if fwd_meta["subject"] else None

    key_facts, thread_context_strategy = extract_key_facts_for_long_context(body_redacted, quoted_redacted)
    if thread_context_strategy != "full_context":
        quality_flags.append("long_context_windowed")

    # Step 9 (Problem 6): Typos, SMS-speak, leetspeak, emoji normalization for AI.
    body_ml_normalized, slang_fixes_count, emoji_tags = normalize_slang_and_emojis(body_core_redacted)

    # Step 10 (Problem 8): Multilingual & code-mixed (e.g., Hindi/Hinglish + English) hints.
    detected_languages, is_code_mixed, multilingual_hints = detect_languages_and_codemix(
        f"{subject_redacted}\n{body_core_redacted}"
    )
    if is_code_mixed:
        quality_flags.append("code_mixed_multilingual")

    # Step 11 (Problem 9): Normalize attachments & build safe context summary.
    norm_attachments: list[NormalizedAttachment] = []
    att_notes: list[str] = []
    has_image_attachment = False
    for att in raw_attachments:
        fname = str(att.get("filename", ""))
        ext = Path(fname).suffix.lower()
        mime = str(att.get("mime_type", "")).strip().lower()
        preview_raw = att.get("extracted_preview")
        if preview_raw:
            preview_clean, _ = clean_text(str(preview_raw))
            preview_redacted, pii_counts = redact_pii(preview_clean, counts=pii_counts)
        else:
            preview_redacted = None
        kind, ext_status = classify_attachment(ext, mime, bool(preview_redacted))
        if kind == "image_scan":
            has_image_attachment = True
        norm_attachments.append(
            NormalizedAttachment(
                filename=fname,
                extension=ext,
                mime_type=mime,
                size_bytes=int(att.get("size_bytes", 0)),
                sha256=str(att.get("sha256", "")).lower(),
                extracted_preview_redacted=preview_redacted,
                attachment_kind=kind,
                text_extraction_status=ext_status,
            )
        )
        note_text = preview_redacted or f"[{ext_status}]"
        att_notes.append(f"{fname} ({kind}): {note_text}")
    attachment_context_summary = " | ".join(att_notes)

    # Step 12 (Problems 5 & 7): Classify body_format + detect image-only / missing fields.
    if is_encrypted:
        body_format = "encrypted"
        needs_ocr = False
    elif (inline_images > 0 or has_image_attachment) and len(body_core_redacted.strip()) < 15:
        body_format = "image_only"
        needs_ocr = True
        quality_flags.append("image_only_body")
    elif not body_core_redacted.strip():
        body_format = "empty"
        needs_ocr = False
    elif has_html:
        body_format = "html"
        needs_ocr = False
    else:
        body_format = "plain"
        needs_ocr = False

    missing_fields, needs_clarification = detect_missing_fields(
        subject_normalized, body_core_redacted, quoted_redacted
    )
    if missing_fields:
        quality_flags.extend(f"missing:{m}" for m in missing_fields)

    sender_email_raw = str(envelope.get("sender_email", ""))
    sender_email_masked, sender_domain = mask_sender_email(sender_email_raw)
    sender_name_masked = mask_sender_name(envelope.get("sender_name"))

    references = tuple(str(r) for r in (envelope.get("references") or []))
    in_reply_to = envelope.get("in_reply_to")
    thread_key, thread_method = resolve_thread_key(
        explicit_thread_key=envelope.get("thread_key"),
        references=references,
        in_reply_to=in_reply_to,
        subject_normalized=subject_normalized,
    )

    content_hash = compute_content_hash(
        sender_email=sender_email_raw,
        subject=raw_subject_in,
        body=raw_body_in,
    )
    has_pii = bool(pii_counts)
    words = body_redacted.split()

    queue_job = {
        "receipt_id": receipt_id,
        "message_id": str(envelope.get("message_id", "")),
        "thread_key": thread_key,
        "content_hash": content_hash,
        "has_pii": has_pii,
        "body_format": body_format,
        "is_encrypted": is_encrypted,
        "attachment_count": len(norm_attachments),
        "next_stage": "authenticate_abuse",
    }
    queue_name: str | None = None
    queue_position: int | None = None
    queue_warning: str | None = None
    if redis_client is not None:
        try:
            queue_position = enqueue_email_job(redis_client, queue_job, queue_name=target_queue)
            queue_name = target_queue
        except Exception as exc:
            queue_warning = f"redis_unavailable:{type(exc).__name__}"
    else:
        queue_warning = "redis_client_not_configured"

    latency_ms = round((time.perf_counter() - t0) * 1000, 3)

    audit_payload = {
        "stage": "normalize",
        "receipt_id": receipt_id,
        "message_id": str(envelope.get("message_id", "")),
        "raw_sha256": str(record.get("raw_sha256", "")),
        "content_hash": content_hash,
        "thread_key": thread_key,
        "thread_resolution_method": thread_method,
        "sender_domain": sender_domain,
        "has_pii": has_pii,
        "pii_counts": pii_counts,
        "body_format": body_format,
        "has_html": has_html,
        "needs_ocr": needs_ocr,
        "is_encrypted": is_encrypted,
        "encoding_repaired": encoding_repaired,
        "is_code_mixed": is_code_mixed,
        "detected_languages": list(detected_languages),
        "boilerplate_removed_count": boilerplate_removed_count,
        "tracking_pixels_stripped": tracking_pixels,
        "quoted_lines_removed": quoted_lines_removed,
        "slang_fixes_count": slang_fixes_count,
        "missing_fields": list(missing_fields),
        "quality_flags": quality_flags,
        "truncated_body": truncated_body,
        "word_count": len(words),
        "attachment_count": len(norm_attachments),
        "next_stage": "authenticate_abuse",
        "normalize_latency_ms": latency_ms,
    }
    event_id, event_hash = _write_audit(
        receipt_store=receipt_store,
        db_session=db_session,
        event_type=AuditEventType.PII_REDACTED.value if has_pii else AuditEventType.THREAD_LINKED.value,
        payload=audit_payload,
    )

    expected_path = str(receipt_store.root_dir / "normalized" / f"{receipt_store._safe_id(receipt_id)}.json")
    normalized = NormalizedEmail(
        receipt_id=receipt_id,
        message_id=str(envelope.get("message_id", "")),
        raw_sha256=str(record.get("raw_sha256", "")),
        content_hash=content_hash,
        source_channel=str(envelope.get("source_channel", "webhook")),
        thread_key=thread_key,
        thread_resolution_method=thread_method,
        in_reply_to=in_reply_to,
        references=references,
        sender_email_masked=sender_email_masked,
        sender_name_masked=sender_name_masked,
        sender_domain=sender_domain,
        recipient_email=str(envelope.get("recipient_email", "")),
        subject_normalized=subject_normalized,
        subject_redacted=subject_redacted,
        body_redacted=body_redacted,
        body_core_request=body_core_redacted,
        body_ml_normalized=body_ml_normalized,
        quoted_history_redacted=quoted_redacted,
        forwarded_from_masked=forwarded_from_masked,
        forwarded_subject=fwd_subject_redacted,
        forwarded_date=fwd_meta["date"],
        pii_summary=pii_counts,
        has_pii=has_pii,
        has_html=has_html,
        body_format=body_format,
        needs_ocr=needs_ocr,
        tracking_pixels_stripped=tracking_pixels,
        boilerplate_removed_count=boilerplate_removed_count,
        quoted_lines_removed=quoted_lines_removed,
        truncated_body=truncated_body,
        thread_context_strategy=thread_context_strategy,
        extracted_key_facts=key_facts,
        slang_fixes_count=slang_fixes_count,
        emoji_tags=emoji_tags,
        missing_fields=missing_fields,
        needs_clarification=needs_clarification,
        detected_languages=detected_languages,
        is_code_mixed=is_code_mixed,
        multilingual_hints=multilingual_hints,
        is_encrypted=is_encrypted,
        encryption_type=encryption_type,
        requires_manual_decryption=is_encrypted,
        encoding_repaired=encoding_repaired,
        encoding_issues_count=encoding_issues_count,
        quality_flags=tuple(quality_flags),
        char_count=len(body_redacted),
        word_count=len(words),
        attachments=tuple(norm_attachments),
        attachment_context_summary=attachment_context_summary,
        has_attachments=bool(norm_attachments),
        auth_headers=dict(envelope.get("auth_headers") or {}),
        labels=envelope.get("labels"),
        received_at=str(envelope.get("received_at", "")),
        ingested_at=str(record.get("ingested_at", "")),
        normalized_path=expected_path,
        queue_name=queue_name,
        queue_position=queue_position,
        queue_warning=queue_warning,
        audit_event_id=event_id,
        audit_event_hash=event_hash,
        normalize_latency_ms=latency_ms,
        within_latency_budget=latency_ms <= budget,
    )
    _save_normalized(receipt_store, receipt_id, normalized.to_dict())
    return normalized
