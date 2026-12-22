#!/usr/bin/env python3
"""Deterministic synthetic dataset generator for HarborCart email support (stdlib-only).

Generates 360 labelled sample emails with:
- Multi-turn threads (1 to 4 messages) with In-Reply-To / References headers
- 3 sender types (customer, vendor, employee)
- 7 categories (orders, delivery, refunds, payments, account_access, complaints, product_issues)
- 4 priorities (critical, high, medium, low)
- Planted synthetic PII (emails, phones, test card numbers, addresses, test SSNs)
- Attachment metadata + safe text previews (plus flagged suspicious/oversized cases)
- 48 ambiguous / multi-intent emails expected to trigger human review
- 12 exact duplicate emails for Redis deduplication testing
- Thread-grouped 80/20 train/test splits (no thread leakage)

Run:
    python api/scripts/generate_dataset.py
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import random
import re
import sys
from typing import Any

# Allow importing pure-Python helpers from api/app
REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.enums import (  # noqa: E402
    CRITICAL_ESCALATION_QUEUE,
    DEFAULT_ROUTING_TABLE,
    DISALLOWED_ATTACHMENT_EXTENSIONS,
    EMPLOYEE_QUEUE_OVERRIDE,
    VENDOR_QUEUE_OVERRIDE,
)
from app.queue import compute_content_hash  # noqa: E402

SEED = 42
TOTAL_BASE_EMAILS = 300
TOTAL_AMBIGUOUS_EMAILS = 48
TOTAL_DUPLICATE_EMAILS = 12
TARGET_TOTAL = TOTAL_BASE_EMAILS + TOTAL_AMBIGUOUS_EMAILS + TOTAL_DUPLICATE_EMAILS  # 360
MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024

RECIPIENT_EMAIL = "support@harborcart.example"

CUSTOMER_NAMES = [
    ("Ava", "Brooks"), ("Liam", "Patel"), ("Maya", "Nguyen"), ("Noah", "Rivera"),
    ("Chloe", "Kim"), ("Ethan", "Gomez"), ("Sofia", "Bennett"), ("Lucas", "Carter"),
    ("Priya", "Nair"), ("Owen", "Foster"), ("Zoe", "Hughes"), ("Mateo", "Cruz"),
    ("Hannah", "Scott"), ("Daniel", "Okafor"), ("Grace", "Tan"), ("Jack", "Moreno"),
    ("Amara", "Singh"), ("Caleb", "Reed"), ("Ella", "Price"), ("Arjun", "Mehta"),
]
CUSTOMER_DOMAINS = ["mail.example", "inbox.example", "home.example", "web.example"]

VENDOR_CONTACTS = [
    ("Marcus Bell", "m.bell@northstar-logistics.example", "NorthStar Logistics"),
    ("Elena Ruiz", "billing@apex-apparel.example", "Apex Apparel Supply"),
    ("Kenji Sato", "ops@pacific-packaging.example", "Pacific Packaging Co"),
    ("Rachel Lim", "claims@swiftfreight.example", "SwiftFreight Carriers"),
    ("Victor Hale", "accounts@brightline-tech.example", "BrightLine Electronics"),
    ("Nadia Osei", "quality@cedarhome.example", "CedarHome Goods"),
]

EMPLOYEE_CONTACTS = [
    ("Jordan Ellis", "j.ellis@harborcart.example", "Warehouse Shift Lead"),
    ("Taylor Morgan", "t.morgan@harborcart.example", "Billing Specialist"),
    ("Samira Shah", "s.shah@harborcart.example", "QA Engineer"),
    ("Devon Park", "d.park@harborcart.example", "Trust & Safety Analyst"),
    ("Casey Ortiz", "c.ortiz@harborcart.example", "CX Team Lead"),
]

PRODUCTS = [
    "Ceramic Pour-Over Kettle", "Merino Wool Throw Blanket", "Noise-Canceling Earbuds",
    "Stainless Insulated Bottle", "Smart Desk Lamp", "Leather Commuter Backpack",
    "Cast Iron Skillet 12-inch", "Organic Cotton Sheet Set", "Portable Espresso Maker",
    "Bluetooth Kitchen Scale", "Air Purifier Filter Pack", "Bamboo Standing Desk Riser",
]

CARRIERS = ["SwiftFreight", "NorthStar Express", "HarborParcel", "MetroCourier"]

TEST_CARDS = [
    "4111-1111-1111-1111",
    "4242-4242-4242-4242",
    "5500-0000-0000-0004",
    "3782-822463-10005",
]

FAKE_STREETS = [
    "742 Maple Ave, Portland, OR 97205",
    "1180 Harbor Blvd, Seattle, WA 98101",
    "295 Cedar St, Austin, TX 78701",
    "410 Oakwood Dr, Denver, CO 80202",
    "88 Pinecrest Rd, Boston, MA 02110",
    "531 Lakeview Way, Chicago, IL 60601",
]

TEST_SSNS = ["000-12-3456", "900-44-7821", "999-01-4321"]

ORDER_MODS = [
    "switch the color to charcoal",
    "change the size from medium to large",
    "update the shipping speed to express",
    "remove one extra unit from the cart",
    "add a gift note before dispatch",
]

DELIVERY_ISSUES = [
    "tracking has been stuck in transit for five days",
    "carrier marked it delivered but nothing is at my porch",
    "estimated delivery window slipped twice this week",
    "parcel was left in the rain at the side gate",
    "tracking link shows an address exception at the hub",
]

DEFECT_DETAILS = [
    "the lid hinge cracked right out of the box",
    "it powers on for two seconds and shuts off immediately",
    "there is a deep scratch across the front finish",
    "the power adapter smells burnt and gets extremely hot",
    "two mounting screws and the manual are missing",
    "the seam tore open on the very first use",
]

REFUND_REASONS = [
    "returned item was scanned at the warehouse 10 days ago",
    "still waiting for the refund after cancelling the pre-order",
    "only received a partial refund instead of the full total",
    "promised store credit has not posted to my balance",
]

PAYMENT_ISSUES = [
    "my card was charged twice for the same checkout",
    "promo code SAVE20 failed to apply before capture",
    "seeing an unrecognized pending charge on my statement",
    "invoice PDF is missing the tax breakdown for reimbursement",
    "payment declined repeatedly even though funds are available",
]

ACCESS_ISSUES = [
    "password reset emails are never arriving in my inbox",
    "my account was locked after two-factor verification failed",
    "received an unexpected login alert from another country",
    "cannot update my email address because the old phone is lost",
    "getting an access denied error on the order history page",
]

COMPLAINT_ISSUES = [
    "support chat closed on me twice without answering my question",
    "this is my third email and nobody has followed up yet",
    "the delivery driver was rude and threw the parcel at the door",
    "your return policy wording is misleading compared to checkout",
    "loyal customer for three years and deeply disappointed this month",
]

URGENT_OPENERS = [
    "Please treat this as urgent.",
    "I need someone on this right away.",
    "Escalating because previous replies did not fix this.",
    "This is time-sensitive before tomorrow's cutoff.",
]

POLITE_CLOSERS = [
    "Thanks for looking into this.",
    "Appreciate your help.",
    "Best regards,",
    "Please let me know the next steps.",
    "Thank you,",
]

FOLLOWUP_CUSTOMER_REPLIES = [
    "Hi again — just checking if there is any update on {ref}. {extra}",
    "Following up on my earlier note regarding {ref}. {extra}",
    "Thanks for the reply. Adding more detail for {ref}: {extra}",
]

FOLLOWUP_VENDOR_REPLIES = [
    "Updated status on {ref}: our hub logged the exception and we are awaiting confirmation. {extra}",
    "Reattaching our revised log for {ref}. Please confirm receipt by end of day. {extra}",
]

FOLLOWUP_EMPLOYEE_REPLIES = [
    "Internal update on {ref}: I checked the warehouse ledger and flagged the discrepancy. {extra}",
    "Adding context for {ref} before shift handoff so the next owner has full notes. {extra}",
]

CATEGORIES = [
    "orders",
    "delivery",
    "refunds",
    "payments",
    "account_access",
    "complaints",
    "product_issues",
]

CATEGORY_TEMPLATES: dict[str, dict[str, list[str]]] = {
    "orders": {
        "customer": [
            "Could you help with order {order_id} for the {product}? I need to {mod}.",
            "I placed order {order_id} ({product}) an hour ago and never received the confirmation email. Can you confirm it went through?",
            "Please cancel order {order_id} before it ships. I accidentally ordered the wrong {product} bundle.",
            "Looking to reorder the {product} from order {order_id} — is bulk pricing available for 6 units?",
        ],
        "vendor": [
            "Purchase order {po_id} for 120 units of {product} is confirmed for dispatch next Tuesday. Let us know if the allocation changes.",
            "Notice regarding PO {po_id}: we can fulfill 90 of 120 units of {product} today and backorder the rest.",
            "Urgent PO hold on {po_id} — carrier cutoff is in 3 hours and we still need label approval for {product}.",
        ],
        "employee": [
            "Order queue alert: {order_id} ({product}) is stuck in 'awaiting fulfillment' after ERP sync retry failed.",
            "Can CX verify shipping preference on {order_id} before the afternoon pick wave closes?",
            "Flagging VIP order {order_id} — customer requested express upgrade and warehouse needs approval.",
        ],
    },
    "delivery": {
        "customer": [
            "Where is my package for order {order_id}? {delivery_issue}. Carrier is {carrier}.",
            "My {product} from order {order_id} was supposed to arrive yesterday. {delivery_issue}.",
            "Can you reroute order {order_id} via {carrier}? {delivery_issue}.",
            "Quick note: tracking for {order_id} finally updated, just checking if signature is required on arrival.",
        ],
        "vendor": [
            "Carrier manifest update: {carrier} delayed pallet #44 containing {product} orders due to weather at the hub.",
            "Critical SLA notice from {carrier}: route outage affecting all overnight deliveries for 24 hours.",
            "Proof of delivery packet attached for PO {po_id} delivered to Dock B this morning.",
        ],
        "employee": [
            "Dock report: 14 outbound parcels for {carrier} missed the 5 PM scan and need proactive customer ETA notes.",
            "Lost-in-transit investigation opened for {order_id} — warehouse confirms box left on pallet #19.",
        ],
    },
    "refunds": {
        "customer": [
            "I am requesting a refund of ${amount} for order {order_id} ({product}). Reason: {refund_reason}.",
            "When will my refund for order {order_id} appear? {refund_reason}. Total was ${amount}.",
            "I returned the {product} last week and still see no refund of ${amount}. Please escalate if needed.",
            "Could I switch my ${amount} refund for order {order_id} to store credit instead?",
        ],
        "vendor": [
            "Credit memo issued for RMA {po_id} totaling ${amount} on damaged {product} batch.",
            "Please confirm bank remittance reference for the ${amount} vendor return credit on PO {po_id}.",
        ],
        "employee": [
            "Refund approval needed: order {order_id} total is ${amount}, which exceeds the automated agent limit.",
            "Double-check RMA ledger for {order_id}: warehouse scanned receipt, finance has not released the ${amount} payout.",
        ],
    },
    "payments": {
        "customer": [
            "Payment issue on order {order_id} (${amount}): {payment_issue}.",
            "I am about to file a bank chargeback on order {order_id} (${amount}) because {payment_issue}.",
            "Can you resend a paid invoice receipt for order {order_id} (${amount}) for my company expense report?",
            "Checking why checkout declined my card twice for the {product} (${amount}).",
        ],
        "vendor": [
            "Invoice #{po_id} for ${amount} is now 15 days past due. Please confirm payment release date.",
            "Updated ACH banking verification notice for PO {po_id} — confirm before running Friday's batch of ${amount}.",
        ],
        "employee": [
            "Fraud alert: chargeback dispute received for {order_id} (${amount}), evidence deadline is 48 hours.",
            "Payment gateway webhook returned HTTP 502 for 8 checkout captures totaling ${amount}. Investigating reconciliation.",
        ],
    },
    "account_access": {
        "customer": [
            "Help! I cannot sign in to my HarborCart account: {access_issue}.",
            "Security concern — {access_issue}. I think someone else may have logged into my account.",
            "Need help resetting MFA on my profile before placing order {order_id}: {access_issue}.",
            "How do I update my saved communication preferences? Also, {access_issue}.",
        ],
        "vendor": [
            "Our operations lead lost access to the vendor portal ahead of PO {po_id} upload. Please re-invite our account.",
            "SSO login error on supplier portal for {po_id} — seeing SAML token expired message.",
        ],
        "employee": [
            "Possible account takeover detected on customer profile linked to {order_id}; recommend immediate lock and manual review.",
            "Internal request: reset VPN/admin portal token for new support specialist starting Monday.",
        ],
    },
    "complaints": {
        "customer": [
            "I am filing a formal complaint about order {order_id}: {complaint_issue}.",
            "Completely unacceptable experience with my {product} purchase. {complaint_issue}. I am considering a BBB report.",
            "Honestly frustrated with how this was handled: {complaint_issue}. Please have a manager review.",
            "Just sharing honest feedback after order {order_id}: {complaint_issue}.",
        ],
        "vendor": [
            "Escalating repeat communication gaps on PO {po_id}: our warehouse waited 4 hours with no dock appointment confirmation.",
            "Formal SLA complaint regarding late penalty deduction on PO {po_id}. Requesting management call.",
        ],
        "employee": [
            "Social escalation watch: customer thread on {order_id} was flagged after repeated unanswered replies.",
            "QA summary: complaint volume spiked on {carrier} late evening drops; recommend escalation review.",
        ],
    },
    "product_issues": {
        "customer": [
            "My {product} from order {order_id} arrived defective: {defect}.",
            "SAFETY HAZARD on {product} (order {order_id}): {defect}. Stopped using it immediately.",
            "Question about the {product}: {defect}. Is this covered under warranty?",
            "Small cosmetic issue with {product} from order {order_id}: {defect}. Happy with a replacement part.",
        ],
        "vendor": [
            "Quality bulletin for {product} lot #B-204: {defect}. Please quarantine remaining stock for inspection.",
            "Replacement spare parts for {product} (PO {po_id}) passed lab inspection and ship Friday.",
        ],
        "employee": [
            "QA alert: 6 customer defect reports logged this week on {product} — common symptom: {defect}.",
            "Potential recall evaluation requested for {product} after customer reported overheating adapter.",
        ],
    },
}

AMBIGUOUS_SCENARIOS = [
    ("customer", "delivery", "refunds", "high",
     "My order {order_id} for the {product} finally showed up damaged and late — should I refuse delivery, ask for a refund of ${amount}, or wait for a replacement?"),
    ("customer", "payments", "orders", "medium",
     "Not sure if my order {order_id} went through because my card shows pending ${amount} but no order confirmation arrived."),
    ("customer", "complaints", "product_issues", "high",
     "Everything about this {product} purchase ({order_id}) has been awful — defective item and terrible follow-up. Fix it or cancel everything."),
    ("customer", "orders", "account_access", "medium",
     "I locked myself out of the account while trying to change the shipping address on order {order_id}. Need help with both."),
    ("customer", "refunds", "payments", "high",
     "You refunded ${amount} partially, charged a different amount on the card, and the order {order_id} statement does not match."),
    ("customer", "product_issues", "delivery", "medium",
     "The outer box looked fine when {carrier} dropped it off, though the {product} inside won't turn on and parts look shifted."),
    ("customer", "orders", "complaints", "low",
     "Quick note about my recent order {order_id} — things were mostly fine, just confused about the packaging and follow-up emails."),
    ("vendor", "payments", "orders", "high",
     "Holding PO {po_id} shipment of {product} until finance clears both the prior ${amount} invoice and the revised unit count."),
    ("vendor", "product_issues", "delivery", "high",
     "Three pallets of {product} arrived at the cross-dock with crushed corners — unclear if carrier damaged them or factory pack failed."),
    ("employee", "account_access", "payments", "critical",
     "Flagging unusual activity on {order_id}: login from a new IP followed immediately by a high-value checkout attempt of ${amount}."),
    ("customer", "complaints", "refunds", "medium",
     "Issue with my recent order {order_id}. Very disappointed and hoping someone can just make this right today."),
    ("employee", "orders", "product_issues", "medium",
     "FYI on {order_id} — customer asked about swapping {product} before dispatch due to a minor wobble noted in reviews."),
]

CLEAN_ATTACHMENTS = [
    ("invoice_{num}.pdf", "application/pdf", 184_200, "Invoice summary for order {ref}. Subtotal ${amount}, status: recorded."),
    ("damaged_item_{num}.jpg", "image/jpeg", 942_500, "Photo attachment showing exterior scuffing on product packaging."),
    ("shipping_manifest_{num}.csv", "text/csv", 68_400, "CSV rows: tracking_id, hub, scan_time, status (12 shipment lines)."),
    ("return_receipt_{num}.png", "image/png", 512_800, "Drop-off counter receipt showing return barcode scan timestamp."),
    ("carrier_log_{num}.txt", "text/plain", 14_900, "Carrier scan log confirming exception at regional sort facility."),
    ("purchase_order_{num}.pdf", "application/pdf", 229_100, "Purchase order line items and confirmed warehouse dock window."),
]

SUSPICIOUS_ATTACHMENTS = [
    ("invoice_update_{num}.zip", "application/zip", 420_000, "flagged_extension",
     "Archive blocked from auto-preview; requires manual security review."),
    ("tracking_viewer_{num}.exe", "application/x-msdownload", 1_120_000, "flagged_extension",
     "Executable extension disallowed by attachment safety policy."),
    ("statement_script_{num}.js", "application/javascript", 19_500, "flagged_extension",
     "Script attachment quarantined from automated pipeline."),
    ("highres_video_evidence_{num}.mp4", "video/mp4", 14_800_000, "oversized",
     "Attachment exceeds 10 MB inline processing threshold."),
]


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _pick_sender(rng: random.Random, sender_type: str) -> tuple[str, str, str]:
    if sender_type == "customer":
        first, last = rng.choice(CUSTOMER_NAMES)
        domain = rng.choice(CUSTOMER_DOMAINS)
        name = f"{first} {last}"
        email = f"{first.lower()}.{last.lower()}{rng.randint(1, 99)}@{domain}"
        return name, email, domain
    if sender_type == "vendor":
        name, email, _org = rng.choice(VENDOR_CONTACTS)
        return name, email, email.split("@")[1]
    name, email, _role = rng.choice(EMPLOYEE_CONTACTS)
    return name, email, email.split("@")[1]


def _infer_priority(rng: random.Random, category: str, body_lower: str) -> str:
    critical_terms = ("chargeback", "safety hazard", "recall", "overheating", "unauthorized", "account takeover", "critical sla", "bbb report", "security concern", "someone else may have logged")
    if any(term in body_lower for term in critical_terms):
        return "critical"
    high_terms = ("urgent", "charged twice", "exceeds the automated", "lost-in-transit", "delayed pallet", "past due", "deadline", "formal complaint", "unacceptable", "stuck in transit", "cracked", "shuts off", "defective", "locked")
    if any(term in body_lower for term in high_terms):
        return "high"
    if category in {"orders", "delivery", "payments"} and any(t in body_lower for t in ("quick note", "reorder", "confirmation", "resend", "communication preferences", "spare parts")):
        return "low"
    return rng.choices(["medium", "low", "high"], weights=[0.55, 0.28, 0.17], k=1)[0]


def _route_for(sender_type: str, category: str, priority: str) -> tuple[str, str]:
    if priority == "critical":
        return CRITICAL_ESCALATION_QUEUE, f"escalate_{category}"
    base = DEFAULT_ROUTING_TABLE[category]
    if sender_type == "vendor":
        return VENDOR_QUEUE_OVERRIDE, f"vendor_{base['action']}"
    if sender_type == "employee":
        return EMPLOYEE_QUEUE_OVERRIDE, f"internal_{base['action']}"
    return base["queue"], base["action"]


def _inject_synthetic_pii(
    rng: random.Random,
    body: str,
    sender_email: str,
    category: str,
) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}
    snippets: list[str] = []

    if rng.random() < 0.42:
        phone = f"555-01{rng.randint(10, 99)}"
        snippets.append(f"You can reach me at {phone} if needed.")
        counts["phone"] = counts.get("phone", 0) + 1

    if rng.random() < 0.30:
        alt_email = sender_email if rng.random() < 0.5 else f"alt.{rng.randint(10, 99)}@contact.example"
        snippets.append(f"Please CC {alt_email} on updates.")
        counts["email"] = counts.get("email", 0) + 1

    if category in {"payments", "refunds"} and rng.random() < 0.40:
        card = rng.choice(TEST_CARDS)
        snippets.append(f"The test card used ends/reads {card}.")
        counts["card"] = counts.get("card", 0) + 1

    if category in {"orders", "delivery", "product_issues"} and rng.random() < 0.28:
        addr = rng.choice(FAKE_STREETS)
        snippets.append(f"Shipping address on file: {addr}.")
        counts["address"] = counts.get("address", 0) + 1

    if category == "account_access" and rng.random() < 0.14:
        ssn = rng.choice(TEST_SSNS)
        snippets.append(f"Verification reference (fake test ID): {ssn}.")
        counts["ssn"] = counts.get("ssn", 0) + 1

    if snippets:
        body = f"{body} {' '.join(snippets)}"
    return body, counts


def _make_attachment(
    rng: random.Random,
    ref: str,
    amount: int,
    *,
    force_suspicious: bool = False,
) -> tuple[dict[str, Any], bool]:
    num = rng.randint(1000, 9999)
    if force_suspicious:
        tpl_name, mime, size, expected_status, note = rng.choice(SUSPICIOUS_ATTACHMENTS)
        filename = tpl_name.format(num=num)
        return (
            {
                "filename": filename,
                "mime_type": mime,
                "size_bytes": size,
                "sha256": _sha256_text(f"{filename}:{ref}:{size}"),
                "extracted_preview": note,
                "expected_scan_status": expected_status,
            },
            True,
        )

    tpl_name, mime, size, preview_tpl = rng.choice(CLEAN_ATTACHMENTS)
    filename = tpl_name.format(num=num)
    return (
        {
            "filename": filename,
            "mime_type": mime,
            "size_bytes": size + rng.randint(-5000, 25000),
            "sha256": _sha256_text(f"{filename}:{ref}:{amount}"),
            "extracted_preview": preview_tpl.format(ref=ref, amount=amount),
            "expected_scan_status": "clean",
        },
        False,
    )


def _format_subject(category: str, ref: str, priority: str, is_reply: bool = False) -> str:
    label_map = {
        "orders": "Order update",
        "delivery": "Delivery status",
        "refunds": "Refund request",
        "payments": "Payment inquiry",
        "account_access": "Account access help",
        "complaints": "Customer complaint",
        "product_issues": "Product issue",
    }
    prefix = "URGENT: " if priority == "critical" else ("Re: " if is_reply else "")
    if is_reply and priority == "critical":
        prefix = "Re: URGENT: "
    return f"{prefix}{label_map[category]} - {ref}"


def _build_body(rng: random.Random, sender_type: str, category: str, ctx: dict[str, Any]) -> str:
    template = rng.choice(CATEGORY_TEMPLATES[category][sender_type])
    body = template.format(**ctx)
    if rng.random() < 0.25:
        body = f"{rng.choice(URGENT_OPENERS)} {body}"
    body = f"{body} {rng.choice(POLITE_CLOSERS)}"
    return body


def generate_dataset(seed: int = SEED) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rng = random.Random(seed)
    base_time = datetime(2026, 11, 1, 8, 30, tzinfo=timezone.utc)

    emails: list[dict[str, Any]] = []
    suspicious_attachment_budget = 8
    msg_counter = 1
    thread_counter = 1

    def next_msg_id() -> str:
        nonlocal msg_counter
        mid = f"<hc-{msg_counter:05d}@harborcart.example>"
        msg_counter += 1
        return mid

    # 1. Generate 300 base emails grouped across 1–4 message threads.
    category_cycle = []
    while len(category_cycle) < TOTAL_BASE_EMAILS:
        block = CATEGORIES[:]
        rng.shuffle(block)
        category_cycle.extend(block)
    category_cycle = category_cycle[:TOTAL_BASE_EMAILS]

    idx = 0
    while idx < TOTAL_BASE_EMAILS:
        remaining = TOTAL_BASE_EMAILS - idx
        thread_len = rng.choices([1, 2, 3, 4], weights=[0.38, 0.36, 0.18, 0.08], k=1)[0]
        thread_len = min(thread_len, remaining)

        thread_key = f"thr-{thread_counter:04d}"
        thread_counter += 1

        sender_type = rng.choices(
            ["customer", "vendor", "employee"], weights=[0.68, 0.18, 0.14], k=1
        )[0]
        category = category_cycle[idx]
        sender_name, sender_email, _domain = _pick_sender(rng, sender_type)
        order_id = f"HC-{rng.randint(100000, 999999)}"
        po_id = f"PO-{rng.randint(4000, 9999)}"
        ref = po_id if sender_type == "vendor" else order_id
        amount = rng.choice([24, 38, 59, 84, 129, 175, 249, 412, 680, 1250])
        ctx = {
            "order_id": order_id,
            "po_id": po_id,
            "product": rng.choice(PRODUCTS),
            "carrier": rng.choice(CARRIERS),
            "mod": rng.choice(ORDER_MODS),
            "delivery_issue": rng.choice(DELIVERY_ISSUES),
            "defect": rng.choice(DEFECT_DETAILS),
            "refund_reason": rng.choice(REFUND_REASONS),
            "payment_issue": rng.choice(PAYMENT_ISSUES),
            "access_issue": rng.choice(ACCESS_ISSUES),
            "complaint_issue": rng.choice(COMPLAINT_ISSUES),
            "amount": amount,
        }

        thread_start = base_time + timedelta(
            days=rng.randint(0, 48),
            hours=rng.randint(0, 14),
            minutes=rng.randint(0, 59),
        )
        references: list[str] = []
        root_priority = "medium"
        prev_msg_time = thread_start

        for turn in range(thread_len):
            mid = next_msg_id()
            in_reply_to = references[-1] if references else None
            msg_time = (
                thread_start
                if turn == 0
                else prev_msg_time + timedelta(hours=rng.randint(2, 18), minutes=rng.randint(5, 45))
            )
            prev_msg_time = msg_time

            if turn == 0:
                body = _build_body(rng, sender_type, category, ctx)
                priority = _infer_priority(rng, category, body.lower())
                root_priority = priority
                subject = _format_subject(category, ref, priority, is_reply=False)
            else:
                extra = rng.choice(
                    [
                        f"Order reference is {ref} for the {ctx['product']}.",
                        f"Please confirm the ${amount} figure before closing this.",
                        "Still awaiting confirmation on the next step.",
                        "Adding a quick attachment with details.",
                    ]
                )
                pool = (
                    FOLLOWUP_VENDOR_REPLIES
                    if sender_type == "vendor"
                    else FOLLOWUP_EMPLOYEE_REPLIES
                    if sender_type == "employee"
                    else FOLLOWUP_CUSTOMER_REPLIES
                )
                body = rng.choice(pool).format(ref=ref, extra=extra)
                # Replies sometimes escalate priority if still unresolved.
                priority = (
                    "high"
                    if root_priority == "medium" and turn >= 2 and rng.random() < 0.45
                    else root_priority
                )
                subject = _format_subject(category, ref, priority, is_reply=True)

            body, pii_counts = _inject_synthetic_pii(rng, body, sender_email, category)

            attachments: list[dict[str, Any]] = []
            has_flagged_att = False
            if rng.random() < 0.30:
                force_suspicious = suspicious_attachment_budget > 0 and rng.random() < 0.14
                if force_suspicious:
                    suspicious_attachment_budget -= 1
                att, has_flagged_att = _make_attachment(
                    rng, ref, amount, force_suspicious=force_suspicious
                )
                attachments.append(att)

            queue, action = _route_for(sender_type, category, priority)
            escalation = priority == "critical" or (category == "refunds" and amount >= 500)
            human_review = escalation or has_flagged_att

            content_hash = compute_content_hash(
                sender_email=sender_email, subject=subject, body=body
            )
            emails.append(
                {
                    "message_id": mid,
                    "thread_key": thread_key,
                    "in_reply_to": in_reply_to,
                    "references": references[:],
                    "sender_email": sender_email,
                    "sender_name": sender_name,
                    "recipient_email": RECIPIENT_EMAIL,
                    "subject": subject,
                    "body": body,
                    "received_at": msg_time.isoformat(),
                    "content_hash": content_hash,
                    "attachments": attachments,
                    "labels": {
                        "sender_type": sender_type,
                        "category": category,
                        "priority": priority,
                        "recommended_action": action,
                        "recommended_queue": queue,
                        "escalation_needed": escalation,
                        "expected_human_review": human_review,
                        "is_ambiguous": False,
                        "is_synthetic_duplicate": False,
                        "duplicate_of_message_id": None,
                        "expected_pii_entities": pii_counts,
                    },
                }
            )
            references.append(mid)
            idx += 1

    # 2. Generate 48 ambiguous / multi-intent emails designed to trigger human review.
    for i in range(TOTAL_AMBIGUOUS_EMAILS):
        sender_type, primary_cat, secondary_cat, priority, tpl = AMBIGUOUS_SCENARIOS[
            i % len(AMBIGUOUS_SCENARIOS)
        ]
        thread_key = f"thr-{thread_counter:04d}"
        thread_counter += 1
        mid = next_msg_id()
        sender_name, sender_email, _domain = _pick_sender(rng, sender_type)
        order_id = f"HC-{rng.randint(100000, 999999)}"
        po_id = f"PO-{rng.randint(4000, 9999)}"
        ref = po_id if sender_type == "vendor" else order_id
        amount = rng.choice([89, 145, 299, 540, 890])
        body = tpl.format(
            order_id=order_id,
            po_id=po_id,
            product=rng.choice(PRODUCTS),
            carrier=rng.choice(CARRIERS),
            amount=amount,
        )
        body, pii_counts = _inject_synthetic_pii(rng, body, sender_email, primary_cat)
        subject = f"Question regarding {ref} ({primary_cat.replace('_', ' ')} / {secondary_cat.replace('_', ' ')})"
        msg_time = base_time + timedelta(
            days=rng.randint(0, 48), hours=rng.randint(0, 14), minutes=rng.randint(0, 59)
        )

        attachments = []
        if suspicious_attachment_budget > 0 and i < suspicious_attachment_budget:
            att, _ = _make_attachment(rng, ref, amount, force_suspicious=True)
            attachments.append(att)
        elif rng.random() < 0.25:
            att, _ = _make_attachment(rng, ref, amount, force_suspicious=False)
            attachments.append(att)

        queue, action = _route_for(sender_type, primary_cat, priority)
        content_hash = compute_content_hash(
            sender_email=sender_email, subject=subject, body=body
        )
        emails.append(
            {
                "message_id": mid,
                "thread_key": thread_key,
                "in_reply_to": None,
                "references": [],
                "sender_email": sender_email,
                "sender_name": sender_name,
                "recipient_email": RECIPIENT_EMAIL,
                "subject": subject,
                "body": body,
                "received_at": msg_time.isoformat(),
                "content_hash": content_hash,
                "attachments": attachments,
                "labels": {
                    "sender_type": sender_type,
                    "category": primary_cat,
                    "priority": priority,
                    "recommended_action": action,
                    "recommended_queue": queue,
                    "escalation_needed": priority == "critical",
                    "expected_human_review": True,
                    "is_ambiguous": True,
                    "is_synthetic_duplicate": False,
                    "duplicate_of_message_id": None,
                    "expected_pii_entities": pii_counts,
                },
            }
        )

    # 3. Generate 12 exact duplicate emails (same sender/subject/body content_hash) for Redis dedup testing.
    dup_candidates = rng.sample(emails[:TOTAL_BASE_EMAILS], TOTAL_DUPLICATE_EMAILS)
    for orig in dup_candidates:
        mid = next_msg_id()
        orig_time = datetime.fromisoformat(orig["received_at"])
        dup_time = orig_time + timedelta(minutes=rng.randint(2, 45))
        dup_labels = dict(orig["labels"])
        dup_labels["is_synthetic_duplicate"] = True
        dup_labels["duplicate_of_message_id"] = orig["message_id"]
        dup_labels["expected_pii_entities"] = dict(orig["labels"]["expected_pii_entities"])

        emails.append(
            {
                "message_id": mid,
                "thread_key": orig["thread_key"],
                "in_reply_to": orig["in_reply_to"],
                "references": list(orig["references"]),
                "sender_email": orig["sender_email"],
                "sender_name": orig["sender_name"],
                "recipient_email": orig["recipient_email"],
                "subject": orig["subject"],
                "body": orig["body"],
                "received_at": dup_time.isoformat(),
                "content_hash": orig["content_hash"],
                "attachments": [dict(a) for a in orig["attachments"]],
                "labels": dup_labels,
            }
        )

    # Chronological order makes realistic replay/seeding trivial.
    emails.sort(key=lambda e: e["received_at"])

    # Compute summary stats.
    sender_counts = Counter(e["labels"]["sender_type"] for e in emails)
    category_counts = Counter(e["labels"]["category"] for e in emails)
    priority_counts = Counter(e["labels"]["priority"] for e in emails)
    thread_sizes = Counter(e["thread_key"] for e in emails if not e["labels"]["is_synthetic_duplicate"])
    pii_type_counts: Counter[str] = Counter()
    emails_with_pii = 0
    emails_with_attachments = 0
    flagged_attachments = 0
    for e in emails:
        ent = e["labels"]["expected_pii_entities"]
        if ent:
            emails_with_pii += 1
            pii_type_counts.update(ent)
        if e["attachments"]:
            emails_with_attachments += 1
            for a in e["attachments"]:
                ext = Path(a["filename"]).suffix.lower()
                if ext in DISALLOWED_ATTACHMENT_EXTENSIONS or a["size_bytes"] > MAX_ATTACHMENT_BYTES:
                    flagged_attachments += 1

    summary = {
        "seed": seed,
        "total_emails": len(emails),
        "unique_threads": len(thread_sizes),
        "multi_message_threads": sum(1 for c in thread_sizes.values() if c >= 2),
        "max_thread_length": max(thread_sizes.values()),
        "sender_type_counts": dict(sorted(sender_counts.items())),
        "category_counts": dict(sorted(category_counts.items())),
        "priority_counts": dict(sorted(priority_counts.items())),
        "ambiguous_emails": sum(1 for e in emails if e["labels"]["is_ambiguous"]),
        "duplicate_emails": sum(1 for e in emails if e["labels"]["is_synthetic_duplicate"]),
        "expected_human_review_emails": sum(
            1 for e in emails if e["labels"]["expected_human_review"]
        ),
        "emails_with_pii": emails_with_pii,
        "pii_entity_counts": dict(sorted(pii_type_counts.items())),
        "emails_with_attachments": emails_with_attachments,
        "flagged_attachments": flagged_attachments,
    }
    return emails, summary


def split_by_thread(
    emails: list[dict[str, Any]],
    *,
    test_ratio: float = 0.2,
    seed: int = SEED,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Thread-grouped 80/20 split excluding synthetic duplicates so evaluation has zero leakage."""
    rng = random.Random(seed)
    unique_emails = [e for e in emails if not e["labels"]["is_synthetic_duplicate"]]
    thread_keys = sorted({e["thread_key"] for e in unique_emails})
    rng.shuffle(thread_keys)
    cutoff = int(len(thread_keys) * (1 - test_ratio))
    train_threads = set(thread_keys[:cutoff])

    train = [e for e in unique_emails if e["thread_key"] in train_threads]
    test = [e for e in unique_emails if e["thread_key"] not in train_threads]
    return train, test


def main() -> None:
    out_dir = REPO_ROOT / "data"
    out_dir.mkdir(parents=True, exist_ok=True)

    emails, summary = generate_dataset(seed=SEED)
    train, test = split_by_thread(emails, test_ratio=0.2, seed=SEED)
    summary["train_split_count"] = len(train)
    summary["test_split_count"] = len(test)

    (out_dir / "sample_emails.json").write_text(
        json.dumps(emails, indent=2), encoding="utf-8"
    )
    (out_dir / "train_emails.json").write_text(
        json.dumps(train, indent=2), encoding="utf-8"
    )
    (out_dir / "test_emails.json").write_text(
        json.dumps(test, indent=2), encoding="utf-8"
    )
    (out_dir / "dataset_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
