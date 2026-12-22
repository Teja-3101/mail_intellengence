"""Canonical domain enums and routing defaults shared across API, DB, and dataset."""

from enum import StrEnum


class SenderType(StrEnum):
    CUSTOMER = "customer"
    EMPLOYEE = "employee"
    VENDOR = "vendor"


class EmailCategory(StrEnum):
    ORDERS = "orders"
    DELIVERY = "delivery"
    REFUNDS = "refunds"
    PAYMENTS = "payments"
    ACCOUNT_ACCESS = "account_access"
    COMPLAINTS = "complaints"
    PRODUCT_ISSUES = "product_issues"


class PriorityLevel(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ThreadStatus(StrEnum):
    OPEN = "open"
    AWAITING_REVIEW = "awaiting_review"
    RESOLVED = "resolved"
    CLOSED = "closed"


class EmailStatus(StrEnum):
    QUEUED = "queued"
    PROCESSING = "processing"
    AUTO_ROUTED = "auto_routed"
    PENDING_REVIEW = "pending_review"
    REVIEWED = "reviewed"
    RESOLVED = "resolved"
    DUPLICATE = "duplicate"
    FAILED = "failed"


class AttachmentScanStatus(StrEnum):
    CLEAN = "clean"
    FLAGGED_EXTENSION = "flagged_extension"
    OVERSIZED = "oversized"
    QUARANTINED = "quarantined"


class WorkflowStatus(StrEnum):
    PENDING_REVIEW = "pending_review"
    EXECUTED = "executed"
    CANCELLED = "cancelled"
    FAILED = "failed"


class ExecutionMode(StrEnum):
    AUTO = "auto"
    HUMAN_APPROVED = "human_approved"
    HUMAN_OVERRIDDEN = "human_overridden"


class ReviewDecisionType(StrEnum):
    APPROVED = "approved"
    OVERRIDDEN = "overridden"
    ESCALATED = "escalated"
    DISMISSED = "dismissed"


class ActorType(StrEnum):
    SYSTEM = "system"
    MODEL = "model"
    WORKER = "worker"
    HUMAN = "human"


class AuditEventType(StrEnum):
    EMAIL_INGESTED = "email.ingested"
    EMAIL_DEDUPLICATED = "email.deduplicated"
    PII_REDACTED = "pii.redacted"
    THREAD_LINKED = "thread.linked"
    ATTACHMENT_SCANNED = "attachment.scanned"
    PREDICTION_CREATED = "prediction.created"
    WORKFLOW_HELD_FOR_REVIEW = "workflow.held_for_review"
    WORKFLOW_EXECUTED = "workflow.executed"
    WORKFLOW_CANCELLED = "workflow.cancelled"
    REVIEW_APPROVED = "review.approved"
    REVIEW_OVERRIDDEN = "review.overridden"
    REVIEW_ESCALATED = "review.escalated"
    REVIEW_DISMISSED = "review.dismissed"


DEFAULT_ROUTING_TABLE: dict[str, dict[str, str]] = {
    EmailCategory.ORDERS.value: {
        "queue": "order_ops",
        "action": "route_to_order_ops",
    },
    EmailCategory.DELIVERY.value: {
        "queue": "logistics_support",
        "action": "open_carrier_trace",
    },
    EmailCategory.REFUNDS.value: {
        "queue": "billing_refunds",
        "action": "queue_refund_check",
    },
    EmailCategory.PAYMENTS.value: {
        "queue": "payments_desk",
        "action": "route_to_payments_desk",
    },
    EmailCategory.ACCOUNT_ACCESS.value: {
        "queue": "security_access",
        "action": "trigger_access_verification",
    },
    EmailCategory.COMPLAINTS.value: {
        "queue": "customer_advocacy",
        "action": "assign_senior_agent",
    },
    EmailCategory.PRODUCT_ISSUES.value: {
        "queue": "quality_assurance",
        "action": "create_product_defect_ticket",
    },
}

VENDOR_QUEUE_OVERRIDE = "vendor_procurement"
EMPLOYEE_QUEUE_OVERRIDE = "internal_ops"
CRITICAL_ESCALATION_QUEUE = "escalation_desk"

DISALLOWED_ATTACHMENT_EXTENSIONS: frozenset[str] = frozenset(
    {".exe", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".sh", ".scr", ".msi", ".zip"}
)
