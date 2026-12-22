"""SQLAlchemy 2.0 ORM models mirroring api/sql/init.sql."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


class Thread(Base):
    __tablename__ = "threads"
    __table_args__ = (
        CheckConstraint("message_count >= 0", name="ck_threads_message_count_nonneg"),
        CheckConstraint(
            "status IN ('open', 'awaiting_review', 'resolved', 'closed')",
            name="ck_threads_status",
        ),
        Index("idx_threads_status", "status"),
        Index("idx_threads_latest_message_at", "latest_message_at"),
    )

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    thread_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    subject_normalized: Mapped[str] = mapped_column(String(512), nullable=False)
    participants: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    message_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    first_message_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    latest_message_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    emails: Mapped[list[Email]] = relationship(
        back_populates="thread",
        order_by="Email.received_at",
    )


class Email(Base):
    __tablename__ = "emails"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'processing', 'auto_routed', 'pending_review', "
            "'reviewed', 'resolved', 'duplicate', 'failed')",
            name="ck_emails_status",
        ),
        CheckConstraint(
            "total_processing_ms IS NULL OR total_processing_ms >= 0",
            name="ck_emails_processing_ms_nonneg",
        ),
        Index("idx_emails_content_hash", "content_hash"),
        Index("idx_emails_thread_id", "thread_id", "received_at"),
        Index("idx_emails_status", "status"),
        Index("idx_emails_received_at", "received_at"),
    )

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    message_id: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    thread_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("threads.id", ondelete="RESTRICT"), nullable=False
    )
    in_reply_to: Mapped[str | None] = mapped_column(String(255))
    references_header: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)

    sender_email_masked: Mapped[str] = mapped_column(String(255), nullable=False)
    sender_name_masked: Mapped[str | None] = mapped_column(String(255))
    sender_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    recipient_email: Mapped[str] = mapped_column(String(255), nullable=False)

    subject_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    body_redacted: Mapped[str] = mapped_column(Text, nullable=False)

    pii_summary: Mapped[dict[str, int]] = mapped_column(JSONB, default=dict, nullable=False)
    has_pii: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    has_attachments: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    status: Mapped[str] = mapped_column(String(32), default="queued", nullable=False)
    is_duplicate: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    duplicate_of_email_id: Mapped[UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("emails.id", ondelete="SET NULL")
    )

    latency_breakdown_ms: Mapped[dict[str, float]] = mapped_column(
        JSONB, default=dict, nullable=False
    )
    total_processing_ms: Mapped[float | None] = mapped_column(Float)

    # Synthetic benchmark ground truth only; never read during prediction.
    ground_truth_labels: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    thread: Mapped[Thread] = relationship(back_populates="emails")
    attachments: Mapped[list[Attachment]] = relationship(
        back_populates="email", cascade="all, delete-orphan"
    )
    predictions: Mapped[list[Prediction]] = relationship(
        back_populates="email",
        cascade="all, delete-orphan",
        order_by="desc(Prediction.created_at)",
    )
    workflow_runs: Mapped[list[WorkflowRun]] = relationship(
        back_populates="email", cascade="all, delete-orphan"
    )
    review_decisions: Mapped[list[ReviewDecision]] = relationship(
        back_populates="email",
        cascade="all, delete-orphan",
        order_by="desc(ReviewDecision.decided_at)",
    )


class Attachment(Base):
    __tablename__ = "attachments"
    __table_args__ = (
        CheckConstraint("size_bytes >= 0", name="ck_attachments_size_nonneg"),
        CheckConstraint(
            "scan_status IN ('clean', 'flagged_extension', 'oversized', 'quarantined')",
            name="ck_attachments_scan_status",
        ),
        Index("idx_attachments_email_id", "email_id"),
        Index("idx_attachments_scan_status", "scan_status"),
    )

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    email_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("emails.id", ondelete="CASCADE"), nullable=False
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(127), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    scan_status: Mapped[str] = mapped_column(String(32), default="clean", nullable=False)
    scan_notes: Mapped[str | None] = mapped_column(Text)
    extracted_preview_redacted: Mapped[str | None] = mapped_column(Text)
    storage_path: Mapped[str | None] = mapped_column(String(512))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    email: Mapped[Email] = relationship(back_populates="attachments")


class Prediction(Base):
    __tablename__ = "predictions"
    __table_args__ = (
        CheckConstraint(
            "sender_type IN ('customer', 'employee', 'vendor')",
            name="ck_predictions_sender_type",
        ),
        CheckConstraint(
            "category IN ('orders', 'delivery', 'refunds', 'payments', "
            "'account_access', 'complaints', 'product_issues')",
            name="ck_predictions_category",
        ),
        CheckConstraint(
            "priority IN ('critical', 'high', 'medium', 'low')",
            name="ck_predictions_priority",
        ),
        CheckConstraint(
            "overall_confidence >= 0 AND overall_confidence <= 1",
            name="ck_predictions_overall_confidence",
        ),
        Index("idx_predictions_email_id", "email_id", "created_at"),
        Index("idx_predictions_category", "category"),
        Index("idx_predictions_priority", "priority"),
        Index("idx_predictions_sender_type", "sender_type"),
    )

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    email_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("emails.id", ondelete="CASCADE"), nullable=False
    )
    model_version: Mapped[str] = mapped_column(String(64), nullable=False)

    sender_type: Mapped[str] = mapped_column(String(32), nullable=False)
    sender_type_confidence: Mapped[float] = mapped_column(Float, nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    category_confidence: Mapped[float] = mapped_column(Float, nullable=False)
    priority: Mapped[str] = mapped_column(String(16), nullable=False)
    priority_confidence: Mapped[float] = mapped_column(Float, nullable=False)

    overall_confidence: Mapped[float] = mapped_column(Float, nullable=False)
    requires_human_review: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    review_reasons: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)

    recommended_action: Mapped[str] = mapped_column(String(128), nullable=False)
    recommended_queue: Mapped[str] = mapped_column(String(64), nullable=False)

    probabilities: Mapped[dict[str, dict[str, float]]] = mapped_column(
        JSONB, default=dict, nullable=False
    )
    explanation: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    email: Mapped[Email] = relationship(back_populates="predictions")


class WorkflowRun(Base):
    __tablename__ = "workflow_runs"
    __table_args__ = (
        CheckConstraint(
            "execution_mode IN ('auto', 'human_approved', 'human_overridden')",
            name="ck_workflow_runs_execution_mode",
        ),
        CheckConstraint(
            "status IN ('pending_review', 'executed', 'cancelled', 'failed')",
            name="ck_workflow_runs_status",
        ),
        Index("idx_workflow_runs_email_id", "email_id"),
        Index("idx_workflow_runs_status", "status"),
    )

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    email_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("emails.id", ondelete="CASCADE"), nullable=False
    )
    prediction_id: Mapped[UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("predictions.id", ondelete="SET NULL")
    )
    target_queue: Mapped[str] = mapped_column(String(64), nullable=False)
    action_type: Mapped[str] = mapped_column(String(128), nullable=False)
    execution_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending_review", nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    executed_by: Mapped[str | None] = mapped_column(String(128))
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    email: Mapped[Email] = relationship(back_populates="workflow_runs")


class ReviewDecision(Base):
    __tablename__ = "review_decisions"
    __table_args__ = (
        CheckConstraint(
            "decision IN ('approved', 'overridden', 'escalated', 'dismissed')",
            name="ck_review_decisions_decision",
        ),
        Index("idx_review_decisions_email_id", "email_id", "decided_at"),
        Index("idx_review_decisions_reviewer_id", "reviewer_id"),
    )

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    email_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("emails.id", ondelete="CASCADE"), nullable=False
    )
    prediction_id: Mapped[UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("predictions.id", ondelete="SET NULL")
    )
    reviewer_id: Mapped[str] = mapped_column(String(128), nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False)
    final_sender_type: Mapped[str] = mapped_column(String(32), nullable=False)
    final_category: Mapped[str] = mapped_column(String(32), nullable=False)
    final_priority: Mapped[str] = mapped_column(String(16), nullable=False)
    final_action: Mapped[str] = mapped_column(String(128), nullable=False)
    final_queue: Mapped[str] = mapped_column(String(64), nullable=False)
    reason_note: Mapped[str] = mapped_column(Text, nullable=False)
    decided_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    email: Mapped[Email] = relationship(back_populates="review_decisions")


class AuditLog(Base):
    """Append-only audit trail protected by PostgreSQL triggers and SHA-256 chaining."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        CheckConstraint(
            "actor_type IN ('system', 'model', 'worker', 'human')",
            name="ck_audit_logs_actor_type",
        ),
        Index("idx_audit_logs_email_id", "email_id", "id"),
        Index("idx_audit_logs_event_type", "event_type"),
        Index("idx_audit_logs_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), unique=True, default=uuid4, nullable=False
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    # No FK cascade so audit records remain intact forever.
    email_id: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True))
    thread_id: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True))
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    event_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
