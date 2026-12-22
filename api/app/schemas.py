"""Pydantic v2 API and dataset schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field

from .enums import (
    ActorType,
    AttachmentScanStatus,
    EmailCategory,
    EmailStatus,
    ExecutionMode,
    PriorityLevel,
    ReviewDecisionType,
    SenderType,
    WorkflowStatus,
)


class AttachmentIn(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    mime_type: str = Field(min_length=1, max_length=127)
    size_bytes: int = Field(ge=0)
    sha256: str = Field(min_length=64, max_length=64)
    extracted_preview: str | None = None


class AttachmentOut(BaseModel):
    id: UUID
    filename: str
    mime_type: str
    size_bytes: int
    sha256: str
    scan_status: AttachmentScanStatus
    scan_notes: str | None = None
    extracted_preview_redacted: str | None = None


class GroundTruthLabels(BaseModel):
    sender_type: SenderType
    category: EmailCategory
    priority: PriorityLevel
    recommended_action: str
    escalation_needed: bool
    expected_human_review: bool
    is_ambiguous: bool = False
    is_synthetic_duplicate: bool = False
    duplicate_of_message_id: str | None = None
    expected_pii_entities: dict[str, int] = Field(default_factory=dict)


class EmailIngestIn(BaseModel):
    message_id: str = Field(min_length=1, max_length=255)
    thread_key: str | None = None
    in_reply_to: str | None = None
    references: list[str] = Field(default_factory=list)
    sender_email: str
    sender_name: str | None = None
    recipient_email: str = "support@harborcart.example"
    subject: str = Field(min_length=1)
    body: str = Field(min_length=1)
    received_at: datetime
    attachments: list[AttachmentIn] = Field(default_factory=list)
    labels: GroundTruthLabels | None = None


class ExplanationTerm(BaseModel):
    term: str
    weight: float
    target: str


class PredictionExplanation(BaseModel):
    summary: str
    top_terms: list[ExplanationTerm] = Field(default_factory=list)
    triggered_rules: list[str] = Field(default_factory=list)
    context_signals: list[str] = Field(default_factory=list)


class PredictionOut(BaseModel):
    id: UUID
    model_version: str
    sender_type: SenderType
    sender_type_confidence: float = Field(ge=0.0, le=1.0)
    category: EmailCategory
    category_confidence: float = Field(ge=0.0, le=1.0)
    priority: PriorityLevel
    priority_confidence: float = Field(ge=0.0, le=1.0)
    overall_confidence: float = Field(ge=0.0, le=1.0)
    requires_human_review: bool
    review_reasons: list[str] = Field(default_factory=list)
    recommended_action: str
    recommended_queue: str
    probabilities: dict[str, dict[str, float]] = Field(default_factory=dict)
    explanation: PredictionExplanation
    created_at: datetime


class WorkflowRunOut(BaseModel):
    id: UUID
    target_queue: str
    action_type: str
    execution_mode: ExecutionMode
    status: WorkflowStatus
    payload: dict[str, Any] = Field(default_factory=dict)
    executed_by: str | None = None
    executed_at: datetime | None = None


class ReviewDecisionIn(BaseModel):
    reviewer_id: str = Field(min_length=1, max_length=128)
    decision: ReviewDecisionType
    final_sender_type: SenderType
    final_category: EmailCategory
    final_priority: PriorityLevel
    final_action: str = Field(min_length=1, max_length=128)
    final_queue: str = Field(min_length=1, max_length=64)
    reason_note: str = Field(min_length=3, max_length=2000)


class ReviewDecisionOut(ReviewDecisionIn):
    id: UUID
    email_id: UUID
    prediction_id: UUID | None = None
    decided_at: datetime


class AuditLogOut(BaseModel):
    id: int
    event_id: UUID
    event_type: str
    actor_type: ActorType
    actor_id: str
    email_id: UUID | None = None
    thread_id: UUID | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    event_hash: str
    created_at: datetime


class EmailSummaryOut(BaseModel):
    id: UUID
    message_id: str
    thread_id: UUID
    sender_email_masked: str
    sender_domain: str
    subject_redacted: str
    status: EmailStatus
    has_pii: bool
    has_attachments: bool
    is_duplicate: bool
    received_at: datetime
    total_processing_ms: float | None = None
    latest_prediction: PredictionOut | None = None
