"""Unified REST API endpoints powering the dashboard, review screen, audit viewer, and sandbox."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ..config import BASE_DIR
from ..enums import EmailCategory, PriorityLevel, ReviewDecisionType, SenderType
from ..pipeline import process_email_pipeline, reset_traffic_controller
from ..store import LocalEmailStore

router = APIRouter(prefix="/api", tags=["system"])

_store = LocalEmailStore()
_SAMPLE_PATH = BASE_DIR / "data" / "sample_emails.json"
_MODEL_METRICS_PATH = BASE_DIR / "api" / "models" / "model_metrics.json"


class SeedRequest(BaseModel):
    reset: bool = False
    limit: int = Field(default=360, ge=1, le=500)


class ReviewRequest(BaseModel):
    reviewer_id: str = Field(min_length=1, max_length=128)
    decision: ReviewDecisionType
    final_sender_type: SenderType
    final_category: EmailCategory
    final_priority: PriorityLevel
    final_action: str = Field(min_length=1, max_length=128)
    final_queue: str = Field(min_length=1, max_length=64)
    reason_note: str = Field(min_length=3, max_length=2000)


def get_store() -> LocalEmailStore:
    return _store


@router.post("/seed")
def seed_sample_emails(payload: SeedRequest = SeedRequest()) -> dict[str, Any]:
    """Process synthetic sample emails through all 8 layers into the local store."""
    if payload.reset:
        _store.reset_database()
        reset_traffic_controller(_store)
    elif _store.email_count() > 0:
        return {
            "seeded": 0,
            "skipped": True,
            "message": "Database already contains emails. Pass {\"reset\": true} to re-seed.",
            "existing_count": _store.email_count(),
        }

    samples = json.loads(_SAMPLE_PATH.read_text(encoding="utf-8"))[: payload.limit]
    counts: dict[str, int] = {}
    for item in samples:
        res = process_email_pipeline(item, _store, source_channel="sample_seed")
        st = str(res["status"])
        counts[st] = counts.get(st, 0) + 1

    return {
        "seeded": len(samples),
        "skipped": False,
        "status_counts": dict(sorted(counts.items())),
        "metrics": _store.get_dashboard_metrics(),
    }


@router.post("/emails/ingest")
def ingest_single_email(payload: dict[str, Any]) -> JSONResponse:
    """Ingest a single email through all 8 layers live and return full triage output."""
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="Payload must be a JSON object.")
    source = str(payload.get("source_channel") or "manual_test")
    result = process_email_pipeline(payload, _store, source_channel=source)
    return JSONResponse(status_code=int(result.get("http_status", 200)), content=result)


@router.get("/dashboard/metrics")
def dashboard_metrics() -> dict[str, Any]:
    return _store.get_dashboard_metrics()


@router.get("/emails")
def list_emails(
    search: str | None = Query(default=None),
    status: str | None = Query(default=None),
    category: str | None = Query(default=None),
    priority: str | None = Query(default=None),
    sender_type: str | None = Query(default=None),
    needs_review: bool | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    return _store.list_emails(
        search=search,
        status=status,
        category=category,
        priority=priority,
        sender_type=sender_type,
        needs_review=needs_review,
        limit=limit,
        offset=offset,
    )


@router.get("/emails/{email_id}")
def get_email_detail(email_id: str) -> dict[str, Any]:
    detail = _store.get_email_detail(email_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Email not found.")
    return detail


@router.post("/emails/{email_id}/review")
def submit_human_review(email_id: str, payload: ReviewRequest) -> dict[str, Any]:
    try:
        return _store.record_human_review(
            email_id,
            reviewer_id=payload.reviewer_id,
            decision=payload.decision.value,
            final_sender_type=payload.final_sender_type.value,
            final_category=payload.final_category.value,
            final_priority=payload.final_priority.value,
            final_action=payload.final_action,
            final_queue=payload.final_queue,
            reason_note=payload.reason_note,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Email not found.") from exc


@router.get("/audit")
def get_audit_logs(
    event_type: str | None = Query(default=None),
    email_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    items = _store.list_audit_logs(event_type=event_type, email_id=email_id, limit=limit)
    return {"count": len(items), "items": items}


@router.get("/audit/verify")
def verify_audit_integrity() -> dict[str, Any]:
    return _store.verify_audit_chain()


@router.get("/models/metrics")
def get_model_metrics() -> dict[str, Any]:
    if not _MODEL_METRICS_PATH.exists():
        raise HTTPException(status_code=404, detail="Model metrics not found. Run train_models.py.")
    return json.loads(_MODEL_METRICS_PATH.read_text(encoding="utf-8"))
