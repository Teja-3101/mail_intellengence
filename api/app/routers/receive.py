"""FastAPI routes for Layer 1 (`receive email`)."""

from __future__ import annotations

import base64
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ..config import settings
from ..queue import create_redis_client
from ..receive import (
    FileReceiptStore,
    parse_eml_bytes,
    parse_envelope_dict,
    receive_batch,
    receive_email,
)

router = APIRouter(prefix="/api/receive", tags=["receive"])


class ReceiveBatchIn(BaseModel):
    emails: list[dict[str, Any]] = Field(min_length=1, max_length=settings.max_batch_size)
    source_channel: str = "sample_seed"


class ReceiveEmlIn(BaseModel):
    raw_eml_base64: str = Field(min_length=1)
    source_channel: str = "smtp_relay"


def _get_optional_redis() -> Any | None:
    try:
        return create_redis_client()
    except Exception:
        return None


def _get_optional_db() -> Any | None:
    try:
        from sqlalchemy import text
        from ..db import SessionLocal

        db = SessionLocal()
        db.execute(text("SELECT 1"))
        return db
    except Exception:
        return None


@router.post("")
async def receive_single_email(request: Request, response: Response) -> JSONResponse:
    """Receive one raw email envelope, spool immutably, enqueue to Redis, and audit."""
    body = await request.json()
    if not isinstance(body, dict):
        raise HTTPException(status_code=422, detail="Request body must be a JSON object.")

    envelope = parse_envelope_dict(body, default_source="webhook")
    redis_client = _get_optional_redis()
    db_session = _get_optional_db()
    try:
        result, status_code = receive_email(
            envelope,
            store=FileReceiptStore(),
            redis_client=redis_client,
            db_session=db_session,
        )
        if db_session is not None:
            db_session.commit()
        return JSONResponse(status_code=status_code, content=result.to_dict())
    except Exception:
        if db_session is not None:
            db_session.rollback()
        raise
    finally:
        if db_session is not None:
            db_session.close()


@router.post("/batch")
def receive_email_batch(payload: ReceiveBatchIn) -> dict[str, Any]:
    """Receive up to 50 emails (e.g., replay a slice of data/sample_emails.json)."""
    redis_client = _get_optional_redis()
    db_session = _get_optional_db()
    try:
        summary = receive_batch(
            payload.emails,
            default_source=payload.source_channel,
            store=FileReceiptStore(),
            redis_client=redis_client,
            db_session=db_session,
        )
        if db_session is not None:
            db_session.commit()
        return summary
    except Exception:
        if db_session is not None:
            db_session.rollback()
        raise
    finally:
        if db_session is not None:
            db_session.close()


@router.post("/eml")
def receive_raw_eml(payload: ReceiveEmlIn) -> JSONResponse:
    """Receive a base64-encoded RFC 5322 (.eml) message without normalizing content."""
    try:
        raw_bytes = base64.b64decode(payload.raw_eml_base64, validate=True)
    except Exception as exc:
        raise HTTPException(status_code=422, detail="Invalid base64 raw_eml_base64 payload.") from exc

    if len(raw_bytes) > settings.max_raw_email_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Raw EML exceeds {settings.max_raw_email_bytes} bytes.",
        )

    envelope = parse_eml_bytes(raw_bytes, source_channel=payload.source_channel)
    redis_client = _get_optional_redis()
    db_session = _get_optional_db()
    try:
        result, status_code = receive_email(
            envelope,
            store=FileReceiptStore(),
            redis_client=redis_client,
            db_session=db_session,
        )
        if db_session is not None:
            db_session.commit()
        return JSONResponse(status_code=status_code, content=result.to_dict())
    except Exception:
        if db_session is not None:
            db_session.rollback()
        raise
    finally:
        if db_session is not None:
            db_session.close()


@router.get("")
def list_receipts(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
    """List recent PII-safe transport receipt metadata records."""
    store = FileReceiptStore()
    items = store.list_meta(limit=limit)
    return {"count": len(items), "receipts": items}


@router.get("/{receipt_id}")
def get_receipt_metadata(receipt_id: str) -> dict[str, Any]:
    """Return PII-safe transport receipt metadata (never returns raw email body)."""
    store = FileReceiptStore()
    try:
        return store.load_meta(receipt_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Receipt not found.") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
