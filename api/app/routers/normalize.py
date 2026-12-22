"""FastAPI routes for Layer 2 (`normalize`), reading from Layer 1 receipts."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query

from ..normalize import list_normalized, load_normalized, normalize_receipt
from ..queue import create_redis_client
from ..receive import FileReceiptStore

router = APIRouter(prefix="/api/normalize", tags=["normalize"])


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


@router.post("/{receipt_id}")
def normalize_existing_receipt(receipt_id: str) -> dict[str, Any]:
    """Read an immutable Layer 1 receipt, normalize & redact PII, and enqueue for Layer 3."""
    store = FileReceiptStore()
    redis_client = _get_optional_redis()
    db_session = _get_optional_db()
    try:
        normalized = normalize_receipt(
            receipt_id,
            store=store,
            redis_client=redis_client,
            db_session=db_session,
        )
        if db_session is not None:
            db_session.commit()
        return normalized.to_dict()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Raw receipt not found for receipt_id.") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception:
        if db_session is not None:
            db_session.rollback()
        raise
    finally:
        if db_session is not None:
            db_session.close()


@router.get("")
def list_normalized_emails(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
    """List recent PII-redacted normalized emails."""
    items = list_normalized(FileReceiptStore(), limit=limit)
    return {"count": len(items), "emails": items}


@router.get("/{receipt_id}")
def get_normalized_email(receipt_id: str) -> dict[str, Any]:
    """Fetch a single PII-redacted normalized email."""
    try:
        return load_normalized(FileReceiptStore(), receipt_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Normalized email not found.") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
