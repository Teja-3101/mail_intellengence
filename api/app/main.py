"""FastAPI service entrypoint for the HarborCart customer-support email system.

Endpoints included at this stage:
- GET /health     — service + PostgreSQL + Redis connectivity status
- GET /api/stack  — concrete domain, stack, thresholds, and dataset summary
"""

from __future__ import annotations

import json
import os
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from .config import BASE_DIR, settings
from .enums import EmailCategory, PriorityLevel, SenderType
from .routers.normalize import router as normalize_router
from .routers.receive import router as receive_router
from .routers.system import get_store, router as system_router

app = FastAPI(
    title="EMAIL INTELLIGENCE API",
    version="0.1.0",
    description=(
        "Customer-support inbox processing API for a mid-sized e-commerce company. "
        "Stack: Next.js + TypeScript, Python FastAPI, PostgreSQL 16, and Redis 7."
    ),
)

_default_origins = "http://localhost:3000,http://127.0.0.1:3000"
_cors_origins = [
    o.strip()
    for o in os.getenv("CORS_ORIGINS", _default_origins).split(",")
    if o.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_origin_regex=r"https://.*\.vercel\.app",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def auto_seed_if_empty() -> None:
    """Populate demo SQLite DB on fresh cloud deployments so Dashboard isn't blank."""
    if os.getenv("AUTO_SEED_ON_STARTUP", "true").lower() not in ("1", "true", "yes"):
        return
    try:
        store = get_store()
        if store.email_count() == 0:
            sample_path = BASE_DIR / "data" / "sample_emails.json"
            if sample_path.exists():
                from .pipeline import process_email_pipeline

                samples = json.loads(sample_path.read_text(encoding="utf-8"))
                for item in samples:
                    process_email_pipeline(item, store, source_channel="sample_seed")
    except Exception:
        # Never block API startup if seeding encounters a transient issue.
        pass

app.include_router(receive_router)
app.include_router(normalize_router)
app.include_router(system_router)


def _check_postgres() -> str:
    try:
        from .db import engine

        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return "connected"
    except Exception as exc:  # pragma: no cover - runtime infra check
        return f"unavailable ({type(exc).__name__})"


def _check_redis() -> str:
    try:
        from .queue import create_redis_client

        client = create_redis_client()
        client.ping()
        return "connected"
    except Exception as exc:  # pragma: no cover - runtime infra check
        return f"unavailable ({type(exc).__name__})"


@app.get("/health")
def health() -> dict[str, Any]:
    postgres_status = _check_postgres()
    redis_status = _check_redis()
    overall = "ok" if postgres_status == "connected" and redis_status == "connected" else "degraded"
    return {
        "status": overall,
        "service": "harborcart-email-ai-api",
        "dependencies": {
            "postgresql": postgres_status,
            "redis": redis_status,
        },
    }


@app.get("/api/stack")
def stack_info() -> dict[str, Any]:
    summary_path = BASE_DIR / "data" / "dataset_summary.json"
    dataset_summary = (
        json.loads(summary_path.read_text(encoding="utf-8"))
        if summary_path.exists()
        else None
    )
    return {
        "domain": "Customer-support inbox for HarborCart (mid-sized e-commerce company)",
        "inbox_address": "support@harborcart.example",
        "stack": {
            "web": "Next.js 15 (App Router) + React 19 + TypeScript + Tailwind CSS",
            "api": "Python FastAPI + Pydantic v2 + SQLAlchemy 2.0 + scikit-learn",
            "database": "PostgreSQL 16 (immutable append-only audit_logs)",
            "queue_and_dedup": "Redis 7 (SHA-256 dedup + background queue)",
        },
        "taxonomy": {
            "sender_types": [e.value for e in SenderType],
            "categories": [e.value for e in EmailCategory],
            "priorities": [e.value for e in PriorityLevel],
        },
        "constraints": {
            "confidence_threshold": settings.confidence_threshold,
            "latency_budget_ms": settings.latency_budget_ms,
            "max_attachment_bytes": settings.max_attachment_bytes,
            "pii_safe": True,
            "human_in_the_loop": True,
            "explainable_decisions": True,
            "immutable_audit_trail": True,
        },
        "dataset_summary": dataset_summary,
    }
