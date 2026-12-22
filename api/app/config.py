"""Application settings loaded from environment variables (stdlib-only)."""

from dataclasses import dataclass
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    database_url: str = os.getenv(
        "DATABASE_URL",
        "postgresql+psycopg://email_ai:email_ai_dev@localhost:5432/email_ai",
    )
    redis_url: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    redis_queue_name: str = os.getenv("REDIS_QUEUE_NAME", "email_ai:processing_queue")
    redis_auth_queue_name: str = os.getenv("REDIS_AUTH_QUEUE_NAME", "email_ai:auth_queue")
    redis_dedup_ttl_seconds: int = int(os.getenv("REDIS_DEDUP_TTL_SECONDS", "604800"))
    confidence_threshold: float = float(os.getenv("CONFIDENCE_THRESHOLD", "0.75"))
    latency_budget_ms: float = float(os.getenv("LATENCY_BUDGET_MS", "2000"))
    receive_latency_budget_ms: float = float(os.getenv("RECEIVE_LATENCY_BUDGET_MS", "150"))
    normalize_latency_budget_ms: float = float(os.getenv("NORMALIZE_LATENCY_BUDGET_MS", "100"))
    max_normalized_body_chars: int = int(os.getenv("MAX_NORMALIZED_BODY_CHARS", "50000"))
    max_raw_email_bytes: int = int(os.getenv("MAX_RAW_EMAIL_BYTES", str(25 * 1024 * 1024)))
    max_subject_chars: int = int(os.getenv("MAX_SUBJECT_CHARS", "998"))
    max_body_chars: int = int(os.getenv("MAX_BODY_CHARS", "200000"))
    max_attachments_per_email: int = int(os.getenv("MAX_ATTACHMENTS_PER_EMAIL", "10"))
    max_attachment_bytes: int = int(os.getenv("MAX_ATTACHMENT_BYTES", str(10 * 1024 * 1024)))
    max_batch_size: int = int(os.getenv("MAX_BATCH_SIZE", "50"))
    allowed_recipient_domains: tuple[str, ...] = tuple(
        d.strip().lower()
        for d in os.getenv("ALLOWED_RECIPIENT_DOMAINS", "harborcart.example").split(",")
        if d.strip()
    )
    spool_dir: Path = Path(
        os.getenv("RECEIVE_SPOOL_DIR", str(BASE_DIR / "data" / "spool"))
    )
    sample_dataset_path: Path = Path(
        os.getenv("SAMPLE_DATASET_PATH", str(BASE_DIR / "data" / "sample_emails.json"))
    )


settings = Settings()
