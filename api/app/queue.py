"""Redis deduplication and lightweight job queue helpers.

Hash computation is stdlib-only so deduplication keys can be generated and tested
without an active Redis connection.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .config import settings

_WHITESPACE_RE = re.compile(r"\s+")


def normalize_text(value: str) -> str:
    return _WHITESPACE_RE.sub(" ", value.strip().lower())


def compute_content_hash(*, sender_email: str, subject: str, body: str) -> str:
    """Deterministic SHA-256 hash used by Redis & PostgreSQL for deduplication."""
    canonical = "||".join(
        [
            normalize_text(sender_email),
            normalize_text(subject),
            normalize_text(body),
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def dedup_redis_key(content_hash: str) -> str:
    return f"email_ai:dedup:{content_hash}"


def message_id_redis_key(message_id: str) -> str:
    digest = hashlib.sha256(message_id.strip().encode("utf-8")).hexdigest()
    return f"email_ai:msgid:{digest}"


def create_redis_client(url: str | None = None) -> Any:
    import redis  # Lazy import so pure helpers work without redis installed

    return redis.Redis.from_url(
        url or settings.redis_url,
        decode_responses=True,
        socket_connect_timeout=0.3,
        socket_timeout=0.5,
        retry_on_timeout=False,
    )


def claim_dedup_key(
    client: Any,
    *,
    content_hash: str,
    email_id: str,
    ttl_seconds: int | None = None,
) -> tuple[bool, str | None]:
    """Atomically claim a dedup key.

    Returns (True, None) if new, or (False, existing_email_id) if duplicate.
    """
    key = dedup_redis_key(content_hash)
    ttl = ttl_seconds or settings.redis_dedup_ttl_seconds
    created = client.set(key, email_id, nx=True, ex=ttl)
    if created:
        return True, None
    return False, client.get(key)


def enqueue_email_job(client: Any, payload: dict[str, Any], queue_name: str | None = None) -> int:
    target = queue_name or settings.redis_queue_name
    return int(client.lpush(target, json.dumps(payload, default=str)))


def dequeue_email_job(
    client: Any,
    timeout_seconds: int = 2,
    queue_name: str | None = None,
) -> dict[str, Any] | None:
    target = queue_name or settings.redis_queue_name
    item = client.brpop(target, timeout=timeout_seconds)
    if not item:
        return None
    _, raw = item
    return json.loads(raw)
