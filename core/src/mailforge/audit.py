"""Structured JSON logger with strict Rule 7 redaction + AuditLog helper."""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_PARTS = (
    "otp",
    "passcode",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "session",
    "csrf",
    "body",
    "html",
    "raw_eml",
    "eml",
    "ciphertext",
    "dek",
    "kek",
    "nonce",
    "private_key",
    "verification_code",
)

_API_KEY_RE = re.compile(r"mf_live_[A-Za-z0-9_-]{8,}")
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]+", re.IGNORECASE)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    if lowered == "code":
        return True
    return any(part in lowered for part in _SENSITIVE_KEY_PARTS)


def redact_string(value: str) -> str:
    value = _API_KEY_RE.sub(f"mf_live_{REDACTED}", value)
    value = _BEARER_RE.sub(rf"\1{REDACTED}", value)
    return value


def redact_data(value: Any, *, key: str | None = None) -> Any:
    """Recursively redact sensitive keys and token patterns."""
    if key is not None and _is_sensitive_key(key):
        return REDACTED
    if isinstance(value, dict):
        return {str(k): redact_data(v, key=str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_data(item) for item in value]
    if isinstance(value, str):
        return redact_string(value)
    return value


class RedactedJsonFormatter(logging.Formatter):
    """Emit single-line JSON logs with sensitive fields automatically scrubbed."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_string(record.getMessage()),
        }
        extra_fields = getattr(record, "fields", None)
        if isinstance(extra_fields, dict):
            payload["fields"] = redact_data(extra_fields)
        if record.exc_info and record.exc_info[0] is not None:
            # Never dump locals or raw exception strings that may contain secrets.
            payload["exc_type"] = record.exc_info[0].__name__
        return json.dumps(payload, ensure_ascii=True, separators=(",", ":"))


def configure_logging(level: int = logging.INFO) -> logging.Logger:
    logger = logging.getLogger("mailforge")
    logger.setLevel(level)
    if not any(isinstance(h.formatter, RedactedJsonFormatter) for h in logger.handlers):
        handler = logging.StreamHandler()
        handler.setFormatter(RedactedJsonFormatter())
        logger.addHandler(handler)
    logger.propagate = False
    return logger


def log_event(logger: logging.Logger, event: str, **fields: Any) -> None:
    logger.info(event, extra={"fields": fields})


async def record_audit_log(
    session: AsyncSession,
    *,
    action: str,
    user_id: UUID | None = None,
    actor_type: str = "user",
    target_type: str | None = None,
    target_id: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    """Append a redacted AuditLog record within the active DB transaction."""
    from mailforge.models import AuditLog

    safe_meta = redact_data(metadata or {})
    entry = AuditLog(
        user_id=user_id,
        actor_type=actor_type,
        action=action,
        target_type=target_type,
        target_id=target_id,
        ip_address=ip_address,
        user_agent=user_agent[:512] if user_agent else None,
        metadata_json=safe_meta,
    )
    session.add(entry)
