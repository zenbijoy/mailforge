"""Source-agnostic inbound ingest coordinator (ARCHITECTURE.md Section 3).

Callable from FastAPI `POST /internal/v1/ingest` (Cloudflare Edge Worker) or
Phase 10 Stalwart JMAP adapter.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol

from mailforge.ingest.hmac_auth import (
    MAX_TIMESTAMP_SKEW_SECONDS,
    compute_body_sha256,
    verify_ingest_signature,
)

DEFAULT_MAX_BODY_BYTES = 1_500_000  # Match D1 buffer default; raise to 10 MB when R2 enabled.
_LOCAL_RE = re.compile(r"^[a-z0-9._+-]+$")
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")


@dataclass(frozen=True)
class IngestRequest:
    recipient: str
    sender: str
    timestamp: str | None
    signature: str | None
    body: bytes
    content_type: str = "message/rfc822"


@dataclass(frozen=True)
class IngestPolicy:
    hmac_secret: str
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    max_timestamp_skew_seconds: int = MAX_TIMESTAMP_SKEW_SECONDS


@dataclass(frozen=True)
class RecipientLookup:
    exists: bool
    active: bool = True
    reserved: bool = False
    expired: bool = False
    tombstoned: bool = False
    user_id: str | None = None
    alias_id: str | None = None

    @property
    def deliverable(self) -> bool:
        return (
            self.exists
            and self.active
            and not self.reserved
            and not self.expired
            and not self.tombstoned
            and bool(self.user_id)
            and bool(self.alias_id)
        )


@dataclass(frozen=True)
class IngestResponse:
    status_code: int
    status: str
    detail: str
    body_sha256: str | None = None
    receipt_id: str | None = None


class IngestStore(Protocol):
    async def lookup_recipient(self, recipient_normalized: str) -> RecipientLookup: ...
    async def find_receipt(self, recipient_normalized: str, body_sha256: str) -> str | None: ...
    async def check_rate_limit(self, alias_id: str, recipient_normalized: str) -> bool: ...
    async def check_quota(self, user_id: str, size_bytes: int) -> bool: ...
    async def commit_inbound(
        self,
        *,
        user_id: str,
        alias_id: str,
        recipient_normalized: str,
        sender: str,
        body_sha256: str,
        raw_body: bytes,
    ) -> tuple[bool, str]: ...


def normalize_recipient(raw_recipient: str | None) -> str | None:
    """Normalize envelope recipient (ASCII lowercase, trim, strip +tag for alias lookup)."""
    if not raw_recipient or not isinstance(raw_recipient, str):
        return None
    trimmed = raw_recipient.strip()
    if not trimmed or any(ord(ch) > 127 for ch in trimmed):
        return None
    lower = trimmed.lower()
    if lower.count("@") != 1:
        return None
    local, domain = lower.split("@", 1)
    domain = domain.rstrip(".")
    if not local or not domain or not _LOCAL_RE.match(local):
        return None
    if not _DOMAIN_RE.match(domain) or ".." in domain:
        return None
    if "+" in local and not local.split("+", 1)[1]:
        return None  # empty +tag is not a deliverable address form
    base_local = local.split("+", 1)[0]
    if not base_local or base_local.startswith(".") or base_local.endswith("."):
        return None
    return f"{base_local}@{domain}"


async def handle_ingest(
    req: IngestRequest,
    policy: IngestPolicy,
    store: IngestStore,
    *,
    now_ts: int | None = None,
) -> IngestResponse:
    """Process one inbound RFC 5322 message strictly per ARCHITECTURE.md Section 3."""
    ok, reason = verify_ingest_signature(
        policy.hmac_secret,
        req.recipient,
        req.sender,
        req.timestamp,
        req.signature,
        req.body,
        now_ts=now_ts,
        max_skew_seconds=policy.max_timestamp_skew_seconds,
    )
    if not ok:
        return IngestResponse(status_code=401, status="unauthorized", detail=reason)

    if len(req.body) > policy.max_body_bytes:
        return IngestResponse(
            status_code=413,
            status="payload_too_large",
            detail="message_exceeds_size_cap",
        )

    recipient_normalized = normalize_recipient(req.recipient)
    if not recipient_normalized:
        return IngestResponse(status_code=404, status="not_found", detail="invalid_recipient")

    body_sha256 = compute_body_sha256(req.body)

    try:
        lookup = await store.lookup_recipient(recipient_normalized)
        if not lookup.deliverable:
            return IngestResponse(
                status_code=404,
                status="not_found",
                detail="recipient_not_deliverable",
                body_sha256=body_sha256,
            )

        existing_receipt = await store.find_receipt(recipient_normalized, body_sha256)
        if existing_receipt is not None:
            return IngestResponse(
                status_code=200,
                status="duplicate",
                detail="already_received",
                body_sha256=body_sha256,
                receipt_id=existing_receipt,
            )

        assert lookup.alias_id is not None and lookup.user_id is not None
        if not await store.check_rate_limit(lookup.alias_id, recipient_normalized):
            return IngestResponse(
                status_code=429,
                status="rate_limited",
                detail="per_address_rate_limit_exceeded",
                body_sha256=body_sha256,
            )

        if not await store.check_quota(lookup.user_id, len(req.body)):
            return IngestResponse(
                status_code=507,
                status="quota_exceeded",
                detail="user_storage_quota_exceeded",
                body_sha256=body_sha256,
            )

        created, receipt_id = await store.commit_inbound(
            user_id=lookup.user_id,
            alias_id=lookup.alias_id,
            recipient_normalized=recipient_normalized,
            sender=req.sender.strip(),
            body_sha256=body_sha256,
            raw_body=req.body,
        )
        if not created:
            return IngestResponse(
                status_code=200,
                status="duplicate",
                detail="concurrent_duplicate",
                body_sha256=body_sha256,
                receipt_id=receipt_id,
            )

        return IngestResponse(
            status_code=202,
            status="accepted",
            detail="stored",
            body_sha256=body_sha256,
            receipt_id=receipt_id,
        )
    except Exception:
        return IngestResponse(
            status_code=500,
            status="error",
            detail="ingest_storage_error",
            body_sha256=body_sha256,
        )
