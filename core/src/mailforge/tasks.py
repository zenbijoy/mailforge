"""Background TaskIQ tasks (with clean async helpers testable without Redis)."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import case, delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mailforge.audit import log_event
from mailforge.models import (
    AddressTombstone,
    EmailAlias,
    EmailMessageMetadata,
    InboundReceipt,
    Mailbox,
    OutboxEvent,
    UsageRecord,
    Webhook,
    WebhookDelivery,
)
from mailforge.webhooks import (
    AUTO_DISABLE_FAILURE_THRESHOLD,
    MAX_DELIVERY_ATTEMPTS,
    build_webhook_headers,
    build_webhook_payload,
    compute_next_retry_at,
    deliver_webhook,
)

logger = logging.getLogger("mailforge.tasks")


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


async def _decrement_storage(db: AsyncSession, per_mailbox: dict[object, int]) -> None:
    for mailbox_id, freed in per_mailbox.items():
        if freed:
            await db.execute(
                update(Mailbox)
                .where(Mailbox.id == mailbox_id)
                .values(
                    storage_used_bytes=case(
                        (Mailbox.storage_used_bytes > freed, Mailbox.storage_used_bytes - freed),
                        else_=0,
                    )
                )
            )


async def purge_expired_temp_inboxes(
    db: AsyncSession,
    *,
    now: datetime | None = None,
) -> int:
    """Tombstone and purge messages for expired temporary inboxes (Rule 4)."""
    ref = now or datetime.now(UTC)
    aliases = (
        (
            await db.execute(
                select(EmailAlias).where(
                    EmailAlias.kind == "temporary",
                    EmailAlias.status == "active",
                    EmailAlias.expires_at.is_not(None),
                )
            )
        )
        .scalars()
        .all()
    )

    expired = [
        alias
        for alias in aliases
        if (exp := _ensure_utc(alias.expires_at)) is not None and exp <= ref
    ]
    if not expired:
        return 0

    for alias in expired:
        existing_tombstone = (
            await db.execute(
                select(AddressTombstone.id).where(
                    AddressTombstone.address_normalized == alias.address_normalized
                )
            )
        ).scalar_one_or_none()
        if existing_tombstone is None:
            db.add(
                AddressTombstone(
                    address_normalized=alias.address_normalized,
                    local_part=alias.local_part,
                    domain=alias.domain,
                    source_alias_id=str(alias.id),
                    reason="expired",
                )
            )
        freed_rows = (
            await db.execute(
                select(
                    EmailMessageMetadata.mailbox_id,
                    func.coalesce(func.sum(EmailMessageMetadata.size_bytes), 0),
                )
                .where(EmailMessageMetadata.alias_id == alias.id)
                .group_by(EmailMessageMetadata.mailbox_id)
            )
        ).all()
        await db.execute(
            delete(EmailMessageMetadata).where(EmailMessageMetadata.alias_id == alias.id)
        )
        await _decrement_storage(db, {mid: int(total) for mid, total in freed_rows})
        alias.status = "expired"

    await db.flush()
    log_event(logger, "temp_inboxes_expired", count=len(expired))
    return len(expired)


async def run_retention_cleanup(
    db: AsyncSession,
    *,
    trash_spam_days: int = 7,
    receipt_days: int = 30,
    now: datetime | None = None,
) -> dict[str, int]:
    """Delete expired spam/trash mail and old receipts; NEVER delete tombstones."""
    ref = now or datetime.now(UTC)
    mail_cutoff = ref - timedelta(days=trash_spam_days)
    receipt_cutoff = ref - timedelta(days=receipt_days)

    freed_rows = (
        await db.execute(
            select(
                EmailMessageMetadata.mailbox_id,
                func.coalesce(func.sum(EmailMessageMetadata.size_bytes), 0),
            )
            .where(
                (EmailMessageMetadata.is_trash.is_(True) | EmailMessageMetadata.is_spam.is_(True)),
                EmailMessageMetadata.received_at < mail_cutoff,
            )
            .group_by(EmailMessageMetadata.mailbox_id)
        )
    ).all()
    mail_res = await db.execute(
        delete(EmailMessageMetadata).where(
            (EmailMessageMetadata.is_trash.is_(True) | EmailMessageMetadata.is_spam.is_(True)),
            EmailMessageMetadata.received_at < mail_cutoff,
        )
    )
    await _decrement_storage(db, {mid: int(total) for mid, total in freed_rows})
    receipt_res = await db.execute(
        delete(InboundReceipt).where(InboundReceipt.created_at < receipt_cutoff)
    )
    await db.flush()
    return {
        "messages_deleted": int(mail_res.rowcount or 0),
        "receipts_deleted": int(receipt_res.rowcount or 0),
    }


async def dispatch_pending_outbox(
    db: AsyncSession,
    *,
    secret_decryptor: Any,
    resolver: Any | None = None,
    transport: Any | None = None,
    now: datetime | None = None,
) -> int:
    """Publish pending OutboxEvents into WebhookDelivery rows and attempt delivery."""
    ref = now or datetime.now(UTC)
    events = (
        (
            await db.execute(
                select(OutboxEvent)
                .where(OutboxEvent.status == "pending")
                .order_by(OutboxEvent.created_at.asc())
                .limit(100)
            )
        )
        .scalars()
        .all()
    )

    dispatched = 0
    for event in events:
        hooks = (
            (
                await db.execute(
                    select(Webhook).where(
                        Webhook.user_id == event.user_id,
                        Webhook.enabled.is_(True),
                    )
                )
            )
            .scalars()
            .all()
        )

        matching = [
            h
            for h in hooks
            if not h.events_json
            or event.event_type in h.events_json
            or "*" in h.events_json
            or (event.event_type == "otp.detected" and "message.received" in h.events_json)
        ]
        for hook in matching:
            delivery = WebhookDelivery(
                user_id=event.user_id,
                webhook_id=hook.id,
                event_type=event.event_type,
                status="pending",
                attempts=0,
            )
            db.add(delivery)
            await db.flush()

            secret = secret_decryptor(hook)
            payload_meta = event.payload_json or {}
            body = build_webhook_payload(
                event_id=str(event.id),
                event_type=event.event_type,
                message_id=str(payload_meta.get("message_id", "")),
                alias_id=payload_meta.get("alias_id"),
                include_otp=False,
            )
            headers = build_webhook_headers(
                webhook_id=str(delivery.id),
                body=body,
                primary_secret=secret,
            )
            kwargs: dict[str, Any] = {"url": hook.url, "body": body, "headers": headers}
            if resolver is not None:
                kwargs["resolver"] = resolver
            if transport is not None:
                kwargs["transport"] = transport
            result = await deliver_webhook(**kwargs)
            delivery.attempts += 1
            delivery.http_status = result.http_status
            delivery.last_error_code = result.error_code
            if result.delivered:
                delivery.status = "delivered"
                delivery.next_retry_at = None
            else:
                next_retry = compute_next_retry_at(delivery.attempts, now=ref)
                if delivery.attempts >= MAX_DELIVERY_ATTEMPTS or next_retry is None:
                    delivery.status = "dead_letter"
                    delivery.next_retry_at = None
                else:
                    delivery.status = "retrying"
                    delivery.next_retry_at = next_retry
                if result.error_code == "ssrf_blocked":
                    hook.enabled = False
                    hook.disabled_reason = "ssrf_blocked"
            dispatched += 1

        event.status = "published"
        event.attempts += 1
        event.published_at = ref

    # Auto-disable hooks exceeding dead-letter threshold.
    dead_counts: dict[Any, int] = {}
    dead_rows = (
        (
            await db.execute(
                select(WebhookDelivery.webhook_id).where(WebhookDelivery.status == "dead_letter")
            )
        )
        .scalars()
        .all()
    )
    for hook_id in dead_rows:
        dead_counts[hook_id] = dead_counts.get(hook_id, 0) + 1
    for hook_id, count in dead_counts.items():
        if count >= AUTO_DISABLE_FAILURE_THRESHOLD:
            hook = (
                await db.execute(select(Webhook).where(Webhook.id == hook_id))
            ).scalar_one_or_none()
            if hook is not None and hook.enabled:
                hook.enabled = False
                hook.disabled_reason = "repeated_delivery_failures"

    await db.flush()
    return dispatched


async def rollup_daily_usage(
    db: AsyncSession,
    *,
    period_key: str | None = None,
) -> int:
    """Compute per-user message counts for a UTC day period."""
    day_key = period_key or datetime.now(UTC).strftime("%Y-%m-%d")
    rows = (
        await db.execute(
            select(EmailMessageMetadata.user_id, func.count(EmailMessageMetadata.id)).group_by(
                EmailMessageMetadata.user_id
            )
        )
    ).all()
    counts: dict[Any, int] = {uid: int(total) for uid, total in rows}
    for uid, total in counts.items():
        rec = (
            await db.execute(
                select(UsageRecord).where(
                    UsageRecord.user_id == uid,
                    UsageRecord.metric == "messages_total",
                    UsageRecord.period_key == day_key,
                )
            )
        ).scalar_one_or_none()
        if rec is None:
            db.add(
                UsageRecord(
                    user_id=uid,
                    metric="messages_total",
                    period_key=day_key,
                    value=total,
                )
            )
        else:
            rec.value = total
    await db.flush()
    return len(counts)


async def run_mail_canary_probe(
    *,
    send_probe: Any | None = None,
) -> dict[str, Any]:
    """30-min real mail canary probe hook (48/day via Brevo per ADR-006)."""
    if send_probe is None:
        return {"status": "skipped", "reason": "canary_sender_not_configured"}
    ok = await send_probe()
    return {"status": "ok" if ok else "failed"}


def build_taskiq_broker(redis_url: str | None) -> Any | None:
    """Create a TaskIQ Redis broker when ``redis_url`` is configured."""
    if not redis_url:
        return None
    from taskiq_redis import ListQueueBroker

    return ListQueueBroker(url=redis_url)


async def run_periodic_maintenance(
    session_factory: async_sessionmaker[AsyncSession],
) -> dict[str, Any]:
    """Convenience runner for cron/worker maintenance cycle."""
    async with session_factory() as db:
        async with db.begin():
            expired = await purge_expired_temp_inboxes(db)
            cleanup = await run_retention_cleanup(db)
            rolled = await rollup_daily_usage(db)
    return {"expired_temp_inboxes": expired, **cleanup, "usage_users_rolled": rolled}
