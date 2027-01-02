"""Background TaskIQ tasks (with clean async helpers testable without Redis)."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import case, delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mailforge.audit import log_event
from mailforge.config import Settings, get_settings
from mailforge.db import build_engine, build_session_factory, set_system_context
from mailforge.ingest.crypto import (
    EncryptedPayload,
    build_message_aad,
    build_push_auth_aad,
    decrypt_text,
    encrypt_text,
)
from mailforge.models import (
    AddressTombstone,
    EmailAlias,
    EmailMessageMetadata,
    InboundReceipt,
    Mailbox,
    OtpDetection,
    OutboxEvent,
    PushSubscription,
    TelegramSubscription,
    UsageRecord,
    Webhook,
    WebhookDelivery,
)
from mailforge.notifications.telegram import send_telegram_alert
from mailforge.notifications.web_push import send_web_push
from mailforge.security import unwrap_dek as unwrap_dek_b64
from mailforge.webhooks import (
    AUTO_DISABLE_FAILURE_THRESHOLD,
    MAX_DELIVERY_ATTEMPTS,
    _resolve_host_ips,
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
    await set_system_context(db)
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
    await set_system_context(db)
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


# ---------------------------------------------------------------------------
# Webhook outbox dispatch + push/Telegram notifications
# ---------------------------------------------------------------------------

OTP_WEBHOOK_OPT_IN_EVENT = "otp.detected.include_code"
DELIVERY_LEASE_SECONDS = 120


async def _mailbox_dek(db: AsyncSession, settings: Settings, user_id: Any) -> bytes | None:
    mailbox = (
        await db.execute(
            select(Mailbox).where(Mailbox.user_id == user_id, Mailbox.is_default.is_(True))
        )
    ).scalar_one_or_none()
    if mailbox is None:
        return None
    return unwrap_dek_b64(
        mailbox.wrapped_dek,
        mailbox.dek_nonce,
        settings.get_master_kek(),
        aad=f"mailbox:{mailbox.user_id}".encode("ascii"),
    )


def _unpack_webhook_secrets(raw: str) -> tuple[str, str | None]:
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict) and "primary" in parsed:
            previous = parsed.get("previous")
            return str(parsed["primary"]), str(previous) if previous else None
    except ValueError:
        pass
    return raw, None


async def _webhook_secrets(
    db: AsyncSession,
    *,
    settings: Settings | None,
    secret_decryptor: Any | None,
    hook: Webhook,
) -> tuple[str, str | None]:
    if secret_decryptor is not None:
        return _unpack_webhook_secrets(str(secret_decryptor(hook)))
    if settings is None:
        raise RuntimeError("webhook dispatch needs settings or secret_decryptor")
    dek = await _mailbox_dek(db, settings, hook.user_id)
    if dek is None:
        raise RuntimeError("mailbox DEK unavailable for webhook secret")
    aad = build_message_aad(f"webhook:{hook.id}", str(hook.id), field="webhook_secret")
    raw = decrypt_text(
        dek,
        EncryptedPayload(
            ciphertext=hook.signing_secret_ciphertext,
            nonce=hook.signing_secret_nonce,
            key_version=hook.key_version,
        ),
        aad,
    )
    return _unpack_webhook_secrets(raw)


async def _load_otp_for_delivery(
    db: AsyncSession,
    *,
    settings: Settings | None,
    user_id: Any,
    message_id: Any,
) -> tuple[str, str, float] | None:
    """Decrypt the OTP for an opted-in delivery; never logged or stored."""
    if settings is None or message_id is None:
        return None
    row = (
        await db.execute(
            select(OtpDetection).where(
                OtpDetection.message_id == message_id,
                OtpDetection.user_id == user_id,
            )
        )
    ).scalar_one_or_none()
    if row is None or row.code_ciphertext is None or row.code_nonce is None:
        return None
    dek = await _mailbox_dek(db, settings, user_id)
    if dek is None:
        return None
    aad = build_message_aad(str(user_id), str(message_id), field="otp")
    code = decrypt_text(
        dek,
        EncryptedPayload(
            ciphertext=row.code_ciphertext, nonce=row.code_nonce, key_version=row.key_version
        ),
        aad,
    )
    return code, row.status, row.confidence


async def dispatch_event_notifications(
    db: AsyncSession,
    *,
    settings: Settings,
    user_id: Any,
    event_type: str,
    message_id: Any,
    alias_id: Any,
    resolver: Any | None = None,
    push_transport: Any | None = None,
    telegram_transport: Any | None = None,
) -> dict[str, int]:
    """Best-effort Web Push + Telegram alerts for one ingested message.

    Push is env-gated on VAPID keys and Telegram on the bot token; without
    them nothing is sent (and no plaintext fallback is used). Subscriptions
    reported gone (404/410) are deleted; blocked Telegram chats disabled.
    OTP codes are included only for subscriptions that opted in.
    """
    counts = {"push_sent": 0, "push_gone": 0, "telegram_sent": 0, "telegram_disabled": 0}
    alias_label = "MailForge"
    if alias_id is not None:
        alias = (
            await db.execute(select(EmailAlias).where(EmailAlias.id == alias_id))
        ).scalar_one_or_none()
        if alias is not None:
            alias_label = alias.address_normalized

    otp_cache: tuple[str, str, float] | None = None
    otp_loaded = False

    async def _otp_code() -> str | None:
        nonlocal otp_cache, otp_loaded
        if not otp_loaded:
            otp_loaded = True
            otp_cache = await _load_otp_for_delivery(
                db, settings=settings, user_id=user_id, message_id=message_id
            )
        return otp_cache[0] if otp_cache else None

    if settings.vapid_private_key:
        subs = (
            (
                await db.execute(
                    select(PushSubscription).where(
                        PushSubscription.user_id == user_id,
                        PushSubscription.enabled.is_(True),
                    )
                )
            )
            .scalars()
            .all()
        )
        for sub in subs:
            auth_secret = await _push_auth_secret(db, settings=settings, sub=sub)
            if auth_secret is None:
                continue
            client = (
                httpx.AsyncClient(transport=push_transport, trust_env=False)
                if push_transport is not None
                else None
            )
            try:
                result = await send_web_push(
                    sub.endpoint,
                    message_id=str(message_id or ""),
                    alias_label=alias_label,
                    include_otp=bool(sub.include_otp),
                    otp_code=await _otp_code() if sub.include_otp else None,
                    resolver=resolver if resolver is not None else _resolve_host_ips,
                    client=client,
                    p256dh=sub.p256dh,
                    auth_secret=auth_secret,
                    vapid_private_key=settings.vapid_private_key,
                    vapid_subject=settings.vapid_subject,
                )
            finally:
                if client is not None:
                    await client.aclose()
            if result.ok:
                counts["push_sent"] += 1
                sub.last_error_status = None
            elif result.gone:
                await db.delete(sub)
                counts["push_gone"] += 1
            else:
                sub.last_error_status = result.status_code

    if settings.telegram_bot_token:
        telegram_subs = (
            (
                await db.execute(
                    select(TelegramSubscription).where(
                        TelegramSubscription.user_id == user_id,
                        TelegramSubscription.enabled.is_(True),
                    )
                )
            )
            .scalars()
            .all()
        )
        for tsub in telegram_subs:
            client = (
                httpx.AsyncClient(transport=telegram_transport, trust_env=False)
                if telegram_transport is not None
                else None
            )
            try:
                tresult = await send_telegram_alert(
                    settings.telegram_bot_token,
                    tsub.chat_id,
                    alias_label=alias_label,
                    message_id=str(message_id or ""),
                    include_otp=bool(tsub.include_otp),
                    otp_code=await _otp_code() if tsub.include_otp else None,
                    client=client,
                )
            finally:
                if client is not None:
                    await client.aclose()
            if tresult.ok:
                counts["telegram_sent"] += 1
                tsub.last_error_status = None
            elif tresult.disable_chat:
                tsub.enabled = False
                tsub.last_error_status = tresult.status_code
                counts["telegram_disabled"] += 1
            else:
                tsub.last_error_status = tresult.status_code

    await db.flush()
    return counts


async def _push_auth_secret(
    db: AsyncSession, *, settings: Settings, sub: PushSubscription
) -> str | None:
    """Decrypt a subscription auth secret, migrating legacy plaintext rows."""
    dek = await _mailbox_dek(db, settings, sub.user_id)
    if sub.auth_secret_ciphertext is not None and sub.auth_secret_nonce is not None:
        if dek is None:
            return None
        return decrypt_text(
            dek,
            EncryptedPayload(
                ciphertext=sub.auth_secret_ciphertext,
                nonce=sub.auth_secret_nonce,
                key_version=sub.auth_secret_key_version,
            ),
            build_push_auth_aad(str(sub.id)),
        )
    if sub.auth_secret:
        # Legacy plaintext row: use once, re-encrypt, clear plaintext.
        plaintext = sub.auth_secret
        if dek is not None:
            enc = encrypt_text(dek, plaintext, build_push_auth_aad(str(sub.id)))
            sub.auth_secret_ciphertext = enc.ciphertext
            sub.auth_secret_nonce = enc.nonce
            sub.auth_secret_key_version = enc.key_version
            sub.auth_secret = ""
        return plaintext
    return None


def _hook_matches_event(hook: Webhook, event_type: str) -> bool:
    events = [str(e) for e in (hook.events_json or [])]
    visible = [e for e in events if e != OTP_WEBHOOK_OPT_IN_EVENT]
    return (
        not visible
        or event_type in visible
        or "*" in visible
        or (event_type == "otp.detected" and "message.received" in visible)
    )


async def _claim_due_deliveries(db: AsyncSession, *, now: datetime, limit: int) -> list[Any]:
    """Atomically claim due deliveries (pending/retrying/expired lease)."""
    due_ids = (
        (
            await db.execute(
                select(WebhookDelivery.id)
                .where(
                    WebhookDelivery.status.in_(("pending", "retrying", "delivering")),
                    (WebhookDelivery.next_retry_at.is_(None))
                    | (WebhookDelivery.next_retry_at <= now),
                )
                .order_by(WebhookDelivery.next_retry_at.asc(), WebhookDelivery.created_at.asc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    claimed: list[Any] = []
    lease_until = now + timedelta(seconds=DELIVERY_LEASE_SECONDS)
    for delivery_id in due_ids:
        result = await db.execute(
            update(WebhookDelivery)
            .where(
                WebhookDelivery.id == delivery_id,
                WebhookDelivery.status.in_(("pending", "retrying", "delivering")),
                (WebhookDelivery.next_retry_at.is_(None)) | (WebhookDelivery.next_retry_at <= now),
            )
            .values(status="delivering", next_retry_at=lease_until)
        )
        if int(result.rowcount or 0) == 1:
            claimed.append(delivery_id)
    await db.commit()
    return claimed


async def _attempt_delivery(
    db: AsyncSession,
    *,
    delivery_id: Any,
    settings: Settings | None,
    secret_decryptor: Any | None,
    resolver: Any | None,
    transport: Any | None,
    now: datetime,
) -> bool:
    """Attempt one claimed delivery; HTTP runs outside the claim transaction."""
    delivery = (
        await db.execute(select(WebhookDelivery).where(WebhookDelivery.id == delivery_id))
    ).scalar_one_or_none()
    if delivery is None:
        return False
    hook = (
        await db.execute(select(Webhook).where(Webhook.id == delivery.webhook_id))
    ).scalar_one_or_none()
    if hook is None or not hook.enabled:
        delivery.status = "dead_letter"
        delivery.next_retry_at = None
        delivery.last_error_code = "hook_disabled"
        await db.commit()
        return False

    include_otp = OTP_WEBHOOK_OPT_IN_EVENT in [str(e) for e in (hook.events_json or [])]
    otp = (
        await _load_otp_for_delivery(
            db, settings=settings, user_id=delivery.user_id, message_id=delivery.message_id
        )
        if include_otp
        else None
    )
    try:
        primary_secret, previous_secret = await _webhook_secrets(
            db, settings=settings, secret_decryptor=secret_decryptor, hook=hook
        )
    except Exception:
        delivery.status = "dead_letter"
        delivery.next_retry_at = None
        delivery.last_error_code = "secret_unavailable"
        await db.commit()
        return False

    body = build_webhook_payload(
        event_id=str(delivery.outbox_event_id or delivery.id),
        event_type=delivery.event_type,
        message_id=str(delivery.message_id or ""),
        alias_id=str(delivery.alias_id) if delivery.alias_id else None,
        include_otp=include_otp and otp is not None,
        otp_code=otp[0] if otp else None,
        otp_status=otp[1] if otp else None,
        otp_confidence=otp[2] if otp else None,
    )
    headers = build_webhook_headers(
        webhook_id=str(delivery.id),
        body=body,
        primary_secret=primary_secret,
        previous_secret=previous_secret,
    )
    # End the read transaction before the HTTP call so a slow receiver
    # never holds DB locks/connections; the claim lease protects the row.
    await db.commit()
    kwargs: dict[str, Any] = {"url": hook.url, "body": body, "headers": headers}
    if resolver is not None:
        kwargs["resolver"] = resolver
    if transport is not None:
        kwargs["transport"] = transport
    result = await deliver_webhook(**kwargs)

    delivery = (
        await db.execute(select(WebhookDelivery).where(WebhookDelivery.id == delivery_id))
    ).scalar_one()
    delivery.attempts += 1
    delivery.http_status = result.http_status
    delivery.last_error_code = result.error_code
    if result.delivered:
        delivery.status = "delivered"
        delivery.next_retry_at = None
    else:
        next_retry = compute_next_retry_at(delivery.attempts, now=now)
        if delivery.attempts >= MAX_DELIVERY_ATTEMPTS or next_retry is None:
            delivery.status = "dead_letter"
            delivery.next_retry_at = None
        else:
            delivery.status = "retrying"
            delivery.next_retry_at = next_retry
        if result.error_code == "ssrf_blocked":
            hook_row = (
                await db.execute(select(Webhook).where(Webhook.id == delivery.webhook_id))
            ).scalar_one_or_none()
            if hook_row is not None:
                hook_row.enabled = False
                hook_row.disabled_reason = "ssrf_blocked"
    await db.commit()
    return True


async def dispatch_pending_outbox(
    db: AsyncSession,
    *,
    settings: Settings | None = None,
    secret_decryptor: Any | None = None,
    resolver: Any | None = None,
    transport: Any | None = None,
    now: datetime | None = None,
    limit: int = 100,
    notify: bool = True,
    push_transport: Any | None = None,
    telegram_transport: Any | None = None,
) -> int:
    """Publish pending outbox events and attempt every due delivery.

    Real worker semantics:
    - Pending ``OutboxEvent`` rows become ``WebhookDelivery`` rows (with the
      IDs needed to rebuild the payload) and are marked published in the
      same transaction, so concurrent dispatchers cannot duplicate them.
    - Due deliveries — first attempts, ``retrying`` rows whose backoff has
      elapsed, manual redeliveries, and expired ``delivering`` leases —
      are claimed with a conditional UPDATE lease, attempted over the
      SSRF-pinned transport outside any DB transaction, and rescheduled
      with the Standard Webhooks backoff until ``MAX_DELIVERY_ATTEMPTS``.
    - ``include_otp`` opt-in is honoured by decrypting the OTP at delivery
      time; the code is never stored on the delivery row or logged.
    - Push/Telegram alerts for newly published events are dispatched
      best-effort in the same run.

    Commits internally (claim/attempt phases); returns deliveries attempted.
    Runs under the system RLS role: it is cross-tenant by design and every
    query is still scoped by the event/delivery ``user_id``.
    """
    ref = now or datetime.now(UTC)
    if settings is None and secret_decryptor is None:
        settings = get_settings()
    await set_system_context(db)

    events = (
        (
            await db.execute(
                select(OutboxEvent)
                .where(OutboxEvent.status == "pending")
                .order_by(OutboxEvent.created_at.asc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    new_events: list[tuple[Any, str, Any, Any]] = []
    for event in events:
        payload_meta = event.payload_json or {}
        message_id = _parse_uuid_or_none(payload_meta.get("message_id"))
        alias_id = _parse_uuid_or_none(payload_meta.get("alias_id"))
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
        for hook in hooks:
            if not _hook_matches_event(hook, event.event_type):
                continue
            db.add(
                WebhookDelivery(
                    user_id=event.user_id,
                    webhook_id=hook.id,
                    event_type=event.event_type,
                    outbox_event_id=event.id,
                    message_id=message_id,
                    alias_id=alias_id,
                    status="pending",
                    attempts=0,
                    next_retry_at=ref,
                )
            )
        event.status = "published"
        event.attempts += 1
        event.published_at = ref
        new_events.append((event.user_id, event.event_type, message_id, alias_id))
    await db.commit()

    if notify and settings is not None:
        for user_id, event_type, message_id, alias_id in new_events:
            await dispatch_event_notifications(
                db,
                settings=settings,
                user_id=user_id,
                event_type=event_type,
                message_id=message_id,
                alias_id=alias_id,
                resolver=resolver,
                push_transport=push_transport,
                telegram_transport=telegram_transport,
            )
        if new_events:
            await db.commit()

    claimed = await _claim_due_deliveries(db, now=ref, limit=limit)
    attempted = 0
    for delivery_id in claimed:
        if await _attempt_delivery(
            db,
            delivery_id=delivery_id,
            settings=settings,
            secret_decryptor=secret_decryptor,
            resolver=resolver,
            transport=transport,
            now=ref,
        ):
            attempted += 1

    # Auto-disable hooks exceeding the dead-letter threshold.
    dead_rows = (
        await db.execute(
            select(WebhookDelivery.webhook_id, func.count(WebhookDelivery.id))
            .where(WebhookDelivery.status == "dead_letter")
            .group_by(WebhookDelivery.webhook_id)
            .having(func.count(WebhookDelivery.id) >= AUTO_DISABLE_FAILURE_THRESHOLD)
        )
    ).all()
    for hook_id, _count in dead_rows:
        hook = (await db.execute(select(Webhook).where(Webhook.id == hook_id))).scalar_one_or_none()
        if hook is not None and hook.enabled:
            hook.enabled = False
            hook.disabled_reason = "repeated_delivery_failures"
    if dead_rows:
        await db.commit()
    return attempted


def _parse_uuid_or_none(raw: Any) -> Any:
    if raw is None:
        return None
    try:
        from uuid import UUID

        return UUID(str(raw))
    except (ValueError, TypeError):
        return None


async def rollup_daily_usage(
    db: AsyncSession,
    *,
    period_key: str | None = None,
) -> int:
    """Compute per-user message counts for a UTC day period."""
    await set_system_context(db)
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


def build_taskiq_broker(redis_url: str | None) -> Any:
    """Create the TaskIQ broker: Redis when configured, in-memory for dev."""
    if redis_url:
        from taskiq_redis import ListQueueBroker

        return ListQueueBroker(url=redis_url)
    from taskiq import InMemoryBroker

    return InMemoryBroker()


async def run_outbox_worker_once(
    session_factory: async_sessionmaker[AsyncSession] | None = None,
    *,
    settings: Settings | None = None,
) -> dict[str, int]:
    """One dispatch cycle; the callable behind the TaskIQ task and loop."""
    cfg = settings or get_settings()
    engine = None
    factory = session_factory
    if factory is None:
        engine = build_engine(cfg.database_url)
        factory = build_session_factory(engine)
    try:
        async with factory() as db:
            attempted = await dispatch_pending_outbox(db, settings=cfg)
        return {"deliveries_attempted": attempted}
    finally:
        if engine is not None:
            await engine.dispose()


async def run_periodic_maintenance(
    session_factory: async_sessionmaker[AsyncSession] | None = None,
    *,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Maintenance cycle: expiry purge, retention, usage rollup, dispatch."""
    cfg = settings or get_settings()
    engine = None
    factory = session_factory
    if factory is None:
        engine = build_engine(cfg.database_url)
        factory = build_session_factory(engine)
    try:
        async with factory() as db:
            await set_system_context(db)
            expired = await purge_expired_temp_inboxes(db)
            cleanup = await run_retention_cleanup(db)
            rolled = await rollup_daily_usage(db)
            await db.commit()
            attempted = await dispatch_pending_outbox(db, settings=cfg)
        return {
            "expired_temp_inboxes": expired,
            **cleanup,
            "usage_users_rolled": rolled,
            "deliveries_attempted": attempted,
        }
    finally:
        if engine is not None:
            await engine.dispose()


# TaskIQ wiring: docker-compose runs `taskiq worker mailforge.tasks:broker`.
# Scheduling is external (cron/systemd timer enqueueing these tasks, or
# `python -m mailforge.tasks` loop below); tasks themselves are idempotent
# and lease-claimed, so overlapping runs are safe.
broker = build_taskiq_broker(get_settings().redis_url)


@broker.task(task_name="mailforge.dispatch_outbox")
async def dispatch_outbox_task() -> dict[str, int]:
    return await run_outbox_worker_once()


@broker.task(task_name="mailforge.periodic_maintenance")
async def periodic_maintenance_task() -> dict[str, Any]:
    return await run_periodic_maintenance()


async def _worker_loop(interval_seconds: float = 30.0) -> None:  # pragma: no cover
    """Zero-dependency scheduler loop: `python -m mailforge.tasks`."""
    import asyncio

    while True:
        try:
            result = await run_periodic_maintenance()
            log_event(logger, "maintenance_cycle", **result)
        except Exception as exc:  # never log payloads/secrets, type only
            log_event(logger, "maintenance_cycle_failed", error_type=type(exc).__name__)
        await asyncio.sleep(interval_seconds)


if __name__ == "__main__":  # pragma: no cover
    import asyncio
    import os

    asyncio.run(_worker_loop(float(os.environ.get("MF_WORKER_INTERVAL_SECONDS", "30"))))
