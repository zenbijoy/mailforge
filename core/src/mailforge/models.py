"""SQLAlchemy 2.0 ORM models for all 23 MailForge Core entities.

Every tenant-scoped table carries ``user_id`` (FK -> users.id) and is protected
by PostgreSQL ``FORCE ROW LEVEL SECURITY`` in ``alembic/versions/0001_initial_rls.py``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from mailforge.db import Base
from mailforge.security import uuid7

JSONType = JSON().with_variant(JSONB, "postgresql")


def _utcnow() -> datetime:
    return datetime.now(UTC)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )


# List of tenant-scoped tables enforcing FORCE ROW LEVEL SECURITY on PostgreSQL.
TENANT_RLS_TABLES: tuple[str, ...] = (
    "user_profiles",
    "mailboxes",
    "email_aliases",
    "domains",
    "domain_verifications",
    "email_message_metadata",
    "message_contents",
    "attachment_metadata",
    "otp_detections",
    "sender_rules",
    "api_keys",
    "webhooks",
    "webhook_deliveries",
    "outbox_events",
    "subscriptions",
    "usage_records",
    "abuse_reports",
    "audit_logs",
    "user_sessions",
    "mfa_credentials",
    "mfa_recovery_codes",
    "push_subscriptions",
    "idempotency_keys",
    "telegram_subscriptions",
)


# 1. User
class User(Base, TimestampMixin):
    __tablename__ = "users"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    email_normalized: Mapped[str] = mapped_column(
        String(254), unique=True, nullable=False, index=True
    )
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    verification_token_hash: Mapped[str | None] = mapped_column(
        String(64), nullable=True, index=True
    )
    verification_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    reset_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    reset_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


# 2. UserProfile
class UserProfile(Base, TimestampMixin):
    __tablename__ = "user_profiles"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
        index=True,
    )
    display_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    locale: Mapped[str] = mapped_column(String(16), default="en", nullable=False)
    timezone: Mapped[str] = mapped_column(String(64), default="UTC", nullable=False)
    wrapped_dek: Mapped[str] = mapped_column(Text, nullable=False)
    dek_nonce: Mapped[str] = mapped_column(String(32), nullable=False)
    kek_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)


# 3. Mailbox
class Mailbox(Base, TimestampMixin):
    __tablename__ = "mailboxes"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), default="Primary", nullable=False)
    is_default: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    wrapped_dek: Mapped[str] = mapped_column(Text, nullable=False)
    dek_nonce: Mapped[str] = mapped_column(String(32), nullable=False)
    kek_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    storage_used_bytes: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)

    __table_args__ = (Index("ix_mailboxes_user_created", "user_id", "created_at"),)


# 4. EmailAlias
class EmailAlias(Base, TimestampMixin):
    __tablename__ = "email_aliases"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mailbox_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("mailboxes.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    address_normalized: Mapped[str] = mapped_column(
        String(320), unique=True, nullable=False, index=True
    )
    local_part: Mapped[str] = mapped_column(String(64), nullable=False)
    domain: Mapped[str] = mapped_column(String(255), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), default="permanent", nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="active", nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    first_sender_domain: Mapped[str | None] = mapped_column(String(255), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        CheckConstraint("kind IN ('permanent', 'temporary')", name="email_alias_kind"),
        CheckConstraint(
            "status IN ('active', 'disabled', 'expired', 'deleted')", name="email_alias_status"
        ),
        Index("ix_email_aliases_user_status_created", "user_id", "status", "created_at"),
        Index("ix_email_aliases_domain_local", "domain", "local_part"),
    )


# 5. AddressTombstone (permanent — NEVER purged, NEVER reused)
class AddressTombstone(Base, TimestampMixin):
    __tablename__ = "address_tombstones"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    address_normalized: Mapped[str] = mapped_column(
        String(320), unique=True, nullable=False, index=True
    )
    local_part: Mapped[str] = mapped_column(String(64), nullable=False)
    domain: Mapped[str] = mapped_column(String(255), nullable=False)
    source_alias_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reason: Mapped[str] = mapped_column(String(32), default="deleted", nullable=False)

    __table_args__ = (
        CheckConstraint(
            "reason IN ('deleted', 'expired', 'banned', 'reserved_migration')",
            name="tombstone_reason",
        ),
        Index("ix_address_tombstones_domain_local", "domain", "local_part"),
    )


# 6. Domain
class Domain(Base, TimestampMixin):
    __tablename__ = "domains"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(24), default="custom", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="pending", nullable=False)
    is_temp_domain: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    __table_args__ = (
        CheckConstraint("kind IN ('system', 'custom')", name="domain_kind"),
        CheckConstraint("status IN ('pending', 'verified', 'disabled')", name="domain_status"),
    )


# 7. DomainVerification
class DomainVerification(Base, TimestampMixin):
    __tablename__ = "domain_verifications"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    domain_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("domains.id", ondelete="CASCADE"), nullable=False, index=True
    )
    record_type: Mapped[str] = mapped_column(String(16), default="TXT", nullable=False)
    record_name: Mapped[str] = mapped_column(String(255), nullable=False)
    expected_value: Mapped[str] = mapped_column(String(512), nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="pending", nullable=False)


# 8. EmailMessageMetadata
class EmailMessageMetadata(Base, TimestampMixin):
    __tablename__ = "email_message_metadata"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mailbox_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("mailboxes.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    alias_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("email_aliases.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    rfc_message_id: Mapped[str | None] = mapped_column(String(512), nullable=True, index=True)
    sender_address: Mapped[str] = mapped_column(String(320), nullable=False)
    sender_domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    recipient_normalized: Mapped[str] = mapped_column(String(320), nullable=False)
    subject_preview: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    folder: Mapped[str] = mapped_column(String(24), default="inbox", nullable=False)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_archived: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_spam: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_trash: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    spf_result: Mapped[str | None] = mapped_column(String(32), nullable=True)
    dkim_result: Mapped[str | None] = mapped_column(String(32), nullable=True)
    dmarc_result: Mapped[str | None] = mapped_column(String(32), nullable=True)
    leak_flagged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )

    __table_args__ = (
        CheckConstraint("folder IN ('inbox', 'archive', 'spam', 'trash')", name="message_folder"),
        Index("ix_msg_meta_user_folder_received", "user_id", "folder", "received_at"),
        Index("ix_msg_meta_alias_received", "alias_id", "received_at"),
        Index("ix_msg_meta_user_sender_domain", "user_id", "sender_domain"),
    )


# 9. MessageContent (AES-256-GCM encrypted at rest)
class MessageContent(Base, TimestampMixin):
    __tablename__ = "message_contents"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    message_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("email_message_metadata.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
        index=True,
    )
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    nonce: Mapped[bytes] = mapped_column(LargeBinary(12), nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    content_type: Mapped[str] = mapped_column(
        String(64), default="application/json", nullable=False
    )


# 10. AttachmentMetadata
class AttachmentMetadata(Base, TimestampMixin):
    __tablename__ = "attachment_metadata"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    message_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("email_message_metadata.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    filename_sanitized: Mapped[str] = mapped_column(String(255), nullable=False)
    mime_type: Mapped[str] = mapped_column(
        String(127), default="application/octet-stream", nullable=False
    )
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256_hex: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    storage_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # Attachment body encrypted with the mailbox DEK (AES-256-GCM, AAD binds
    # user/message/attachment). NULL for legacy rows and for bodies over
    # the storage cap: download then stays an honest 501, never empty 200.
    content_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    content_nonce: Mapped[bytes | None] = mapped_column(LargeBinary(12), nullable=True)
    content_key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)


# 11. OtpDetection (code ciphertext encrypted with user DEK — never plaintext)
class OtpDetection(Base, TimestampMixin):
    __tablename__ = "otp_detections"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    message_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("email_message_metadata.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    code_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    code_nonce: Mapped[bytes | None] = mapped_column(LargeBinary(12), nullable=True)
    key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    signals_json: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)

    __table_args__ = (
        CheckConstraint("status IN ('confirmed', 'possible', 'none')", name="otp_status"),
        Index("ix_otp_user_status_created", "user_id", "status", "created_at"),
    )


# 12. SenderRule
class SenderRule(Base, TimestampMixin):
    __tablename__ = "sender_rules"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    alias_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("email_aliases.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    match_field: Mapped[str] = mapped_column(String(24), default="sender_domain", nullable=False)
    match_pattern: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(24), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False)

    __table_args__ = (
        CheckConstraint(
            "action IN ('allow', 'block', 'archive', 'spam', 'notify', 'webhook')",
            name="rule_action",
        ),
        Index("ix_sender_rules_user_priority", "user_id", "enabled", "priority"),
    )


# 13. InboundReceipt (idempotent dedupe on recipient_normalized + body_sha256)
class InboundReceipt(Base, TimestampMixin):
    __tablename__ = "inbound_receipts"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    recipient_normalized: Mapped[str] = mapped_column(String(320), nullable=False)
    body_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    sender_address: Mapped[str] = mapped_column(String(320), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="accepted", nullable=False)
    message_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)

    __table_args__ = (
        UniqueConstraint("recipient_normalized", "body_sha256", name="recipient_body_sha256"),
        Index("ix_inbound_receipts_created_at", "created_at"),
    )


# 14. ApiKey
class ApiKey(Base, TimestampMixin):
    __tablename__ = "api_keys"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    scopes_json: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (Index("ix_api_keys_user_revoked", "user_id", "revoked_at"),)


# 15. Webhook
class Webhook(Base, TimestampMixin):
    __tablename__ = "webhooks"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    url: Mapped[str] = mapped_column(String(1024), nullable=False)
    events_json: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    signing_secret_ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    signing_secret_nonce: Mapped[bytes] = mapped_column(LargeBinary(12), nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    disabled_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)


# 16. WebhookDelivery
class WebhookDelivery(Base, TimestampMixin):
    __tablename__ = "webhook_deliveries"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    webhook_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("webhooks.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    # Everything needed to rebuild the payload on retry/redeliver without
    # storing an OTP code in plaintext: the code is re-read (decrypted)
    # from otp_detections at delivery time only when the hook opted in.
    outbox_event_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), nullable=True, index=True
    )
    message_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True, index=True)
    alias_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="pending", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)

    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'delivering', 'delivered', 'retrying', 'dead_letter')",
            name="webhook_delivery_status",
        ),
        Index("ix_webhook_deliveries_status_retry", "status", "next_retry_at"),
    )


# 17. OutboxEvent
class OutboxEvent(Base, TimestampMixin):
    __tablename__ = "outbox_events"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="pending", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint("status IN ('pending', 'published', 'failed')", name="outbox_status"),
        Index("ix_outbox_events_status_created", "status", "created_at"),
    )


# 18. Subscription
class Subscription(Base, TimestampMixin):
    __tablename__ = "subscriptions"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
        index=True,
    )
    plan: Mapped[str] = mapped_column(String(32), default="free", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="active", nullable=False)
    alias_limit: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    storage_limit_bytes: Mapped[int] = mapped_column(
        BigInteger, default=100 * 1024 * 1024, nullable=False
    )
    current_period_end: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


# 19. UsageRecord
class UsageRecord(Base, TimestampMixin):
    __tablename__ = "usage_records"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    metric: Mapped[str] = mapped_column(String(64), nullable=False)
    period_key: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)

    __table_args__ = (
        UniqueConstraint("user_id", "metric", "period_key", name="usage_user_metric_period"),
        Index("ix_usage_records_user_period", "user_id", "period_key"),
    )


# 20. InviteCode
class InviteCode(Base, TimestampMixin):
    __tablename__ = "invite_codes"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    max_uses: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    uses_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


# 21. AbuseReport
class AbuseReport(Base, TimestampMixin):
    __tablename__ = "abuse_reports"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    reported_address: Mapped[str] = mapped_column(String(320), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    details: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="open", nullable=False)

    __table_args__ = (
        CheckConstraint(
            "status IN ('open', 'reviewing', 'resolved', 'dismissed')", name="abuse_status"
        ),
        Index("ix_abuse_reports_status_created", "status", "created_at"),
    )


# 22. AuditLog
class AuditLog(Base, TimestampMixin):
    __tablename__ = "audit_logs"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor_type: Mapped[str] = mapped_column(String(24), default="user", nullable=False)
    action: Mapped[str] = mapped_column(String(96), nullable=False, index=True)
    target_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)

    __table_args__ = (Index("ix_audit_logs_user_created", "user_id", "created_at"),)


# 23. UserSession (server-side cookie sessions — NO JWT refresh tokens)
class UserSession(Base, TimestampMixin):
    __tablename__ = "user_sessions"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    csrf_token: Mapped[str] = mapped_column(String(128), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_admin_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)

    __table_args__ = (Index("ix_user_sessions_user_expires", "user_id", "expires_at"),)


# 24. MfaCredential (TOTP secrets encrypted with mailbox/user DEK + replay counter)
class MfaCredential(Base, TimestampMixin):
    __tablename__ = "mfa_credentials"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kind: Mapped[str] = mapped_column(String(24), default="totp", nullable=False)
    label: Mapped[str] = mapped_column(String(120), default="Authenticator", nullable=False)
    secret_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    secret_nonce: Mapped[bytes | None] = mapped_column(LargeBinary(12), nullable=True)
    key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_used_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    # Optional WebAuthn credential storage
    webauthn_credential_id: Mapped[str | None] = mapped_column(
        String(512), unique=True, nullable=True
    )
    webauthn_public_key: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    webauthn_sign_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    __table_args__ = (
        CheckConstraint("kind IN ('totp', 'webauthn')", name="mfa_credential_kind"),
        Index("ix_mfa_credentials_user_kind", "user_id", "kind"),
    )


# 25. MfaRecoveryCode (single-use CSPRNG codes stored as SHA-256 hashes only)
class MfaRecoveryCode(Base, TimestampMixin):
    __tablename__ = "mfa_recovery_codes"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (UniqueConstraint("user_id", "code_hash", name="mfa_recovery_user_hash"),)


# 26. PushSubscription (opt-in Web Push endpoints, metadata-only default)
class PushSubscription(Base, TimestampMixin):
    __tablename__ = "push_subscriptions"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    endpoint: Mapped[str] = mapped_column(String(1024), unique=True, nullable=False)
    p256dh: Mapped[str] = mapped_column(String(255), nullable=False)
    # Legacy plaintext column: new subscriptions store "" here and keep the
    # auth secret AES-256-GCM-encrypted with the mailbox DEK below.
    # Pre-0003 rows are re-encrypted opportunistically on first dispatch.
    auth_secret: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    auth_secret_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    auth_secret_nonce: Mapped[bytes | None] = mapped_column(LargeBinary(12), nullable=True)
    auth_secret_key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    include_otp: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_error_status: Mapped[int | None] = mapped_column(Integer, nullable=True)

    __table_args__ = (Index("ix_push_subscriptions_user_enabled", "user_id", "enabled"),)


# 27. SystemSetting (operator kill switches — DB-backed, shared by all
# processes; not tenant data, so no RLS, but only app/system roles granted)
class SystemSetting(Base, TimestampMixin):
    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(96), primary_key=True)
    value_json: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)


# 28. IdempotencyKey (DB-backed replay store, tenant-scoped + RLS)
class IdempotencyKey(Base, TimestampMixin):
    __tablename__ = "idempotency_keys"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    route: Mapped[str] = mapped_column(String(128), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(255), nullable=False)
    payload_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    response_json: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        UniqueConstraint("user_id", "route", "idempotency_key", name="idempotency_user_route_key"),
        Index("ix_idempotency_keys_expires_at", "expires_at"),
    )


# 29. TelegramSubscription (opt-in receive-only alerts, tenant-scoped + RLS)
class TelegramSubscription(Base, TimestampMixin):
    __tablename__ = "telegram_subscriptions"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid7)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    chat_id: Mapped[str] = mapped_column(String(64), nullable=False)
    include_otp: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_error_status: Mapped[int | None] = mapped_column(Integer, nullable=True)

    __table_args__ = (
        UniqueConstraint("user_id", "chat_id", name="telegram_user_chat"),
        Index("ix_telegram_subscriptions_user_enabled", "user_id", "enabled"),
    )
