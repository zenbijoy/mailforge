"""Typed dataclasses for MailForge /api/v1 responses."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


def _opt_str(data: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        val = data.get(key)
        if val is not None:
            return str(val)
    return None


@dataclass(frozen=True)
class Alias:
    id: str
    address: str
    kind: str = "permanent"
    status: str = "active"
    notes: str | None = None
    first_sender_domain: str | None = None
    expires_at: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Alias:
        return cls(
            id=str(data.get("id", "")),
            address=str(data.get("address") or data.get("address_normalized", "")),
            kind=str(data.get("kind", "permanent")),
            status=str(data.get("status", "active")),
            notes=_opt_str(data, "notes", "note"),
            first_sender_domain=_opt_str(data, "first_sender_domain"),
            expires_at=_opt_str(data, "expires_at"),
            raw=dict(data),
        )


@dataclass(frozen=True)
class TemporaryInbox:
    id: str
    address: str
    expires_at: str | None = None
    status: str = "active"
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TemporaryInbox:
        return cls(
            id=str(data.get("id", "")),
            address=str(data.get("address") or data.get("address_normalized", "")),
            expires_at=_opt_str(data, "expires_at"),
            status=str(data.get("status", "active")),
            raw=dict(data),
        )


@dataclass(frozen=True)
class MessageSummary:
    id: str
    subject: str
    sender: str
    recipient: str | None = None
    folder: str = "inbox"
    is_read: bool = False
    received_at: str | None = None
    leak_flagged: bool = False
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MessageSummary:
        return cls(
            id=str(data.get("id", "")),
            subject=str(data.get("subject", "")),
            sender=str(data.get("sender") or data.get("from_address", "")),
            recipient=_opt_str(data, "recipient", "to_address"),
            folder=str(data.get("folder", "inbox")),
            is_read=bool(data.get("is_read", False)),
            received_at=_opt_str(data, "received_at", "created_at"),
            leak_flagged=bool(data.get("leak_flagged", False)),
            raw=dict(data),
        )


@dataclass(frozen=True)
class MessageDetail:
    id: str
    subject: str
    sender: str
    recipient: str | None = None
    text_plain: str = ""
    sanitized_html: str = ""
    attachments: list[dict[str, Any]] = field(default_factory=list)
    received_at: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MessageDetail:
        raw_atts = data.get("attachments")
        atts = [dict(item) for item in raw_atts] if isinstance(raw_atts, list) else []
        return cls(
            id=str(data.get("id", "")),
            subject=str(data.get("subject", "")),
            sender=str(data.get("sender") or data.get("from_address", "")),
            recipient=_opt_str(data, "recipient", "to_address"),
            text_plain=str(data.get("text_plain") or data.get("text", "")),
            sanitized_html=str(data.get("sanitized_html") or data.get("html", "")),
            attachments=atts,
            received_at=_opt_str(data, "received_at", "created_at"),
            raw=dict(data),
        )


@dataclass(frozen=True)
class PaginatedMessages:
    items: list[MessageSummary]
    next_cursor: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PaginatedMessages:
        raw_items = data.get("items") or data.get("messages") or []
        return cls(
            items=[MessageSummary.from_dict(item) for item in raw_items],
            next_cursor=_opt_str(data, "next_cursor", "cursor"),
        )


@dataclass(frozen=True)
class OtpResult:
    detected: bool
    code: str | None
    confidence: float
    status: str
    message_id: str | None = None
    sender: str | None = None
    subject: str | None = None
    untrusted_data: bool = True
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OtpResult:
        return cls(
            detected=bool(data.get("detected", bool(data.get("code")))),
            code=_opt_str(data, "code"),
            confidence=float(data.get("confidence", 0.0)),
            status=str(data.get("status", "none")),
            message_id=_opt_str(data, "message_id"),
            sender=_opt_str(data, "sender"),
            subject=_opt_str(data, "subject"),
            untrusted_data=bool(data.get("untrusted_data", True)),
            raw=dict(data),
        )


@dataclass(frozen=True)
class Webhook:
    id: str
    url: str
    events: list[str]
    include_otp: bool = False
    enabled: bool = True
    secret: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Webhook:
        raw_events = data.get("events")
        events = [str(e) for e in raw_events] if isinstance(raw_events, list) else []
        return cls(
            id=str(data.get("id", "")),
            url=str(data.get("url", "")),
            events=events,
            include_otp=bool(data.get("include_otp", False)),
            enabled=bool(data.get("enabled", True)),
            secret=_opt_str(data, "secret"),
            raw=dict(data),
        )


@dataclass(frozen=True)
class WebhookDelivery:
    id: str
    status: str
    attempts: int = 0
    response_status: int | None = None
    created_at: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WebhookDelivery:
        resp_status = data.get("response_status")
        return cls(
            id=str(data.get("id", "")),
            status=str(data.get("status", "")),
            attempts=int(data.get("attempts", 0)),
            response_status=int(resp_status) if resp_status is not None else None,
            created_at=_opt_str(data, "created_at"),
            raw=dict(data),
        )


@dataclass(frozen=True)
class ApiKey:
    id: str
    prefix: str
    scopes: list[str]
    secret: str | None = None
    expires_at: str | None = None
    last_used_at: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ApiKey:
        raw_scopes = data.get("scopes")
        scopes = [str(s) for s in raw_scopes] if isinstance(raw_scopes, list) else []
        return cls(
            id=str(data.get("id", "")),
            prefix=str(data.get("prefix", "")),
            scopes=scopes,
            secret=_opt_str(data, "key", "secret", "token"),
            expires_at=_opt_str(data, "expires_at"),
            last_used_at=_opt_str(data, "last_used_at"),
            raw=dict(data),
        )


@dataclass(frozen=True)
class UsageSummary:
    aliases_used: int = 0
    aliases_limit: int = 100
    temp_inboxes_used: int = 0
    temp_inboxes_limit: int = 3
    storage_bytes_used: int = 0
    storage_bytes_limit: int = 50 * 1024 * 1024
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> UsageSummary:
        return cls(
            aliases_used=int(data.get("aliases_used", 0)),
            aliases_limit=int(data.get("aliases_limit", 100)),
            temp_inboxes_used=int(data.get("temp_inboxes_used", 0)),
            temp_inboxes_limit=int(data.get("temp_inboxes_limit", 3)),
            storage_bytes_used=int(data.get("storage_bytes_used", 0)),
            storage_bytes_limit=int(data.get("storage_bytes_limit", 50 * 1024 * 1024)),
            raw=dict(data),
        )
