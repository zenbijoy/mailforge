"""Typed dataclasses for MailForge /api/v1 responses.

Field names in ``from_dict`` follow the Core serializers in
``core/src/mailforge/api_v1.py`` (e.g. ``sender_address``, ``html_sanitized``,
``signing_secret``, ``key_prefix``, ``storage_used_bytes``). A few legacy
aliases are still accepted on read so older payloads keep parsing, and
matching read-only properties expose the Core names.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


def _as_dict(data: Any) -> dict[str, Any]:
    """Server payloads are untrusted shape-wise: never crash on non-dicts."""
    return data if isinstance(data, dict) else {}


def _opt_str(data: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        val = data.get(key)
        if val is not None:
            return val if isinstance(val, str) else str(val)
    return None


def _str(data: dict[str, Any], *keys: str, default: str = "") -> str:
    value = _opt_str(data, *keys)
    return default if value is None else value


def _opt_int(data: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        val = data.get(key)
        if val is None or isinstance(val, bool):
            continue
        try:
            return int(val)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            continue
    return None


def _int(data: dict[str, Any], key: str, default: int) -> int:
    value = _opt_int(data, key)
    return default if value is None else value


def _bool(data: dict[str, Any], key: str, default: bool = False) -> bool:
    val = data.get(key)
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() in ("true", "1", "yes")
    if isinstance(val, (int, float)):
        return val != 0
    return default


def _float(data: dict[str, Any], key: str, default: float = 0.0) -> float:
    val = data.get(key)
    if isinstance(val, bool):
        return default
    try:
        result = float(val)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default
    return result if result == result and abs(result) != float("inf") else default


@dataclass(frozen=True)
class Alias:
    id: str
    address: str
    kind: str = "permanent"
    status: str = "active"
    notes: str | None = None
    first_sender_domain: str | None = None
    expires_at: str | None = None
    local_part: str | None = None
    domain: str | None = None
    created_at: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Alias:
        data = _as_dict(data)
        return cls(
            id=_str(data, "id"),
            address=_str(data, "address", "address_normalized"),
            kind=_str(data, "kind", default="permanent"),
            status=_str(data, "status", default="active"),
            notes=_opt_str(data, "notes", "note"),
            first_sender_domain=_opt_str(data, "first_sender_domain"),
            expires_at=_opt_str(data, "expires_at"),
            local_part=_opt_str(data, "local_part"),
            domain=_opt_str(data, "domain"),
            created_at=_opt_str(data, "created_at"),
            raw=dict(data),
        )


@dataclass(frozen=True)
class TemporaryInbox:
    id: str
    address: str
    expires_at: str | None = None
    status: str = "active"
    notes: str | None = None
    created_at: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TemporaryInbox:
        data = _as_dict(data)
        return cls(
            id=_str(data, "id"),
            address=_str(data, "address", "address_normalized"),
            expires_at=_opt_str(data, "expires_at"),
            status=_str(data, "status", default="active"),
            notes=_opt_str(data, "notes", "note"),
            created_at=_opt_str(data, "created_at"),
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
    alias_id: str | None = None
    sender_domain: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def sender_address(self) -> str:
        """Core field name for :attr:`sender`."""
        return self.sender

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MessageSummary:
        data = _as_dict(data)
        return cls(
            id=_str(data, "id"),
            subject=_str(data, "subject"),
            sender=_str(data, "sender_address", "sender", "from_address"),
            recipient=_opt_str(data, "recipient", "to_address"),
            folder=_str(data, "folder", default="inbox"),
            is_read=_bool(data, "is_read"),
            received_at=_opt_str(data, "received_at", "created_at"),
            leak_flagged=_bool(data, "leak_flagged"),
            alias_id=_opt_str(data, "alias_id"),
            sender_domain=_opt_str(data, "sender_domain"),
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
    folder: str = "inbox"
    is_read: bool = False
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def sender_address(self) -> str:
        """Core field name for :attr:`sender`."""
        return self.sender

    @property
    def html_sanitized(self) -> str:
        """Core field name for :attr:`sanitized_html`."""
        return self.sanitized_html

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MessageDetail:
        data = _as_dict(data)
        raw_atts = data.get("attachments")
        atts = (
            [dict(item) for item in raw_atts if isinstance(item, dict)]
            if isinstance(raw_atts, list)
            else []
        )
        return cls(
            id=_str(data, "id"),
            subject=_str(data, "subject"),
            sender=_str(data, "sender_address", "sender", "from_address"),
            recipient=_opt_str(data, "recipient", "to_address"),
            text_plain=_str(data, "text_plain", "text"),
            sanitized_html=_str(data, "html_sanitized", "sanitized_html", "html"),
            attachments=atts,
            received_at=_opt_str(data, "received_at", "created_at"),
            folder=_str(data, "folder", default="inbox"),
            is_read=_bool(data, "is_read"),
            raw=dict(data),
        )


@dataclass(frozen=True)
class PaginatedMessages:
    items: list[MessageSummary]
    next_cursor: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PaginatedMessages:
        data = _as_dict(data)
        raw_items = data.get("items") or data.get("messages") or []
        if not isinstance(raw_items, list):
            raw_items = []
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
        data = _as_dict(data)
        return cls(
            detected=_bool(data, "detected", bool(data.get("code"))),
            code=_opt_str(data, "code"),
            confidence=_float(data, "confidence"),
            status=_str(data, "status", default="none"),
            message_id=_opt_str(data, "message_id"),
            sender=_opt_str(data, "sender", "sender_address"),
            subject=_opt_str(data, "subject"),
            untrusted_data=_bool(data, "untrusted_data", True),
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
    created_at: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def signing_secret(self) -> str | None:
        """Core field name for :attr:`secret` (shown once, on create/rotate)."""
        return self.secret

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Webhook:
        data = _as_dict(data)
        raw_events = data.get("events")
        events = [str(e) for e in raw_events] if isinstance(raw_events, list) else []
        return cls(
            id=_str(data, "id"),
            url=_str(data, "url"),
            events=events,
            include_otp=_bool(data, "include_otp"),
            enabled=_bool(data, "enabled", True),
            secret=_opt_str(data, "signing_secret", "secret"),
            created_at=_opt_str(data, "created_at"),
            raw=dict(data),
        )


@dataclass(frozen=True)
class WebhookDelivery:
    id: str
    status: str
    attempts: int = 0
    response_status: int | None = None
    created_at: str | None = None
    event_type: str | None = None
    last_error_code: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def http_status(self) -> int | None:
        """Core field name for :attr:`response_status`."""
        return self.response_status

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WebhookDelivery:
        data = _as_dict(data)
        return cls(
            id=_str(data, "id"),
            status=_str(data, "status"),
            attempts=_int(data, "attempts", 0),
            response_status=_opt_int(data, "http_status", "response_status"),
            created_at=_opt_str(data, "created_at"),
            event_type=_opt_str(data, "event_type"),
            last_error_code=_opt_str(data, "last_error_code"),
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
    name: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def key_prefix(self) -> str:
        """Core field name for :attr:`prefix`."""
        return self.prefix

    @property
    def key(self) -> str | None:
        """Core field name for :attr:`secret` (shown once, on create)."""
        return self.secret

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ApiKey:
        data = _as_dict(data)
        raw_scopes = data.get("scopes")
        scopes = [str(s) for s in raw_scopes] if isinstance(raw_scopes, list) else []
        return cls(
            id=_str(data, "id"),
            prefix=_str(data, "key_prefix", "prefix"),
            scopes=scopes,
            secret=_opt_str(data, "key", "secret", "token"),
            expires_at=_opt_str(data, "expires_at"),
            last_used_at=_opt_str(data, "last_used_at"),
            name=_opt_str(data, "name"),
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

    @property
    def storage_used_bytes(self) -> int:
        """Core field name for :attr:`storage_bytes_used`."""
        return self.storage_bytes_used

    @property
    def storage_limit_bytes(self) -> int:
        """Core field name for :attr:`storage_bytes_limit`."""
        return self.storage_bytes_limit

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> UsageSummary:
        data = _as_dict(data)
        return cls(
            aliases_used=_int(data, "aliases_used", 0),
            aliases_limit=_int(data, "aliases_limit", 100),
            temp_inboxes_used=_int(data, "temp_inboxes_used", 0),
            temp_inboxes_limit=_int(data, "temp_inboxes_limit", 3),
            storage_bytes_used=_opt_int(data, "storage_used_bytes", "storage_bytes_used") or 0,
            storage_bytes_limit=(
                _opt_int(data, "storage_limit_bytes", "storage_bytes_limit") or 50 * 1024 * 1024
            ),
            raw=dict(data),
        )
