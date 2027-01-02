"""Sync & async httpx clients for MailForge /api/v1 plus Standard Webhooks verification."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import math
import re
import time
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from mailforge_sdk.models import (
    Alias,
    ApiKey,
    MessageDetail,
    MessageSummary,
    OtpResult,
    PaginatedMessages,
    TemporaryInbox,
    UsageSummary,
    Webhook,
    WebhookDelivery,
)


class MailForgeAPIError(Exception):
    """Raised on non-2xx responses from the MailForge API (RFC 9457 problem+json aware)."""

    def __init__(
        self,
        status_code: int,
        message: str,
        *,
        title: str | None = None,
        error_type: str | None = None,
        detail: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.title = title
        self.error_type = error_type
        self.detail = detail


def _decode_webhook_secret(secret: str) -> bytes | None:
    if secret.startswith("whsec_"):
        try:
            return base64.b64decode(secret[len("whsec_") :], validate=True)
        except (binascii.Error, ValueError):
            return None
    return secret.encode()


def verify_webhook_signature(
    *,
    secret: str,
    payload: bytes | str,
    webhook_id: str,
    webhook_timestamp: str,
    webhook_signature: str,
    now_ts: int | None = None,
    max_skew_seconds: int = 300,
) -> bool:
    """Verify a Standard Webhooks signature header (`v1,<base64>`).

    Returns ``False`` (never raises) for malformed secrets, timestamps, or
    signatures. ``payload`` should be the exact raw request body; bytes are
    signed as-is, so non-UTF-8 bodies verify correctly.
    """
    if not secret or not webhook_id or not webhook_timestamp or not webhook_signature:
        return False
    if max_skew_seconds < 0:
        return False
    ts_str = webhook_timestamp.strip()
    # ASCII digits only, bounded length: str.isdigit() accepts unicode
    # digits (and int() raises on some), and unbounded digit strings hit
    # Python's int-conversion limit — a verifier must fail closed.
    if not re.fullmatch(r"[0-9]{1,12}", ts_str):
        return False
    current_ts = int(time.time()) if now_ts is None else int(now_ts)
    if abs(current_ts - int(ts_str)) > max_skew_seconds:
        return False

    key = _decode_webhook_secret(secret)
    if not key:
        return False
    body = payload if isinstance(payload, bytes) else payload.encode()
    signed_content = f"{webhook_id}.{ts_str}.".encode() + body
    expected_b64 = base64.b64encode(hmac.new(key, signed_content, hashlib.sha256).digest()).decode()
    expected = f"v1,{expected_b64}"

    return any(
        hmac.compare_digest(candidate.strip(), expected)
        for candidate in webhook_signature.split(" ")
        if candidate.strip()
    )


def _raise_for_status(response: httpx.Response) -> None:
    if 200 <= response.status_code < 300:
        return
    title: str | None = None
    error_type: str | None = None
    detail: str | None = None
    try:
        data = response.json()
        if isinstance(data, dict):
            title = data.get("title") if isinstance(data.get("title"), str) else None
            error_type = data.get("type") if isinstance(data.get("type"), str) else None
            detail = data.get("detail") if isinstance(data.get("detail"), str) else None
    except ValueError:
        detail = response.text[:300] or None
    message = detail or title or f"HTTP {response.status_code}"
    raise MailForgeAPIError(
        response.status_code,
        message,
        title=title,
        error_type=error_type,
        detail=detail,
    )


def _validate_header_value(value: str, name: str) -> str:
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{name} must not contain whitespace or control characters")
    return value


def _headers(api_key: str, idempotency_key: str | None = None) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Accept": "application/json",
    }
    if idempotency_key:
        headers["Idempotency-Key"] = _validate_header_value(idempotency_key, "idempotency_key")
    return headers


def _seg(value: str) -> str:
    """Quote one URL path segment so IDs cannot traverse to other endpoints."""
    return quote(str(value), safe="")


def _validate_config(base_url: str, api_key: str) -> str:
    if not base_url or not base_url.strip():
        raise ValueError("base_url is required")
    if not api_key or not api_key.strip():
        raise ValueError("api_key is required")
    _validate_header_value(api_key.strip(), "api_key")
    cleaned = base_url.strip().rstrip("/")
    parts = urlsplit(cleaned)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("base_url must be an http(s) URL with a host")
    if parts.username or parts.password:
        raise ValueError("base_url must not contain credentials")
    if parts.query or parts.fragment:
        raise ValueError("base_url must not contain a query string or fragment")
    return cleaned


def _validate_timeout(timeout: float) -> float:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a positive number of seconds")
    return float(timeout)


def _parse_json_response(resp: httpx.Response) -> Any:
    if resp.status_code == 204 or not resp.content:
        return None
    try:
        return resp.json()
    except ValueError:
        raise MailForgeAPIError(resp.status_code, "API returned a non-JSON response") from None


def _items(data: Any) -> list[Any]:
    if isinstance(data, dict):
        items = data.get("items", [])
        return items if isinstance(items, list) else []
    return data if isinstance(data, list) else []


def _clean(payload: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in payload.items() if v is not None}


class MailForgeClient:
    """Synchronous MailForge /api/v1 client."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = _validate_config(base_url, api_key)
        self._api_key = api_key.strip()
        self._timeout = _validate_timeout(timeout)
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=self._timeout,
            transport=transport,
            # Never route the API key through HTTP(S)_PROXY from the env.
            trust_env=False,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> MailForgeClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
        timeout: float | None = None,
    ) -> Any:
        resp = self._client.request(
            method,
            path,
            params=_clean(params or {}),
            json=json_body,
            headers=_headers(self._api_key, idempotency_key),
            timeout=self._timeout if timeout is None else timeout,
        )
        _raise_for_status(resp)
        return _parse_json_response(resp)

    # Aliases
    def create_alias(
        self,
        *,
        local_part: str | None = None,
        domain: str | None = None,
        notes: str | None = None,
        idempotency_key: str | None = None,
    ) -> Alias:
        payload = _clean({"local_part": local_part, "domain": domain, "notes": notes})
        return Alias.from_dict(
            self._request(
                "POST", "/api/v1/aliases", json_body=payload, idempotency_key=idempotency_key
            )
        )

    def list_aliases(self, *, limit: int | None = None) -> list[Alias]:
        data = self._request("GET", "/api/v1/aliases", params={"limit": limit})
        return [Alias.from_dict(item) for item in _items(data)]

    def get_alias(self, alias_id: str) -> Alias:
        return Alias.from_dict(self._request("GET", f"/api/v1/aliases/{_seg(alias_id)}"))

    def update_alias(
        self,
        alias_id: str,
        *,
        status: str | None = None,
        notes: str | None = None,
    ) -> Alias:
        payload = _clean({"status": status, "notes": notes})
        return Alias.from_dict(
            self._request("PATCH", f"/api/v1/aliases/{_seg(alias_id)}", json_body=payload)
        )

    def burn_alias(
        self, alias_id: str, *, replace: bool = False, tombstone: bool = True
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/aliases/{_seg(alias_id)}/burn",
            json_body={"replace": replace, "tombstone": tombstone},
        )

    def delete_alias(self, alias_id: str) -> None:
        self._request("DELETE", f"/api/v1/aliases/{_seg(alias_id)}")

    # Sender rules
    def create_sender_rule(
        self,
        alias_id: str,
        *,
        match_pattern: str,
        match_field: str | None = None,
        action: str | None = None,
        priority: int | None = None,
    ) -> dict[str, Any]:
        payload = _clean(
            {
                "match_pattern": match_pattern,
                "match_field": match_field,
                "action": action,
                "priority": priority,
            }
        )
        return self._request("POST", f"/api/v1/aliases/{_seg(alias_id)}/rules", json_body=payload)

    def list_sender_rules(self, alias_id: str) -> list[dict[str, Any]]:
        data = self._request("GET", f"/api/v1/aliases/{_seg(alias_id)}/rules")
        return _items(data)

    def delete_sender_rule(self, alias_id: str, rule_id: str) -> None:
        self._request("DELETE", f"/api/v1/aliases/{_seg(alias_id)}/rules/{_seg(rule_id)}")

    # Temporary inboxes
    def create_temporary_inbox(
        self,
        *,
        ttl_seconds: int = 86400,
        local_part: str | None = None,
        notes: str | None = None,
        idempotency_key: str | None = None,
    ) -> TemporaryInbox:
        payload = _clean({"ttl_seconds": ttl_seconds, "local_part": local_part, "notes": notes})
        return TemporaryInbox.from_dict(
            self._request(
                "POST",
                "/api/v1/temporary-inboxes",
                json_body=payload,
                idempotency_key=idempotency_key,
            )
        )

    def list_temporary_inboxes(self) -> list[TemporaryInbox]:
        data = self._request("GET", "/api/v1/temporary-inboxes")
        return [TemporaryInbox.from_dict(item) for item in _items(data)]

    def delete_temporary_inbox(self, inbox_id: str) -> None:
        self._request("DELETE", f"/api/v1/temporary-inboxes/{_seg(inbox_id)}")

    def list_temporary_inbox_messages(self, inbox_id: str) -> list[MessageSummary]:
        data = self._request("GET", f"/api/v1/temporary-inboxes/{_seg(inbox_id)}/messages")
        return [MessageSummary.from_dict(item) for item in _items(data)]

    def wait_for_otp(self, inbox_id: str, *, timeout: int = 30) -> OtpResult:
        capped = max(1, min(int(_validate_timeout(timeout)), 60))
        data = self._request(
            "GET",
            f"/api/v1/temporary-inboxes/{_seg(inbox_id)}/wait",
            params={"for": "otp", "timeout": capped},
            # Server may hold the request for the full wait; the HTTP
            # timeout must outlast it or long waits fail client-side.
            timeout=max(self._timeout, capped + 10.0),
        )
        return OtpResult.from_dict(data)

    # Messages & OTP
    def list_messages(
        self,
        *,
        folder: str | None = None,
        unread: bool | None = None,
        alias_id: str | None = None,
        inbox_id: str | None = None,
        q: str | None = None,
        cursor: str | None = None,
        limit: int = 20,
    ) -> PaginatedMessages:
        data = self._request(
            "GET",
            "/api/v1/messages",
            params={
                "folder": folder,
                "unread": unread,
                "alias_id": alias_id if alias_id is not None else inbox_id,
                "q": q,
                "cursor": cursor,
                "limit": limit,
            },
        )
        return PaginatedMessages.from_dict(data)

    def get_message(self, message_id: str) -> MessageDetail:
        return MessageDetail.from_dict(self._request("GET", f"/api/v1/messages/{_seg(message_id)}"))

    def update_message(
        self,
        message_id: str,
        *,
        is_read: bool | None = None,
        is_archived: bool | None = None,
        is_spam: bool | None = None,
        is_trash: bool | None = None,
        folder: str | None = None,
    ) -> MessageSummary:
        payload = _clean(
            {
                "is_read": is_read,
                "is_archived": is_archived,
                "is_spam": is_spam,
                "is_trash": is_trash,
                "folder": folder,
            }
        )
        return MessageSummary.from_dict(
            self._request("PATCH", f"/api/v1/messages/{_seg(message_id)}", json_body=payload)
        )

    def get_message_otp(self, message_id: str) -> OtpResult:
        return OtpResult.from_dict(self._request("GET", f"/api/v1/messages/{_seg(message_id)}/otp"))

    def list_otps(self, *, status: str | None = None, limit: int = 20) -> list[OtpResult]:
        data = self._request("GET", "/api/v1/otps", params={"status": status, "limit": limit})
        return [OtpResult.from_dict(item) for item in _items(data)]

    def delete_message(self, message_id: str) -> None:
        self._request("DELETE", f"/api/v1/messages/{_seg(message_id)}")

    # Webhooks
    def create_webhook(
        self,
        *,
        url: str,
        events: list[str],
        include_otp: bool = False,
    ) -> Webhook:
        return Webhook.from_dict(
            self._request(
                "POST",
                "/api/v1/webhooks",
                json_body={"url": url, "events": events, "include_otp": include_otp},
            )
        )

    def list_webhooks(self) -> list[Webhook]:
        data = self._request("GET", "/api/v1/webhooks")
        return [Webhook.from_dict(item) for item in _items(data)]

    def update_webhook(
        self,
        webhook_id: str,
        *,
        url: str | None = None,
        events: list[str] | None = None,
        enabled: bool | None = None,
        include_otp: bool | None = None,
    ) -> Webhook:
        payload = _clean(
            {"url": url, "events": events, "enabled": enabled, "include_otp": include_otp}
        )
        return Webhook.from_dict(
            self._request("PATCH", f"/api/v1/webhooks/{_seg(webhook_id)}", json_body=payload)
        )

    def rotate_webhook_secret(self, webhook_id: str) -> dict[str, Any]:
        """Rotate the signing secret; the new ``signing_secret`` is shown once."""
        return self._request("POST", f"/api/v1/webhooks/{_seg(webhook_id)}/rotate-secret")

    def list_webhook_deliveries(self, webhook_id: str) -> list[WebhookDelivery]:
        data = self._request("GET", f"/api/v1/webhooks/{_seg(webhook_id)}/deliveries")
        return [WebhookDelivery.from_dict(item) for item in _items(data)]

    def redeliver_webhook_delivery(self, webhook_id: str, delivery_id: str) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/webhooks/{_seg(webhook_id)}/deliveries/{_seg(delivery_id)}/redeliver",
        )

    def delete_webhook(self, webhook_id: str) -> None:
        self._request("DELETE", f"/api/v1/webhooks/{_seg(webhook_id)}")

    # API Keys
    def create_api_key(
        self,
        *,
        name: str,
        scopes: list[str],
        expires_in_days: int | None = 90,
    ) -> ApiKey:
        # Explicit null = key never expires (matches the API); omit by
        # relying on the default of 90 days.
        payload: dict[str, Any] = {
            "name": name,
            "scopes": scopes,
            "expires_in_days": expires_in_days,
        }
        return ApiKey.from_dict(self._request("POST", "/api/v1/api-keys", json_body=payload))

    def list_api_keys(self) -> list[ApiKey]:
        data = self._request("GET", "/api/v1/api-keys")
        return [ApiKey.from_dict(item) for item in _items(data)]

    def delete_api_key(self, key_id: str) -> None:
        self._request("DELETE", f"/api/v1/api-keys/{_seg(key_id)}")

    # Custom domains (aliases:read / aliases:write scopes)
    def create_domain(self, domain: str) -> dict[str, Any]:
        """Register a custom domain; response carries DNS verification records."""
        return self._request("POST", "/api/v1/domains", json_body={"domain": domain})

    def list_domains(self) -> list[dict[str, Any]]:
        data = self._request("GET", "/api/v1/domains")
        return [item for item in _items(data) if isinstance(item, dict)]

    def verify_domain(self, domain_id: str) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/domains/{_seg(domain_id)}/verify")

    def delete_domain(self, domain_id: str) -> None:
        self._request("DELETE", f"/api/v1/domains/{_seg(domain_id)}")

    def download_attachment(self, message_id: str, attachment_id: str) -> bytes:
        """Download attachment bytes (messages:read). Raises MailForgeAPIError
        with status 501 while Core retains attachment metadata only."""
        resp = self._client.request(
            "GET",
            f"/api/v1/messages/{_seg(message_id)}/attachments/{_seg(attachment_id)}",
            headers=_headers(self._api_key),
            timeout=self._timeout,
        )
        _raise_for_status(resp)
        return resp.content

    # Usage
    def get_usage(self) -> UsageSummary:
        return UsageSummary.from_dict(self._request("GET", "/api/v1/usage"))


class AsyncMailForgeClient:
    """Asynchronous MailForge /api/v1 client (same surface as the sync client)."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = _validate_config(base_url, api_key)
        self._api_key = api_key.strip()
        self._timeout = _validate_timeout(timeout)
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=self._timeout,
            transport=transport,
            # Never route the API key through HTTP(S)_PROXY from the env.
            trust_env=False,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> AsyncMailForgeClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
        timeout: float | None = None,
    ) -> Any:
        resp = await self._client.request(
            method,
            path,
            params=_clean(params or {}),
            json=json_body,
            headers=_headers(self._api_key, idempotency_key),
            timeout=self._timeout if timeout is None else timeout,
        )
        _raise_for_status(resp)
        return _parse_json_response(resp)

    async def create_alias(
        self,
        *,
        local_part: str | None = None,
        domain: str | None = None,
        notes: str | None = None,
        idempotency_key: str | None = None,
    ) -> Alias:
        payload = _clean({"local_part": local_part, "domain": domain, "notes": notes})
        return Alias.from_dict(
            await self._request(
                "POST", "/api/v1/aliases", json_body=payload, idempotency_key=idempotency_key
            )
        )

    async def list_aliases(self, *, limit: int | None = None) -> list[Alias]:
        data = await self._request("GET", "/api/v1/aliases", params={"limit": limit})
        return [Alias.from_dict(item) for item in _items(data)]

    async def get_alias(self, alias_id: str) -> Alias:
        return Alias.from_dict(await self._request("GET", f"/api/v1/aliases/{_seg(alias_id)}"))

    async def update_alias(
        self,
        alias_id: str,
        *,
        status: str | None = None,
        notes: str | None = None,
    ) -> Alias:
        payload = _clean({"status": status, "notes": notes})
        return Alias.from_dict(
            await self._request("PATCH", f"/api/v1/aliases/{_seg(alias_id)}", json_body=payload)
        )

    async def burn_alias(
        self, alias_id: str, *, replace: bool = False, tombstone: bool = True
    ) -> dict[str, Any]:
        return await self._request(
            "POST",
            f"/api/v1/aliases/{_seg(alias_id)}/burn",
            json_body={"replace": replace, "tombstone": tombstone},
        )

    async def delete_alias(self, alias_id: str) -> None:
        await self._request("DELETE", f"/api/v1/aliases/{_seg(alias_id)}")

    async def create_sender_rule(
        self,
        alias_id: str,
        *,
        match_pattern: str,
        match_field: str | None = None,
        action: str | None = None,
        priority: int | None = None,
    ) -> dict[str, Any]:
        payload = _clean(
            {
                "match_pattern": match_pattern,
                "match_field": match_field,
                "action": action,
                "priority": priority,
            }
        )
        return await self._request(
            "POST", f"/api/v1/aliases/{_seg(alias_id)}/rules", json_body=payload
        )

    async def list_sender_rules(self, alias_id: str) -> list[dict[str, Any]]:
        data = await self._request("GET", f"/api/v1/aliases/{_seg(alias_id)}/rules")
        return _items(data)

    async def delete_sender_rule(self, alias_id: str, rule_id: str) -> None:
        await self._request("DELETE", f"/api/v1/aliases/{_seg(alias_id)}/rules/{_seg(rule_id)}")

    async def create_temporary_inbox(
        self,
        *,
        ttl_seconds: int = 86400,
        local_part: str | None = None,
        notes: str | None = None,
        idempotency_key: str | None = None,
    ) -> TemporaryInbox:
        payload = _clean({"ttl_seconds": ttl_seconds, "local_part": local_part, "notes": notes})
        return TemporaryInbox.from_dict(
            await self._request(
                "POST",
                "/api/v1/temporary-inboxes",
                json_body=payload,
                idempotency_key=idempotency_key,
            )
        )

    async def list_temporary_inboxes(self) -> list[TemporaryInbox]:
        data = await self._request("GET", "/api/v1/temporary-inboxes")
        return [TemporaryInbox.from_dict(item) for item in _items(data)]

    async def delete_temporary_inbox(self, inbox_id: str) -> None:
        await self._request("DELETE", f"/api/v1/temporary-inboxes/{_seg(inbox_id)}")

    async def list_temporary_inbox_messages(self, inbox_id: str) -> list[MessageSummary]:
        data = await self._request("GET", f"/api/v1/temporary-inboxes/{_seg(inbox_id)}/messages")
        return [MessageSummary.from_dict(item) for item in _items(data)]

    async def wait_for_otp(self, inbox_id: str, *, timeout: int = 30) -> OtpResult:
        capped = max(1, min(int(_validate_timeout(timeout)), 60))
        data = await self._request(
            "GET",
            f"/api/v1/temporary-inboxes/{_seg(inbox_id)}/wait",
            params={"for": "otp", "timeout": capped},
            timeout=max(self._timeout, capped + 10.0),
        )
        return OtpResult.from_dict(data)

    async def list_messages(
        self,
        *,
        folder: str | None = None,
        unread: bool | None = None,
        alias_id: str | None = None,
        inbox_id: str | None = None,
        q: str | None = None,
        cursor: str | None = None,
        limit: int = 20,
    ) -> PaginatedMessages:
        data = await self._request(
            "GET",
            "/api/v1/messages",
            params={
                "folder": folder,
                "unread": unread,
                "alias_id": alias_id if alias_id is not None else inbox_id,
                "q": q,
                "cursor": cursor,
                "limit": limit,
            },
        )
        return PaginatedMessages.from_dict(data)

    async def get_message(self, message_id: str) -> MessageDetail:
        return MessageDetail.from_dict(
            await self._request("GET", f"/api/v1/messages/{_seg(message_id)}")
        )

    async def update_message(
        self,
        message_id: str,
        *,
        is_read: bool | None = None,
        is_archived: bool | None = None,
        is_spam: bool | None = None,
        is_trash: bool | None = None,
        folder: str | None = None,
    ) -> MessageSummary:
        payload = _clean(
            {
                "is_read": is_read,
                "is_archived": is_archived,
                "is_spam": is_spam,
                "is_trash": is_trash,
                "folder": folder,
            }
        )
        return MessageSummary.from_dict(
            await self._request("PATCH", f"/api/v1/messages/{_seg(message_id)}", json_body=payload)
        )

    async def get_message_otp(self, message_id: str) -> OtpResult:
        return OtpResult.from_dict(
            await self._request("GET", f"/api/v1/messages/{_seg(message_id)}/otp")
        )

    async def list_otps(self, *, status: str | None = None, limit: int = 20) -> list[OtpResult]:
        data = await self._request("GET", "/api/v1/otps", params={"status": status, "limit": limit})
        return [OtpResult.from_dict(item) for item in _items(data)]

    async def delete_message(self, message_id: str) -> None:
        await self._request("DELETE", f"/api/v1/messages/{_seg(message_id)}")

    async def create_webhook(
        self,
        *,
        url: str,
        events: list[str],
        include_otp: bool = False,
    ) -> Webhook:
        return Webhook.from_dict(
            await self._request(
                "POST",
                "/api/v1/webhooks",
                json_body={"url": url, "events": events, "include_otp": include_otp},
            )
        )

    async def list_webhooks(self) -> list[Webhook]:
        data = await self._request("GET", "/api/v1/webhooks")
        return [Webhook.from_dict(item) for item in _items(data)]

    async def update_webhook(
        self,
        webhook_id: str,
        *,
        url: str | None = None,
        events: list[str] | None = None,
        enabled: bool | None = None,
        include_otp: bool | None = None,
    ) -> Webhook:
        payload = _clean(
            {"url": url, "events": events, "enabled": enabled, "include_otp": include_otp}
        )
        return Webhook.from_dict(
            await self._request("PATCH", f"/api/v1/webhooks/{_seg(webhook_id)}", json_body=payload)
        )

    async def rotate_webhook_secret(self, webhook_id: str) -> dict[str, Any]:
        """Rotate the signing secret; the new ``signing_secret`` is shown once."""
        return await self._request("POST", f"/api/v1/webhooks/{_seg(webhook_id)}/rotate-secret")

    async def list_webhook_deliveries(self, webhook_id: str) -> list[WebhookDelivery]:
        data = await self._request("GET", f"/api/v1/webhooks/{_seg(webhook_id)}/deliveries")
        return [WebhookDelivery.from_dict(item) for item in _items(data)]

    async def redeliver_webhook_delivery(self, webhook_id: str, delivery_id: str) -> dict[str, Any]:
        return await self._request(
            "POST",
            f"/api/v1/webhooks/{_seg(webhook_id)}/deliveries/{_seg(delivery_id)}/redeliver",
        )

    async def delete_webhook(self, webhook_id: str) -> None:
        await self._request("DELETE", f"/api/v1/webhooks/{_seg(webhook_id)}")

    async def create_api_key(
        self,
        *,
        name: str,
        scopes: list[str],
        expires_in_days: int | None = 90,
    ) -> ApiKey:
        payload: dict[str, Any] = {
            "name": name,
            "scopes": scopes,
            "expires_in_days": expires_in_days,
        }
        return ApiKey.from_dict(await self._request("POST", "/api/v1/api-keys", json_body=payload))

    async def list_api_keys(self) -> list[ApiKey]:
        data = await self._request("GET", "/api/v1/api-keys")
        return [ApiKey.from_dict(item) for item in _items(data)]

    async def delete_api_key(self, key_id: str) -> None:
        await self._request("DELETE", f"/api/v1/api-keys/{_seg(key_id)}")

    async def create_domain(self, domain: str) -> dict[str, Any]:
        """Register a custom domain; response carries DNS verification records."""
        return await self._request("POST", "/api/v1/domains", json_body={"domain": domain})

    async def list_domains(self) -> list[dict[str, Any]]:
        data = await self._request("GET", "/api/v1/domains")
        return [item for item in _items(data) if isinstance(item, dict)]

    async def verify_domain(self, domain_id: str) -> dict[str, Any]:
        return await self._request("POST", f"/api/v1/domains/{_seg(domain_id)}/verify")

    async def delete_domain(self, domain_id: str) -> None:
        await self._request("DELETE", f"/api/v1/domains/{_seg(domain_id)}")

    async def download_attachment(self, message_id: str, attachment_id: str) -> bytes:
        """Download attachment bytes (messages:read); 501 while Core is metadata-only."""
        resp = await self._client.request(
            "GET",
            f"/api/v1/messages/{_seg(message_id)}/attachments/{_seg(attachment_id)}",
            headers=_headers(self._api_key),
            timeout=self._timeout,
        )
        _raise_for_status(resp)
        return resp.content

    async def get_usage(self) -> UsageSummary:
        return UsageSummary.from_dict(await self._request("GET", "/api/v1/usage"))
