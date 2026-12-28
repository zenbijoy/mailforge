"""Sync & async httpx clients for MailForge /api/v1 plus Standard Webhooks verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
from typing import Any

import httpx

from mailforge_sdk.models import (
    Alias,
    ApiKey,
    MessageDetail,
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


def _decode_webhook_secret(secret: str) -> bytes:
    if secret.startswith("whsec_"):
        return base64.b64decode(secret[len("whsec_") :])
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
    """Verify a Standard Webhooks signature header (`v1,<base64>`)."""
    if not secret or not webhook_id or not webhook_timestamp or not webhook_signature:
        return False
    ts_str = webhook_timestamp.strip()
    if not ts_str.isdigit():
        return False
    current_ts = int(time.time()) if now_ts is None else int(now_ts)
    if abs(current_ts - int(ts_str)) > max_skew_seconds:
        return False

    body_str = payload.decode("utf-8") if isinstance(payload, bytes) else payload
    signed_content = f"{webhook_id}.{ts_str}.{body_str}".encode()
    key = _decode_webhook_secret(secret)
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
            title = data.get("title")
            error_type = data.get("type")
            detail = data.get("detail")
    except ValueError:
        detail = response.text[:300]
    message = detail or title or f"HTTP {response.status_code}"
    raise MailForgeAPIError(
        response.status_code,
        message,
        title=title,
        error_type=error_type,
        detail=detail,
    )


def _headers(api_key: str, idempotency_key: str | None = None) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Accept": "application/json",
    }
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    return headers


def _build_base_url(base_url: str) -> str:
    return base_url.rstrip("/")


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
        self.base_url = _build_base_url(base_url)
        self._api_key = api_key
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=timeout,
            transport=transport,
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
    ) -> Any:
        resp = self._client.request(
            method,
            path,
            params={k: v for k, v in (params or {}).items() if v is not None},
            json=json_body,
            headers=_headers(self._api_key, idempotency_key),
        )
        _raise_for_status(resp)
        if resp.status_code == 204 or not resp.content:
            return None
        return resp.json()

    # Aliases
    def create_alias(
        self,
        *,
        local_part: str | None = None,
        domain: str | None = None,
        notes: str | None = None,
        idempotency_key: str | None = None,
    ) -> Alias:
        payload: dict[str, Any] = {}
        if local_part is not None:
            payload["local_part"] = local_part
        if domain is not None:
            payload["domain"] = domain
        if notes is not None:
            payload["notes"] = notes
        return Alias.from_dict(
            self._request(
                "POST",
                "/api/v1/aliases",
                json_body=payload,
                idempotency_key=idempotency_key,
            )
        )

    def list_aliases(self) -> list[Alias]:
        data = self._request("GET", "/api/v1/aliases")
        items = data.get("items", data) if isinstance(data, dict) else data
        return [Alias.from_dict(item) for item in items]

    def get_alias(self, alias_id: str) -> Alias:
        return Alias.from_dict(self._request("GET", f"/api/v1/aliases/{alias_id}"))

    def burn_alias(self, alias_id: str, *, replace: bool = False) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/aliases/{alias_id}/burn",
            json_body={"replace": replace},
        )

    def delete_alias(self, alias_id: str) -> None:
        self._request("DELETE", f"/api/v1/aliases/{alias_id}")

    # Temporary inboxes
    def create_temporary_inbox(
        self,
        *,
        ttl_seconds: int = 86400,
        idempotency_key: str | None = None,
    ) -> TemporaryInbox:
        return TemporaryInbox.from_dict(
            self._request(
                "POST",
                "/api/v1/temporary-inboxes",
                json_body={"ttl_seconds": ttl_seconds},
                idempotency_key=idempotency_key,
            )
        )

    def list_temporary_inboxes(self) -> list[TemporaryInbox]:
        data = self._request("GET", "/api/v1/temporary-inboxes")
        items = data.get("items", data) if isinstance(data, dict) else data
        return [TemporaryInbox.from_dict(item) for item in items]

    def delete_temporary_inbox(self, inbox_id: str) -> None:
        self._request("DELETE", f"/api/v1/temporary-inboxes/{inbox_id}")

    def wait_for_otp(self, inbox_id: str, *, timeout: int = 30) -> OtpResult:
        capped = max(1, min(int(timeout), 60))
        data = self._request(
            "GET",
            f"/api/v1/temporary-inboxes/{inbox_id}/wait",
            params={"for": "otp", "timeout": capped},
        )
        return OtpResult.from_dict(data)

    # Messages & OTP
    def list_messages(
        self,
        *,
        folder: str | None = None,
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
                "alias_id": alias_id if alias_id is not None else inbox_id,
                "q": q,
                "cursor": cursor,
                "limit": limit,
            },
        )
        return PaginatedMessages.from_dict(data)

    def get_message(self, message_id: str) -> MessageDetail:
        return MessageDetail.from_dict(self._request("GET", f"/api/v1/messages/{message_id}"))

    def get_message_otp(self, message_id: str) -> OtpResult:
        return OtpResult.from_dict(self._request("GET", f"/api/v1/messages/{message_id}/otp"))

    def delete_message(self, message_id: str) -> None:
        self._request("DELETE", f"/api/v1/messages/{message_id}")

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
        items = data.get("items", data) if isinstance(data, dict) else data
        return [Webhook.from_dict(item) for item in items]

    def list_webhook_deliveries(self, webhook_id: str) -> list[WebhookDelivery]:
        data = self._request("GET", f"/api/v1/webhooks/{webhook_id}/deliveries")
        items = data.get("items", data) if isinstance(data, dict) else data
        return [WebhookDelivery.from_dict(item) for item in items]

    def delete_webhook(self, webhook_id: str) -> None:
        self._request("DELETE", f"/api/v1/webhooks/{webhook_id}")

    # API Keys
    def create_api_key(
        self,
        *,
        name: str,
        scopes: list[str],
        expires_in_days: int | None = 90,
    ) -> ApiKey:
        payload: dict[str, Any] = {"name": name, "scopes": scopes}
        if expires_in_days is not None:
            payload["expires_in_days"] = expires_in_days
        return ApiKey.from_dict(self._request("POST", "/api/v1/api-keys", json_body=payload))

    def list_api_keys(self) -> list[ApiKey]:
        data = self._request("GET", "/api/v1/api-keys")
        items = data.get("items", data) if isinstance(data, dict) else data
        return [ApiKey.from_dict(item) for item in items]

    def delete_api_key(self, key_id: str) -> None:
        self._request("DELETE", f"/api/v1/api-keys/{key_id}")

    # Usage
    def get_usage(self) -> UsageSummary:
        return UsageSummary.from_dict(self._request("GET", "/api/v1/usage"))


class AsyncMailForgeClient:
    """Asynchronous MailForge /api/v1 client."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = _build_base_url(base_url)
        self._api_key = api_key
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=timeout,
            transport=transport,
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
    ) -> Any:
        resp = await self._client.request(
            method,
            path,
            params={k: v for k, v in (params or {}).items() if v is not None},
            json=json_body,
            headers=_headers(self._api_key, idempotency_key),
        )
        _raise_for_status(resp)
        if resp.status_code == 204 or not resp.content:
            return None
        return resp.json()

    async def create_alias(
        self,
        *,
        local_part: str | None = None,
        domain: str | None = None,
        notes: str | None = None,
        idempotency_key: str | None = None,
    ) -> Alias:
        payload: dict[str, Any] = {}
        if local_part is not None:
            payload["local_part"] = local_part
        if domain is not None:
            payload["domain"] = domain
        if notes is not None:
            payload["notes"] = notes
        return Alias.from_dict(
            await self._request(
                "POST",
                "/api/v1/aliases",
                json_body=payload,
                idempotency_key=idempotency_key,
            )
        )

    async def list_aliases(self) -> list[Alias]:
        data = await self._request("GET", "/api/v1/aliases")
        items = data.get("items", data) if isinstance(data, dict) else data
        return [Alias.from_dict(item) for item in items]

    async def create_temporary_inbox(
        self,
        *,
        ttl_seconds: int = 86400,
        idempotency_key: str | None = None,
    ) -> TemporaryInbox:
        return TemporaryInbox.from_dict(
            await self._request(
                "POST",
                "/api/v1/temporary-inboxes",
                json_body={"ttl_seconds": ttl_seconds},
                idempotency_key=idempotency_key,
            )
        )

    async def wait_for_otp(self, inbox_id: str, *, timeout: int = 30) -> OtpResult:
        capped = max(1, min(int(timeout), 60))
        data = await self._request(
            "GET",
            f"/api/v1/temporary-inboxes/{inbox_id}/wait",
            params={"for": "otp", "timeout": capped},
        )
        return OtpResult.from_dict(data)

    async def list_messages(
        self,
        *,
        folder: str | None = None,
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
                "alias_id": alias_id if alias_id is not None else inbox_id,
                "q": q,
                "cursor": cursor,
                "limit": limit,
            },
        )
        return PaginatedMessages.from_dict(data)

    async def get_message_otp(self, message_id: str) -> OtpResult:
        return OtpResult.from_dict(
            await self._request("GET", f"/api/v1/messages/{message_id}/otp")
        )

    async def get_usage(self) -> UsageSummary:
        return UsageSummary.from_dict(await self._request("GET", "/api/v1/usage"))
