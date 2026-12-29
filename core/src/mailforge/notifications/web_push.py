"""Opt-in Web Push notification adapter with SSRF guard and metadata-only default."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from mailforge.webhooks import (
    SSRFBlockedError,
    ValidatedWebhookTarget,
    _resolve_host_ips,
    validate_webhook_url,
)

DEFAULT_PUSH_HOST_ALLOWLIST: tuple[str, ...] = (
    "fcm.googleapis.com",
    "android.googleapis.com",
    "updates.push.services.mozilla.com",
    "*.push.services.mozilla.com",
    "*.push.apple.com",
    "*.notify.windows.com",
)
PUSH_TIMEOUT_SECONDS = 5.0
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


class PushEndpointError(ValueError):
    """Raised when a Web Push subscription endpoint fails validation or SSRF checks."""


@dataclass(frozen=True, slots=True)
class PushDeliveryResult:
    ok: bool
    status_code: int | None
    gone: bool = False
    retry_after: int | None = None
    error_code: str | None = None


def _strip_controls(value: str | None, max_len: int = 80) -> str:
    if not value:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub(" ", str(value)).strip()
    return cleaned[:max_len]


def is_allowed_push_host(
    hostname: str,
    allowlist: Iterable[str] = DEFAULT_PUSH_HOST_ALLOWLIST,
) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return False
    for pattern in allowlist:
        rule = pattern.strip().lower().rstrip(".")
        if not rule:
            continue
        if rule.startswith("*."):
            suffix = rule[1:]  # ".example.com"
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
        elif host == rule:
            return True
    return False


def validate_push_endpoint(
    endpoint: str,
    *,
    allowlist: Iterable[str] = DEFAULT_PUSH_HOST_ALLOWLIST,
    resolver: Any = _resolve_host_ips,
) -> ValidatedWebhookTarget:
    """Validate Web Push subscription endpoint: strict HTTPS:443, public IP, host allowlist."""
    if not endpoint or not isinstance(endpoint, str):
        raise PushEndpointError("Push endpoint is required.")
    parts = urlsplit(endpoint.strip())
    hostname = (parts.hostname or "").strip().lower().rstrip(".")
    if not hostname or not is_allowed_push_host(hostname, allowlist):
        raise PushEndpointError("Push endpoint host is not on the allowlist.")
    try:
        return validate_webhook_url(endpoint, resolver=resolver)
    except SSRFBlockedError as exc:
        raise PushEndpointError(str(exc)) from exc


def build_web_push_payload(
    *,
    message_id: str,
    alias_label: str,
    include_otp: bool = False,
    otp_code: str | None = None,
) -> dict[str, Any]:
    """Build a privacy-safe Web Push payload.

    By default sends ONLY metadata (never body or OTP code).
    OTP code is included ONLY when `include_otp=True` is explicitly opted in.
    """
    safe_alias = _strip_controls(alias_label, max_len=64) or "MailForge"
    safe_msg_id = _strip_controls(message_id, max_len=128)
    payload: dict[str, Any] = {
        "title": "New message arrived",
        "body": f"New message for {safe_alias}",
        "alias_label": safe_alias,
        "message_id": safe_msg_id,
    }
    if include_otp and otp_code:
        safe_code = _strip_controls(otp_code, max_len=16)
        if safe_code:
            payload["otp_code"] = safe_code
            payload["untrusted_data"] = True
    return payload


def _parse_retry_after(header_value: str | None) -> int | None:
    if not header_value:
        return None
    raw = header_value.strip()
    return int(raw) if raw.isdigit() else None


async def send_web_push(
    endpoint: str,
    *,
    message_id: str,
    alias_label: str,
    include_otp: bool = False,
    otp_code: str | None = None,
    allowlist: Iterable[str] = DEFAULT_PUSH_HOST_ALLOWLIST,
    resolver: Any = _resolve_host_ips,
    headers: dict[str, str] | None = None,
    client: httpx.AsyncClient | None = None,
    timeout: float = PUSH_TIMEOUT_SECONDS,
) -> PushDeliveryResult:
    """Deliver a privacy-safe Web Push notification to a validated subscription endpoint."""
    try:
        target = validate_push_endpoint(endpoint, allowlist=allowlist, resolver=resolver)
    except PushEndpointError:
        return PushDeliveryResult(ok=False, status_code=None, error_code="INVALID_ENDPOINT")

    payload = build_web_push_payload(
        message_id=message_id,
        alias_label=alias_label,
        include_otp=include_otp,
        otp_code=otp_code,
    )
    req_headers = {"Content-Type": "application/json", "TTL": "300"}
    if headers:
        req_headers.update(headers)
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()

    ip_host = f"[{target.pinned_ip}]" if ":" in target.pinned_ip else target.pinned_ip
    pinned_url = f"https://{ip_host}:443{target.path_and_query}"
    pinned_headers = {**req_headers, "Host": target.hostname}

    async def _do_post(http: httpx.AsyncClient) -> httpx.Response:
        return await http.post(
            pinned_url,
            content=body,
            headers=pinned_headers,
            follow_redirects=False,
            timeout=timeout,
            extensions={"sni_hostname": target.hostname},
        )

    try:
        if client is not None:
            resp = await _do_post(client)
        else:
            async with httpx.AsyncClient(
                follow_redirects=False, timeout=timeout, trust_env=False
            ) as http:
                resp = await _do_post(http)
    except httpx.TimeoutException:
        return PushDeliveryResult(ok=False, status_code=None, error_code="TIMEOUT")
    except httpx.HTTPError:
        return PushDeliveryResult(ok=False, status_code=None, error_code="NETWORK_ERROR")

    if 200 <= resp.status_code < 300:
        return PushDeliveryResult(ok=True, status_code=resp.status_code)
    if resp.status_code in (404, 410):
        return PushDeliveryResult(
            ok=False,
            status_code=resp.status_code,
            gone=True,
            error_code="SUBSCRIPTION_GONE",
        )
    if resp.status_code == 429:
        return PushDeliveryResult(
            ok=False,
            status_code=429,
            retry_after=_parse_retry_after(resp.headers.get("Retry-After")),
            error_code="RATE_LIMITED",
        )
    return PushDeliveryResult(
        ok=False,
        status_code=resp.status_code,
        error_code=f"HTTP_{resp.status_code}",
    )
