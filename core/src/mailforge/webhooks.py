"""Standard Webhooks signing, strict SSRF guard, delivery & retry policy."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import random
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx

# Standard Webhooks retry schedule: 30s, 2m, 10m, 1h, 6h, 24h
RETRY_SCHEDULE_SECONDS: tuple[int, ...] = (30, 120, 600, 3600, 21600, 86400)
MAX_DELIVERY_ATTEMPTS = len(RETRY_SCHEDULE_SECONDS) + 1
WEBHOOK_TIMEOUT_SECONDS = 5.0
MAX_RESPONSE_BYTES = 16_384  # 16 KiB cap on webhook response body
AUTO_DISABLE_FAILURE_THRESHOLD = 10

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_TEST_NET_1 = ipaddress.ip_network("192.0.2.0/24")
_TEST_NET_2 = ipaddress.ip_network("198.51.100.0/24")
_TEST_NET_3 = ipaddress.ip_network("203.0.113.0/24")
_BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")
_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")
_SITE_LOCAL_NET = ipaddress.ip_network("fec0::/10")  # deprecated site-local; is_private misses it


class SSRFBlockedError(ValueError):
    """Raised when a webhook destination violates strict outbound SSRF rules."""


@dataclass(frozen=True, slots=True)
class ValidatedWebhookTarget:
    original_url: str
    hostname: str
    port: int
    pinned_ip: str
    path_and_query: str


@dataclass(frozen=True, slots=True)
class WebhookDispatchResult:
    delivered: bool
    http_status: int | None
    error_code: str | None


def is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Reject private, loopback, link-local, CGNAT, multicast, reserved, and mapped IPs."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return is_forbidden_ip(ip.ipv4_mapped)
        # Transition mechanisms embed an IPv4 destination; judge that address.
        if ip.sixtofour is not None and is_forbidden_ip(ip.sixtofour):
            return True
        if ip.teredo is not None and is_forbidden_ip(ip.teredo[1]):
            return True
        if ip in _NAT64_LOCAL_NET:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            return is_forbidden_ip(embedded)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        if (
            ip in _CGNAT_NET
            or ip in _TEST_NET_1
            or ip in _TEST_NET_2
            or ip in _TEST_NET_3
            or ip in _BENCHMARK_NET
        ):
            return True
    else:
        if ip in _NAT64_NET or ip in _SITE_LOCAL_NET:
            return True
    return False


def _resolve_host_ips(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str):
            raw_ip = sockaddr[0].split("%", 1)[0]
            if raw_ip not in ips:
                ips.append(raw_ip)
    return ips


def validate_webhook_url(
    url: str,
    *,
    resolver: Any = _resolve_host_ips,
) -> ValidatedWebhookTarget:
    """Strictly validate a webhook URL: HTTPS port 443 only, public IP only."""
    if not url or not isinstance(url, str):
        raise SSRFBlockedError("Webhook URL is required.")
    if len(url) > 1024:
        raise SSRFBlockedError("Webhook URL exceeds 1024 characters.")

    try:
        parts = urlsplit(url.strip())
        # Accessing .port raises ValueError for out-of-range/non-numeric ports.
        raw_port = parts.port
        username, password = parts.username, parts.password
        raw_hostname = parts.hostname
    except ValueError as exc:
        raise SSRFBlockedError("Webhook URL is malformed.") from exc
    if parts.scheme.lower() != "https":
        raise SSRFBlockedError("Webhook URL must use HTTPS.")
    if username or password:
        raise SSRFBlockedError("Webhook URL must not contain embedded credentials.")
    hostname = (raw_hostname or "").strip().lower().rstrip(".")
    if not hostname or "%" in hostname:
        raise SSRFBlockedError("Webhook URL must include a valid hostname.")
    if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(".local"):
        raise SSRFBlockedError("Loopback and local hostnames are blocked.")

    port = raw_port if raw_port is not None else 443
    if port != 443:
        raise SSRFBlockedError("Webhook URL must use port 443.")

    # Direct IP literal check first (avoids unnecessary DNS lookup).
    # SSRFBlockedError is a ValueError subclass, so it must not be caught
    # by the "not an IP literal" branch below.
    try:
        literal_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(
            hostname
        )
    except ValueError:
        literal_ip = None
    if literal_ip is not None:
        if is_forbidden_ip(literal_ip):
            raise SSRFBlockedError("Webhook IP address is forbidden.")
        resolved_ips = [str(literal_ip)]
    else:
        # Reject non-canonical numeric hosts (2130706433, 0x7f000001,
        # 0177.0.0.1) that some resolvers interpret as IPv4 addresses.
        if all(ch in "0123456789." for ch in hostname) or hostname.lower().startswith("0x"):
            raise SSRFBlockedError("Webhook hostname is a non-canonical IP address.")
        try:
            resolved_ips = list(resolver(hostname, port))
        except OSError as exc:
            raise SSRFBlockedError("Webhook hostname could not be resolved.") from exc

    if not resolved_ips:
        raise SSRFBlockedError("Webhook hostname resolved to no IP addresses.")

    for raw_ip in resolved_ips:
        try:
            parsed_ip = ipaddress.ip_address(raw_ip.split("%", 1)[0])
        except ValueError as exc:
            raise SSRFBlockedError("Webhook hostname resolved to invalid IP.") from exc
        if is_forbidden_ip(parsed_ip):
            raise SSRFBlockedError("Webhook destination resolves to a forbidden IP range.")

    path = parts.path or "/"
    path_and_query = f"{path}?{parts.query}" if parts.query else path
    return ValidatedWebhookTarget(
        original_url=url.strip(),
        hostname=hostname,
        port=443,
        pinned_ip=resolved_ips[0],
        path_and_query=path_and_query,
    )


def sign_standard_webhook(
    secret: str,
    webhook_id: str,
    timestamp: str,
    body: str,
) -> str:
    """Compute Standard Webhooks ``v1,<base64(HMAC-SHA256(secret, id.ts.body))>``."""
    raw_secret = secret.encode("utf-8")
    if secret.startswith("whsec_"):
        try:
            raw_secret = base64.b64decode(secret[len("whsec_") :])
        except ValueError:
            raw_secret = secret.encode("utf-8")
    signed_content = f"{webhook_id}.{timestamp}.{body}".encode()
    digest = hmac.new(raw_secret, signed_content, hashlib.sha256).digest()
    return f"v1,{base64.b64encode(digest).decode('ascii')}"


def build_webhook_headers(
    *,
    webhook_id: str,
    body: str,
    primary_secret: str,
    previous_secret: str | None = None,
    timestamp: int | None = None,
) -> dict[str, str]:
    """Build Standard Webhooks headers with optional secret-rotation overlap."""
    ts_str = str(int(time.time()) if timestamp is None else int(timestamp))
    signatures = [sign_standard_webhook(primary_secret, webhook_id, ts_str, body)]
    if previous_secret:
        signatures.append(sign_standard_webhook(previous_secret, webhook_id, ts_str, body))
    return {
        "Content-Type": "application/json",
        "webhook-id": webhook_id,
        "webhook-timestamp": ts_str,
        "webhook-signature": " ".join(signatures),
        "User-Agent": "MailForge-Webhooks/1.0",
    }


def verify_standard_webhook(
    *,
    secret: str,
    webhook_id: str,
    timestamp: str,
    body: str,
    signature_header: str,
    max_skew_seconds: int = 300,
    now_ts: int | None = None,
) -> bool:
    """Verify Standard Webhooks header (supports space-delimited rotated signatures)."""
    try:
        ts_val = int(timestamp)
    except (TypeError, ValueError):
        return False
    current = int(time.time()) if now_ts is None else now_ts
    if abs(current - ts_val) > max_skew_seconds:
        return False
    expected = sign_standard_webhook(secret, webhook_id, timestamp, body)
    return any(
        hmac.compare_digest(candidate.strip(), expected)
        for candidate in signature_header.split(" ")
        if candidate.strip()
    )


def build_webhook_payload(
    *,
    event_id: str,
    event_type: str,
    message_id: str,
    alias_id: str | None,
    include_otp: bool = False,
    otp_code: str | None = None,
    otp_status: str | None = None,
    otp_confidence: float | None = None,
) -> str:
    """Build minimal webhook payload carrying IDs only unless ``include_otp=True``."""
    data: dict[str, Any] = {
        "message_id": message_id,
        "alias_id": alias_id,
    }
    if include_otp and otp_code is not None:
        data["otp"] = {
            "code": otp_code,
            "status": otp_status,
            "confidence": otp_confidence,
            "untrusted_data": True,
        }
    envelope = {
        "id": event_id,
        "type": event_type,
        "timestamp": datetime.now(UTC).isoformat(),
        "data": data,
    }
    return json.dumps(envelope, separators=(",", ":"), ensure_ascii=True)


def compute_next_retry_at(attempt_number: int, *, now: datetime | None = None) -> datetime | None:
    """Return next retry time using 30s, 2m, 10m, 1h, 6h, 24h backoff (+10% jitter)."""
    idx = attempt_number - 1
    if idx < 0 or idx >= len(RETRY_SCHEDULE_SECONDS):
        return None
    base = RETRY_SCHEDULE_SECONDS[idx]
    jitter = random.SystemRandom().uniform(0, base * 0.1)
    ref = now or datetime.now(UTC)
    return ref + timedelta(seconds=base + jitter)


async def deliver_webhook(
    *,
    url: str,
    body: str,
    headers: dict[str, str],
    resolver: Any = _resolve_host_ips,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout_seconds: float = WEBHOOK_TIMEOUT_SECONDS,
) -> WebhookDispatchResult:
    """Deliver one webhook to a SSRF-validated pinned IP (no redirects, 5s timeout)."""
    try:
        target = validate_webhook_url(url, resolver=resolver)
    except SSRFBlockedError:
        return WebhookDispatchResult(delivered=False, http_status=None, error_code="ssrf_blocked")

    # Connect directly to the validated IP while preserving Host & TLS SNI hostname.
    ip_host = f"[{target.pinned_ip}]" if ":" in target.pinned_ip else target.pinned_ip
    pinned_url = f"https://{ip_host}:443{target.path_and_query}"
    req_headers = {**headers, "Host": target.hostname}

    extensions: dict[str, Any] = {"sni_hostname": target.hostname}
    client_kwargs: dict[str, Any] = {
        "follow_redirects": False,
        "trust_env": False,
        "timeout": httpx.Timeout(timeout_seconds),
    }
    if transport is not None:
        client_kwargs["transport"] = transport
    else:
        client_kwargs["verify"] = ssl.create_default_context()

    try:
        async with httpx.AsyncClient(**client_kwargs) as client:
            async with client.stream(
                "POST",
                pinned_url,
                content=body.encode("utf-8"),
                headers=req_headers,
                extensions=extensions,
            ) as resp:
                # Cap response read to avoid memory amplification.
                total = 0
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total >= MAX_RESPONSE_BYTES:
                        break
                if 300 <= resp.status_code < 400:
                    return WebhookDispatchResult(
                        delivered=False,
                        http_status=resp.status_code,
                        error_code="redirect_blocked",
                    )
                if 200 <= resp.status_code < 300:
                    return WebhookDispatchResult(
                        delivered=True,
                        http_status=resp.status_code,
                        error_code=None,
                    )
                return WebhookDispatchResult(
                    delivered=False,
                    http_status=resp.status_code,
                    error_code=f"http_{resp.status_code}",
                )
    except httpx.TimeoutException:
        return WebhookDispatchResult(delivered=False, http_status=None, error_code="timeout")
    except httpx.HTTPError:
        return WebhookDispatchResult(delivered=False, http_status=None, error_code="network_error")
