"""Opt-in Web Push notification adapter with SSRF guard and metadata-only default."""

from __future__ import annotations

import base64
import json
import os
import re
import time as _time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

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
    p256dh: str | None = None,
    auth_secret: str | None = None,
    vapid_private_key: str | None = None,
    vapid_subject: str = "mailto:postmaster@mailforge.example",
) -> PushDeliveryResult:
    """Deliver a privacy-safe Web Push notification to a validated endpoint.

    With ``vapid_private_key`` set (production), the payload is encrypted
    per RFC 8291 with the subscription's p256dh/auth keys and signed per
    RFC 8292; missing/invalid subscription keys fail closed. Without it
    the legacy plaintext-JSON body is sent — dispatch code must not use
    that mode in production (it is env-gated there)."""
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
    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    if vapid_private_key:
        if not p256dh or not auth_secret:
            return PushDeliveryResult(
                ok=False, status_code=None, error_code="MISSING_SUBSCRIPTION_KEYS"
            )
        try:
            body = encrypt_web_push_payload(plaintext, p256dh=p256dh, auth_secret=auth_secret)
            authorization = build_vapid_authorization(
                endpoint, private_key_value=vapid_private_key, subject=vapid_subject
            )
        except PushEndpointError:
            return PushDeliveryResult(
                ok=False, status_code=None, error_code="INVALID_SUBSCRIPTION_KEYS"
            )
        req_headers = {
            "Content-Type": "application/octet-stream",
            "Content-Encoding": "aes128gcm",
            "TTL": "300",
            "Urgency": "normal",
            "Authorization": authorization,
        }
    else:
        body = plaintext
        req_headers = {"Content-Type": "application/json", "TTL": "300"}
    if headers:
        req_headers.update(headers)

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


# ---------------------------------------------------------------------------
# VAPID (RFC 8292) + aes128gcm payload encryption (RFC 8291)
# ---------------------------------------------------------------------------

_PUSH_RECORD_SIZE = 4096
_MAX_PUSH_PLAINTEXT_BYTES = 3800


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    text = value.strip()
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def generate_vapid_keypair() -> tuple[str, str]:
    """Return (public_key_b64url, private_key_pem) for operator setup."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_raw = private_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return _b64url_encode(public_raw), private_pem


def _load_vapid_private_key(value: str) -> ec.EllipticCurvePrivateKey:
    """Load a VAPID private key from PEM or base64url raw scalar/DER."""
    text = value.strip()
    if "BEGIN" in text:
        key = serialization.load_pem_private_key(text.encode("ascii"), password=None)
    else:
        raw = _b64url_decode(text)
        if len(raw) == 32:
            key = ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP256R1())
        else:
            key = serialization.load_der_private_key(raw, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise PushEndpointError("VAPID private key must be an EC P-256 key.")
    return key


def vapid_public_key_b64url(private_key_value: str) -> str:
    private_key = _load_vapid_private_key(private_key_value)
    public_raw = private_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return _b64url_encode(public_raw)


def build_vapid_authorization(
    endpoint: str,
    *,
    private_key_value: str,
    subject: str,
    expires_in_seconds: int = 12 * 60 * 60,
    now_ts: int | None = None,
) -> str:
    """Build the RFC 8292 ``Authorization: vapid t=<jwt>, k=<public>`` header."""
    parts = urlsplit(endpoint)
    if parts.scheme != "https" or not parts.hostname:
        raise PushEndpointError("Push endpoint must be HTTPS for VAPID.")
    audience = f"https://{parts.hostname}"
    if parts.port and parts.port != 443:
        audience = f"{audience}:{parts.port}"
    private_key = _load_vapid_private_key(private_key_value)
    header = {"typ": "JWT", "alg": "ES256"}
    claims = {
        "aud": audience,
        "exp": int(now_ts if now_ts is not None else _time.time()) + expires_in_seconds,
        "sub": subject,
    }
    signing_input = ".".join(
        _b64url_encode(json.dumps(part, separators=(",", ":")).encode("utf-8"))
        for part in (header, claims)
    )
    der_signature = private_key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r_value, s_value = decode_dss_signature(der_signature)
    raw_signature = r_value.to_bytes(32, "big") + s_value.to_bytes(32, "big")
    jwt = f"{signing_input}.{_b64url_encode(raw_signature)}"
    return f"vapid t={jwt}, k={vapid_public_key_b64url(private_key_value)}"


def _hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def encrypt_web_push_payload(
    plaintext: bytes,
    *,
    p256dh: str,
    auth_secret: str,
) -> bytes:
    """Encrypt one push payload per RFC 8291 (aes128gcm, single record)."""
    if len(plaintext) > _MAX_PUSH_PLAINTEXT_BYTES:
        raise PushEndpointError("Push payload exceeds the single-record size cap.")
    try:
        ua_public_raw = _b64url_decode(p256dh)
        auth_raw = _b64url_decode(auth_secret)
        ua_public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_public_raw)
    except (ValueError, TypeError) as exc:
        raise PushEndpointError("Invalid push subscription keys.") from exc
    if len(auth_raw) != 16:
        raise PushEndpointError("Push auth secret must decode to 16 bytes.")

    ephemeral = ec.generate_private_key(ec.SECP256R1())
    as_public_raw = ephemeral.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    shared_secret = ephemeral.exchange(ec.ECDH(), ua_public)
    key_info = b"WebPush: info\x00" + ua_public_raw + as_public_raw
    ikm = _hkdf(auth_raw, shared_secret, key_info, 32)

    salt = os.urandom(16)
    cek = _hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = _hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)
    # Single final record: plaintext + 0x02 delimiter, no extra padding.
    ciphertext = AESGCM(cek).encrypt(nonce, plaintext + b"\x02", None)
    header = salt + _PUSH_RECORD_SIZE.to_bytes(4, "big") + bytes([len(as_public_raw)])
    return header + as_public_raw + ciphertext
