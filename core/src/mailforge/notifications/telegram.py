"""Opt-in receive-only Telegram alert adapter.

Strict rules:
- Posts ONLY to https://api.telegram.org/bot<token>/sendMessage (no arbitrary URLs).
- Masks bot token in every error/result string (never logs tokens or OTPs).
- Metadata-only by default; OTP included ONLY when `include_otp=True`.
- Never includes clickable auto-verify links or full email bodies.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass

import httpx

TELEGRAM_API_HOST = "https://api.telegram.org"
TELEGRAM_TIMEOUT_SECONDS = 5.0
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


@dataclass(frozen=True, slots=True)
class TelegramDeliveryResult:
    ok: bool
    status_code: int | None
    disable_chat: bool = False
    retry_after: int | None = None
    error_code: str | None = None
    error_detail: str | None = None


def _strip_controls(value: str | None, max_len: int = 80) -> str:
    if not value:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub(" ", str(value)).strip()
    return cleaned[:max_len]


def escape_telegram_html(value: str | None, max_len: int = 80) -> str:
    """Strip control characters and escape HTML entities for safe Telegram parse_mode=HTML."""
    return html.escape(_strip_controls(value, max_len=max_len), quote=True)


def mask_bot_token(text: str, bot_token: str) -> str:
    """Scrub a Telegram bot token from any diagnostic or error text."""
    if not text or not bot_token:
        return text
    return text.replace(bot_token, "***REDACTED***")


def build_telegram_message(
    *,
    alias_label: str,
    message_id: str,
    include_otp: bool = False,
    otp_code: str | None = None,
) -> str:
    """Build a safe HTML-formatted Telegram notification.

    Never sends full email bodies or verification links.
    Includes OTP code ONLY when `include_otp=True` is explicitly enabled.
    """
    safe_alias = escape_telegram_html(alias_label or "MailForge", max_len=64)
    safe_id = escape_telegram_html(message_id, max_len=64)
    lines = [
        "<b>New MailForge message</b>",
        f"Alias: <code>{safe_alias}</code>",
        f"Ref: <code>{safe_id}</code>",
    ]
    if include_otp and otp_code:
        safe_code = escape_telegram_html(otp_code, max_len=16)
        if safe_code:
            lines.append(f"Code (untrusted): <code>{safe_code}</code>")
    return "\n".join(lines)


def _extract_retry_after(resp: httpx.Response) -> int | None:
    header = resp.headers.get("Retry-After")
    if header and header.strip().isdigit():
        return int(header.strip())
    try:
        data = resp.json()
        params = data.get("parameters") if isinstance(data, dict) else None
        if isinstance(params, dict):
            ra = params.get("retry_after")
            if isinstance(ra, int) and ra >= 0:
                return ra
    except ValueError:
        pass
    return None


async def send_telegram_alert(
    bot_token: str,
    chat_id: str | int,
    *,
    alias_label: str,
    message_id: str,
    include_otp: bool = False,
    otp_code: str | None = None,
    client: httpx.AsyncClient | None = None,
    timeout: float = TELEGRAM_TIMEOUT_SECONDS,
    _api_base_override: str | None = None,
) -> TelegramDeliveryResult:
    """Send a metadata-only (or opt-in OTP) alert via Telegram Bot API."""
    token = (bot_token or "").strip()
    if not token or ":" not in token:
        return TelegramDeliveryResult(
            ok=False,
            status_code=None,
            error_code="INVALID_TOKEN",
            error_detail="Bot token is missing or malformed.",
        )

    base = TELEGRAM_API_HOST
    if _api_base_override is not None:
        base = _api_base_override.rstrip("/")
    url = f"{base}/bot{token}/sendMessage"
    payload = {
        "chat_id": str(chat_id),
        "text": build_telegram_message(
            alias_label=alias_label,
            message_id=message_id,
            include_otp=include_otp,
            otp_code=otp_code,
        ),
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }

    async def _do_post(http: httpx.AsyncClient) -> httpx.Response:
        return await http.post(url, json=payload, follow_redirects=False, timeout=timeout)

    try:
        if client is not None:
            resp = await _do_post(client)
        else:
            async with httpx.AsyncClient(
                follow_redirects=False, timeout=timeout, trust_env=False
            ) as http:
                resp = await _do_post(http)
    except httpx.TimeoutException as exc:
        return TelegramDeliveryResult(
            ok=False,
            status_code=None,
            error_code="TIMEOUT",
            error_detail=mask_bot_token(str(exc) or "Request timed out", token),
        )
    except httpx.HTTPError as exc:
        return TelegramDeliveryResult(
            ok=False,
            status_code=None,
            error_code="NETWORK_ERROR",
            error_detail=mask_bot_token(str(exc) or "Network error", token),
        )

    if 200 <= resp.status_code < 300:
        return TelegramDeliveryResult(ok=True, status_code=resp.status_code)
    if resp.status_code == 403:
        return TelegramDeliveryResult(
            ok=False,
            status_code=403,
            disable_chat=True,
            error_code="BOT_BLOCKED",
            error_detail=mask_bot_token("Bot blocked or chat forbidden", token),
        )
    if resp.status_code == 429:
        return TelegramDeliveryResult(
            ok=False,
            status_code=429,
            retry_after=_extract_retry_after(resp),
            error_code="RATE_LIMITED",
            error_detail=mask_bot_token("Telegram rate limit exceeded", token),
        )
    return TelegramDeliveryResult(
        ok=False,
        status_code=resp.status_code,
        error_code=f"HTTP_{resp.status_code}",
        error_detail=mask_bot_token(resp.text[:200], token),
    )
