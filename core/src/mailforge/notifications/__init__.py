"""Opt-in privacy-preserving notification adapters (Web Push & Telegram)."""

from mailforge.notifications.telegram import (
    TELEGRAM_API_HOST,
    TelegramDeliveryResult,
    build_telegram_message,
    escape_telegram_html,
    mask_bot_token,
    send_telegram_alert,
)
from mailforge.notifications.web_push import (
    DEFAULT_PUSH_HOST_ALLOWLIST,
    PushDeliveryResult,
    PushEndpointError,
    build_web_push_payload,
    is_allowed_push_host,
    send_web_push,
    validate_push_endpoint,
)

__all__ = [
    "DEFAULT_PUSH_HOST_ALLOWLIST",
    "PushDeliveryResult",
    "PushEndpointError",
    "TELEGRAM_API_HOST",
    "TelegramDeliveryResult",
    "build_telegram_message",
    "build_web_push_payload",
    "escape_telegram_html",
    "is_allowed_push_host",
    "mask_bot_token",
    "send_telegram_alert",
    "send_web_push",
    "validate_push_endpoint",
]
