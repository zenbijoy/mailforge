"""Complete normalized reserved-name list synced with MailForge Lite.

Matches `mailforge/lite/worker/src/utils/reserved_names.ts` (187 names exact).
Stored lowercase ASCII. Matching checks exact base local-part (with `+tag`
stripped) AND folded form (with `.`, `-`, `_` removed) to block impersonation
variants without breaking legitimate random addresses via substring matching.
"""

from __future__ import annotations

import re

_FOLD_RE = re.compile(r"[._-]")

ROLE_SYSTEM_RFC_NAMES: tuple[str, ...] = (
    "abuse",
    "account",
    "accounts",
    "admin",
    "administrator",
    "alert",
    "alerts",
    "api",
    "app",
    "assets",
    "auth",
    "auto",
    "automated",
    "billing",
    "bounce",
    "bounces",
    "careers",
    "catchall",
    "cdn",
    "cert",
    "compliance",
    "console",
    "contact",
    "daemon",
    "dashboard",
    "demo",
    "dev",
    "devops",
    "dkim",
    "dmarc",
    "dns",
    "do-not-reply",
    "donotreply",
    "example",
    "feedback",
    "finance",
    "ftp",
    "graphql",
    "health",
    "help",
    "hostmaster",
    "hr",
    "imap",
    "info",
    "internal",
    "invoice",
    "invoices",
    "it",
    "jobs",
    "legal",
    "localhost",
    "login",
    "logout",
    "mail",
    "mailer-daemon",
    "media",
    "mx",
    "news",
    "newsletter",
    "noc",
    "no-reply",
    "nobody",
    "noreply",
    "notification",
    "notifications",
    "ns",
    "ns1",
    "ns2",
    "null",
    "official",
    "operator",
    "ops",
    "owner",
    "password",
    "payments",
    "phishing",
    "pop",
    "pop3",
    "portal",
    "postmaster",
    "press",
    "privacy",
    "prod",
    "public",
    "refunds",
    "report",
    "reports",
    "reset",
    "rest",
    "root",
    "safety",
    "sales",
    "security",
    "service",
    "services",
    "shared",
    "signin",
    "signup",
    "smtp",
    "soc",
    "spam",
    "spf",
    "ssl",
    "staff",
    "staging",
    "static",
    "status",
    "support",
    "sysadmin",
    "system",
    "team",
    "temp",
    "terms",
    "test",
    "tls",
    "trash",
    "trust",
    "updates",
    "verification",
    "verify",
    "webhook",
    "webhooks",
    "webmaster",
    "wildcard",
    "www",
)

PRODUCT_NAMES: tuple[str, ...] = (
    "mailforge",
    "mail-forge",
    "mailforgesupport",
    "mailforgeadmin",
    "cloudflare-temp-email",
)

BRAND_NAMES: tuple[str, ...] = (
    "amazon",
    "android",
    "anthropic",
    "apple",
    "aws",
    "azure",
    "binance",
    "bkash",
    "bracbank",
    "brevo",
    "chatgpt",
    "chrome",
    "claude",
    "cloudflare",
    "coinbase",
    "discord",
    "dutchbangla",
    "facebook",
    "gemini",
    "github",
    "gitlab",
    "gmail",
    "google",
    "hotmail",
    "icloud",
    "instagram",
    "linkedin",
    "mastercard",
    "meta",
    "microsoft",
    "nagad",
    "netflix",
    "office",
    "office365",
    "openai",
    "oracle",
    "outlook",
    "paypal",
    "reddit",
    "resend",
    "revolut",
    "rocket",
    "slack",
    "snapchat",
    "spotify",
    "stripe",
    "telegram",
    "threads",
    "tiktok",
    "twitter",
    "upay",
    "visa",
    "whatsapp",
    "wise",
    "x",
    "youtube",
    "zoom",
)

RESERVED_LOCAL_PARTS: frozenset[str] = frozenset(
    (*ROLE_SYSTEM_RFC_NAMES, *PRODUCT_NAMES, *BRAND_NAMES)
)


def fold_local_part(local_part: str) -> str:
    """Remove `.`, `-`, and `_` to detect impersonation variants."""
    return _FOLD_RE.sub("", local_part)


RESERVED_LOCAL_PARTS_FOLDED: frozenset[str] = frozenset(
    fold_local_part(name) for name in RESERVED_LOCAL_PARTS
)


def contains_non_ascii(value: str) -> bool:
    """Return True if any character has code point > 0x7F."""
    return any(ord(ch) > 0x7F for ch in value)


def strip_plus_tag(local_part: str) -> str:
    """Strip `+tag` suffix from a local-part."""
    plus_idx = local_part.find("+")
    return local_part[:plus_idx] if plus_idx >= 0 else local_part


def is_reserved_local_part(raw_local_part: str | None) -> bool:
    """Return True if local-part is reserved, empty, or contains non-ASCII chars.

    Checks exact lowercase value, `+tag`-stripped base local-part, and folded
    form (dots, hyphens, underscores removed).
    """
    if not isinstance(raw_local_part, str):
        return True
    trimmed = raw_local_part.strip()
    if not trimmed or contains_non_ascii(trimmed):
        return True
    lower = trimmed.lower()
    base_local_part = strip_plus_tag(lower)
    if not base_local_part:
        return True
    folded = fold_local_part(base_local_part)
    return (
        lower in RESERVED_LOCAL_PARTS
        or base_local_part in RESERVED_LOCAL_PARTS
        or folded in RESERVED_LOCAL_PARTS_FOLDED
    )


def assert_not_reserved_local_part(raw_local_part: str | None) -> None:
    """Raise ValueError if `raw_local_part` is reserved or non-ASCII."""
    if not isinstance(raw_local_part, str):
        raise ValueError("Name is reserved")
    trimmed = raw_local_part.strip()
    if not trimmed:
        raise ValueError("Name is required")
    if contains_non_ascii(trimmed):
        raise ValueError(f"Name[{trimmed}]is blocked (non-ASCII characters are not allowed)")
    if is_reserved_local_part(trimmed):
        raise ValueError(f"Name[{trimmed}]is blocked (reserved name)")
