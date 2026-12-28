"""Pure-Python OTP and verification-link extraction engine (no network, no logging)."""

from .detector import (
    CONFIRMED_THRESHOLD,
    POSSIBLE_THRESHOLD,
    OtpResult,
    extract_otp,
    extract_verification_links,
)
from .normalizer import (
    extract_visible_text,
    normalize_digits,
    strip_hidden_html,
)

__all__ = [
    "CONFIRMED_THRESHOLD",
    "POSSIBLE_THRESHOLD",
    "OtpResult",
    "extract_otp",
    "extract_verification_links",
    "extract_visible_text",
    "normalize_digits",
    "strip_hidden_html",
]
