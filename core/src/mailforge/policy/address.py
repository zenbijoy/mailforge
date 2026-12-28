"""Pure-Python address normalization, 40-bit random names, `+tag`, and expiry policy."""

from __future__ import annotations

import base64
import re
import secrets
from collections.abc import Collection
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from .reserved_names import (
    assert_not_reserved_local_part,
    contains_non_ascii,
    is_reserved_local_part,
)

MAX_LOCAL_PART_LENGTH = 64
MAX_EMAIL_LENGTH = 254
MIN_RANDOM_BYTES = 5  # 40 bits CSPRNG entropy minimum

MIN_TEMP_TTL_SECONDS = 300        # 5 minutes
DEFAULT_TEMP_TTL_SECONDS = 86400  # 24 hours
MAX_TEMP_TTL_SECONDS = 604800     # 7 days

_LOCAL_PART_RE = re.compile(r"^[a-z0-9._+-]+$")
_BASE_LOCAL_RE = re.compile(r"^[a-z0-9._-]+$")
_TAG_RE = re.compile(r"^[a-z0-9._-]+$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class AddressPolicyError(ValueError):
    """Raised when an email address, local-part, tag, or expiry violates policy."""


@dataclass(frozen=True, slots=True)
class NormalizedAddress:
    """Canonical representation of an email address."""

    raw: str
    local_part: str
    base_local_part: str
    tag: str | None
    domain: str
    full_normalized: str
    canonical_normalized: str


def _validate_domain(raw_domain: str) -> str:
    domain = raw_domain.strip().lower().rstrip(".")
    if not domain or len(domain) > 253 or contains_non_ascii(domain):
        raise AddressPolicyError("Invalid or non-ASCII domain")
    labels = domain.split(".")
    if len(labels) < 2:
        raise AddressPolicyError("Domain must contain at least one dot")
    for label in labels:
        if not _DOMAIN_LABEL_RE.fullmatch(label):
            raise AddressPolicyError(f"Invalid domain label: {label!r}")
    return domain


def normalize_email_address(
    raw: str,
    *,
    allowed_domains: Collection[str] | None = None,
) -> NormalizedAddress:
    """Normalize an email address with ASCII-only local-part enforcement."""
    if not isinstance(raw, str):
        raise AddressPolicyError("Email address must be a string")
    trimmed = raw.strip()
    if not trimmed:
        raise AddressPolicyError("Email address is required")
    if trimmed.count("@") != 1:
        raise AddressPolicyError("Email address must contain exactly one '@'")

    raw_local, raw_domain = trimmed.split("@", 1)
    if not raw_local or not raw_domain:
        raise AddressPolicyError("Email address must have non-empty local and domain parts")
    if contains_non_ascii(raw_local):
        raise AddressPolicyError("Local-part must be ASCII-only")

    local_part = raw_local.lower()
    if len(local_part) > MAX_LOCAL_PART_LENGTH:
        raise AddressPolicyError(f"Local-part exceeds {MAX_LOCAL_PART_LENGTH} characters")
    if not _LOCAL_PART_RE.fullmatch(local_part):
        raise AddressPolicyError("Local-part contains disallowed characters")

    plus_idx = local_part.find("+")
    if plus_idx >= 0:
        base_local_part = local_part[:plus_idx]
        tag: str | None = local_part[plus_idx + 1 :]
        if not base_local_part:
            raise AddressPolicyError("Local-part before '+' cannot be empty")
        if "+" in tag:
            raise AddressPolicyError("Multiple '+' delimiters are not allowed")
        if tag and not _TAG_RE.fullmatch(tag):
            raise AddressPolicyError("Plus-tag contains disallowed characters")
    else:
        base_local_part = local_part
        tag = None

    if (
        base_local_part.startswith(".")
        or base_local_part.endswith(".")
        or ".." in base_local_part
    ):
        raise AddressPolicyError("Local-part has invalid dot placement")

    domain = _validate_domain(raw_domain)
    if allowed_domains is not None:
        allowed_normalized = {d.strip().lower().rstrip(".") for d in allowed_domains}
        if domain not in allowed_normalized:
            raise AddressPolicyError(f"Domain '{domain}' is not allowed")

    full_normalized = f"{local_part}@{domain}"
    if len(full_normalized) > MAX_EMAIL_LENGTH:
        raise AddressPolicyError(f"Email address exceeds {MAX_EMAIL_LENGTH} characters")

    canonical_normalized = f"{base_local_part}@{domain}"
    return NormalizedAddress(
        raw=trimmed,
        local_part=local_part,
        base_local_part=base_local_part,
        tag=tag,
        domain=domain,
        full_normalized=full_normalized,
        canonical_normalized=canonical_normalized,
    )


def validate_custom_local_part(
    raw_local_part: str,
    *,
    prefix: str = "",
) -> str:
    """Validate a custom ASCII local-part and block reserved names pre- and post-prefix."""
    if not isinstance(raw_local_part, str):
        raise AddressPolicyError("Local-part must be a string")
    trimmed = raw_local_part.strip()
    if not trimmed:
        raise AddressPolicyError("Local-part is required")
    if contains_non_ascii(trimmed):
        raise AddressPolicyError("Local-part must be ASCII-only")

    try:
        assert_not_reserved_local_part(trimmed)
    except ValueError as exc:
        raise AddressPolicyError(str(exc)) from exc

    local_part = trimmed.lower()
    if "+" in local_part:
        raise AddressPolicyError("Custom alias local-part cannot contain '+'")
    if not _BASE_LOCAL_RE.fullmatch(local_part):
        raise AddressPolicyError("Local-part contains disallowed characters")
    if local_part.startswith(".") or local_part.endswith(".") or ".." in local_part:
        raise AddressPolicyError("Local-part has invalid dot placement")

    if prefix:
        prefix_clean = prefix.strip().lower()
        if contains_non_ascii(prefix_clean) or not _BASE_LOCAL_RE.fullmatch(prefix_clean):
            raise AddressPolicyError("Prefix contains disallowed characters")
        combined = f"{prefix_clean}{local_part}"
    else:
        combined = local_part

    if len(combined) > MAX_LOCAL_PART_LENGTH:
        raise AddressPolicyError(f"Local-part exceeds {MAX_LOCAL_PART_LENGTH} characters")
    if combined.startswith(".") or combined.endswith(".") or ".." in combined:
        raise AddressPolicyError("Prefixed local-part has invalid dot placement")

    try:
        assert_not_reserved_local_part(combined)
    except ValueError as exc:
        raise AddressPolicyError(str(exc)) from exc

    return combined


def generate_random_local_part(
    *,
    num_bytes: int = MIN_RANDOM_BYTES,
    prefix: str = "",
    max_attempts: int = 32,
) -> str:
    """Generate a CSPRNG base32 lowercase local-part with >= 40 bits of entropy."""
    if num_bytes < MIN_RANDOM_BYTES:
        raise AddressPolicyError(
            f"Random local-part requires at least {MIN_RANDOM_BYTES} bytes (40 bits)"
        )
    prefix_clean = prefix.strip().lower()
    if prefix_clean and (
        contains_non_ascii(prefix_clean) or not _BASE_LOCAL_RE.fullmatch(prefix_clean)
    ):
        raise AddressPolicyError("Prefix contains disallowed characters")

    for _ in range(max_attempts):
        token = base64.b32encode(secrets.token_bytes(num_bytes)).decode("ascii").rstrip("=").lower()
        candidate = f"{prefix_clean}{token}" if prefix_clean else token
        if len(candidate) > MAX_LOCAL_PART_LENGTH:
            raise AddressPolicyError(f"Generated local-part exceeds {MAX_LOCAL_PART_LENGTH} chars")
        if not is_reserved_local_part(candidate):
            return candidate
    raise AddressPolicyError("Could not generate a non-reserved random local-part")


def route_plus_tag(
    base_address: str,
    tag: str,
    *,
    allowed_domains: Collection[str] | None = None,
) -> str:
    """Build a `+tag` variant for an existing base address."""
    parsed = normalize_email_address(base_address, allowed_domains=allowed_domains)
    if parsed.tag is not None:
        raise AddressPolicyError("Base address must not already contain a '+' tag")
    tag_clean = tag.strip().lower()
    if not tag_clean or contains_non_ascii(tag_clean) or not _TAG_RE.fullmatch(tag_clean):
        raise AddressPolicyError("Tag must be non-empty ASCII matching [a-z0-9._-]+")
    result = f"{parsed.base_local_part}+{tag_clean}@{parsed.domain}"
    if len(parsed.base_local_part) + 1 + len(tag_clean) > MAX_LOCAL_PART_LENGTH:
        raise AddressPolicyError(f"Tagged local-part exceeds {MAX_LOCAL_PART_LENGTH} characters")
    if len(result) > MAX_EMAIL_LENGTH:
        raise AddressPolicyError(f"Tagged email address exceeds {MAX_EMAIL_LENGTH} characters")
    return result


def extract_routing_target(
    recipient: str,
    *,
    allowed_domains: Collection[str] | None = None,
) -> NormalizedAddress:
    """Normalize an inbound envelope recipient for alias/tombstone routing lookup."""
    return normalize_email_address(recipient, allowed_domains=allowed_domains)


def validate_alias_kind_and_expiry(
    kind: str,
    ttl_seconds: int | None = None,
    *,
    now: datetime | None = None,
) -> tuple[str, datetime | None]:
    """Validate alias kind (`permanent` | `temporary`) and compute UTC `expires_at`."""
    kind_clean = kind.strip().lower()
    if kind_clean == "permanent":
        if ttl_seconds is not None:
            raise AddressPolicyError("Permanent aliases cannot specify ttl_seconds")
        return "permanent", None

    if kind_clean == "temporary":
        effective_ttl = DEFAULT_TEMP_TTL_SECONDS if ttl_seconds is None else int(ttl_seconds)
        if effective_ttl < MIN_TEMP_TTL_SECONDS or effective_ttl > MAX_TEMP_TTL_SECONDS:
            raise AddressPolicyError(
                f"Temporary inbox TTL must be between {MIN_TEMP_TTL_SECONDS}s and "
                f"{MAX_TEMP_TTL_SECONDS}s"
            )
        base_time = now if now is not None else datetime.now(UTC)
        if base_time.tzinfo is None:
            base_time = base_time.replace(tzinfo=UTC)
        return "temporary", base_time + timedelta(seconds=effective_ttl)

    raise AddressPolicyError(f"Invalid alias kind: {kind!r} (expected 'permanent' or 'temporary')")
