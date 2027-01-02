"""Cryptographic, hashing, UUIDv7, token, and address-validation primitives."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import time
from uuid import UUID

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Argon2id (OWASP recommended baseline)
_password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,  # 64 MiB
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

API_KEY_PREFIX = "mf_live_"
_LOCAL_PART_RE = re.compile(r"^[a-z0-9._+-]{1,64}$")
_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)


def uuid7() -> UUID:
    """Generate an RFC 9562 time-ordered UUIDv7 using CSPRNG entropy."""
    timestamp_ms = time.time_ns() // 1_000_000
    rand_bytes = os.urandom(10)
    rand_a = int.from_bytes(rand_bytes[:2], "big") & 0x0FFF
    rand_b = int.from_bytes(rand_bytes[2:], "big") & 0x3FFFFFFFFFFFFFFF

    value = (timestamp_ms & ((1 << 48) - 1)) << 80
    value |= 0x7 << 76  # version 7
    value |= rand_a << 64
    value |= 0b10 << 62  # RFC 4122 variant
    value |= rand_b
    return UUID(int=value)


# ---------------------------------------------------------------------------
# Argon2id password hashing
# ---------------------------------------------------------------------------


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_password_rehash(password_hash: str) -> bool:
    return _password_hasher.check_needs_rehash(password_hash)


# ---------------------------------------------------------------------------
# Opaque tokens, CSRF tokens, and API keys
# ---------------------------------------------------------------------------


def generate_opaque_token(num_bytes: int = 32) -> str:
    return secrets.token_urlsafe(num_bytes)


def sha256_hex(value: str | bytes) -> str:
    data = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def generate_api_key() -> tuple[str, str, str]:
    """Return (plaintext_key, key_prefix, sha256_hash). Show plaintext once only."""
    raw = secrets.token_urlsafe(32)
    plaintext = f"{API_KEY_PREFIX}{raw}"
    prefix = plaintext[: len(API_KEY_PREFIX) + 8]
    return plaintext, prefix, sha256_hex(plaintext)


# ---------------------------------------------------------------------------
# Per-user DEK generation & KEK wrapping (AES-256-GCM)
# ---------------------------------------------------------------------------


def generate_dek() -> bytes:
    return secrets.token_bytes(32)


def wrap_dek(dek: bytes, master_kek: bytes, *, aad: bytes = b"") -> tuple[str, str]:
    """Encrypt a 32-byte DEK with master_kek via AES-256-GCM. Returns (ct_b64, nonce_b64)."""
    if len(dek) != 32:
        raise ValueError("DEK must be 32 bytes")
    if len(master_kek) != 32:
        raise ValueError("Master KEK must be 32 bytes")
    nonce = os.urandom(12)
    ct = AESGCM(master_kek).encrypt(nonce, dek, aad or None)
    return base64.b64encode(ct).decode("ascii"), base64.b64encode(nonce).decode("ascii")


def unwrap_dek(
    wrapped_dek_b64: str,
    nonce_b64: str,
    master_kek: bytes,
    *,
    aad: bytes = b"",
) -> bytes:
    if len(master_kek) != 32:
        raise ValueError("Master KEK must be 32 bytes")
    ct = base64.b64decode(wrapped_dek_b64)
    nonce = base64.b64decode(nonce_b64)
    return AESGCM(master_kek).decrypt(nonce, ct, aad or None)


# ---------------------------------------------------------------------------
# Email normalization & external-only recovery validation
# ---------------------------------------------------------------------------


def normalize_email_address(address: str, *, strip_plus_tag: bool = False) -> str:
    """Normalize email to lowercase ASCII; reject non-ASCII or malformed addresses."""
    cleaned = address.strip()
    if not cleaned:
        raise ValueError("Email address is required.")
    try:
        cleaned.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("Email address must contain ASCII characters only.") from exc

    parts = cleaned.split("@")
    if len(parts) != 2:
        raise ValueError("Invalid email address format.")
    local_part = parts[0].lower()
    domain = parts[1].lower()
    if len(domain) > 253 or len(cleaned) > 254:
        raise ValueError("Invalid email address format.")
    if (
        not _LOCAL_PART_RE.match(local_part)
        or not _DOMAIN_RE.match(domain)
        or local_part.startswith(".")
        or local_part.endswith(".")
        or ".." in local_part
    ):
        raise ValueError("Invalid email address format.")

    if strip_plus_tag and "+" in local_part:
        local_part = local_part.split("+", 1)[0]
        if not local_part:
            raise ValueError("Invalid email address format.")
    return f"{local_part}@{domain}"


def is_managed_domain(domain: str, managed_domains: list[str]) -> bool:
    normalized = domain.strip().lower()
    for managed in managed_domains:
        m = managed.strip().lower()
        if not m:
            continue
        if normalized == m or normalized.endswith(f".{m}"):
            return True
    return False


def validate_external_recovery_email(address: str, managed_domains: list[str]) -> str:
    """Normalize and reject any address hosted on a MailForge-managed domain."""
    normalized = normalize_email_address(address, strip_plus_tag=False)
    _, domain = normalized.split("@", 1)
    if is_managed_domain(domain, managed_domains):
        raise ValueError("Recovery email must be an external address outside MailForge domains.")
    return normalized
