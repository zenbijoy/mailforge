"""Phase 9 MFA/TOTP (RFC 6238), recovery codes, and optional WebAuthn helpers.

Security properties:
- Pure RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 s step, +/-1 skew window).
- Replay protection via monotonic ``last_used_step`` counter.
- TOTP secrets encrypted at rest with user/mailbox AES-256-GCM DEK (never logged).
- 10 single-use CSPRNG recovery codes stored as SHA-256 hashes only.
- Optional ``webauthn`` (py-webauthn) integration failing gracefully with HTTP 501.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib
import os
import secrets
import struct
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from mailforge.errors import ProblemError
from mailforge.ingest.crypto import (
    EncryptedPayload,
    build_message_aad,
    decrypt_text,
    encrypt_text,
)

TOTP_STEP_SECONDS = 30
TOTP_DIGITS = 6
TOTP_SKEW_STEPS = 1
RECOVERY_CODE_COUNT = 10
TOTP_ISSUER = "MailForge"


def generate_totp_secret(num_bytes: int = 20) -> str:
    """Return unpadded uppercase base32-encoded CSPRNG TOTP secret (160-bit default)."""
    if num_bytes < 16:
        raise ValueError("TOTP secret must be at least 16 bytes")
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode("ascii").rstrip("=")


def _decode_base32_secret(secret_b32: str) -> bytes:
    cleaned = secret_b32.strip().replace(" ", "").upper()
    pad_len = (-len(cleaned)) % 8
    return base64.b32decode(cleaned + ("=" * pad_len), casefold=True)


def compute_totp_step(timestamp: float | None = None, step_seconds: int = TOTP_STEP_SECONDS) -> int:
    ts = time.time() if timestamp is None else timestamp
    return int(ts) // step_seconds


def compute_hotp(secret_b32: str, counter: int, digits: int = TOTP_DIGITS) -> str:
    """Compute RFC 4226 HOTP (HMAC-SHA1) value for a counter."""
    key = _decode_base32_secret(secret_b32)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def compute_totp(
    secret_b32: str,
    *,
    timestamp: float | None = None,
    step_seconds: int = TOTP_STEP_SECONDS,
    digits: int = TOTP_DIGITS,
) -> str:
    """Compute RFC 6238 TOTP code for ``timestamp``."""
    return compute_hotp(secret_b32, compute_totp_step(timestamp, step_seconds), digits=digits)


@dataclass(frozen=True, slots=True)
class TotpVerifyResult:
    valid: bool
    accepted_step: int | None = None
    replayed: bool = False


def verify_totp_code(
    secret_b32: str,
    code: str,
    *,
    last_used_step: int | None = None,
    timestamp: float | None = None,
    skew_steps: int = TOTP_SKEW_STEPS,
    step_seconds: int = TOTP_STEP_SECONDS,
    digits: int = TOTP_DIGITS,
) -> TotpVerifyResult:
    """Verify RFC 6238 code with +/-skew window and monotonic replay protection."""
    candidate = (code or "").strip().replace(" ", "").replace("-", "")
    # isdigit() alone accepts non-ASCII digits, which hmac.compare_digest
    # rejects with TypeError for str inputs; require ASCII digits.
    if len(candidate) != digits or not candidate.isascii() or not candidate.isdigit():
        return TotpVerifyResult(valid=False)

    current_step = compute_totp_step(timestamp, step_seconds)
    for delta in range(-skew_steps, skew_steps + 1):
        step = current_step + delta
        if step < 0:
            continue
        expected = compute_hotp(secret_b32, step, digits=digits)
        if hmac.compare_digest(candidate, expected):
            if last_used_step is not None and step <= last_used_step:
                return TotpVerifyResult(valid=False, accepted_step=None, replayed=True)
            return TotpVerifyResult(valid=True, accepted_step=step, replayed=False)
    return TotpVerifyResult(valid=False)


def build_otpauth_uri(secret_b32: str, account_email: str, *, issuer: str = TOTP_ISSUER) -> str:
    """Build standard ``otpauth://totp/...`` provisioning URI."""
    label = quote(f"{issuer}:{account_email}", safe=":")
    return (
        f"otpauth://totp/{label}"
        f"?secret={secret_b32}"
        f"&issuer={quote(issuer)}"
        f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP_SECONDS}"
    )


def encrypt_totp_secret(
    dek: bytes,
    secret_b32: str,
    *,
    user_id: str,
    credential_id: str,
    key_version: int = 1,
) -> EncryptedPayload:
    aad = build_message_aad(user_id, credential_id, field="mfa_totp")
    return encrypt_text(dek, secret_b32, aad, key_version=key_version)


def decrypt_totp_secret(
    dek: bytes,
    ciphertext: bytes,
    nonce: bytes,
    *,
    user_id: str,
    credential_id: str,
    key_version: int = 1,
) -> str:
    aad = build_message_aad(user_id, credential_id, field="mfa_totp")
    return decrypt_text(
        dek,
        EncryptedPayload(ciphertext=ciphertext, nonce=nonce, key_version=key_version),
        aad,
    )


# ---------------------------------------------------------------------------
# Single-use CSPRNG recovery codes (SHA-256 hashed at rest)
# ---------------------------------------------------------------------------


def normalize_recovery_code(raw_code: str) -> str:
    return (raw_code or "").strip().upper().replace("-", "").replace(" ", "")


def hash_recovery_code(raw_code: str) -> str:
    normalized = normalize_recovery_code(raw_code)
    return hashlib.sha256(f"mf-recovery:{normalized}".encode()).hexdigest()


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """Generate ``count`` human-readable single-use recovery codes (``XXXXX-XXXXX``)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # Unambiguous base32-like set
    codes: list[str] = []
    for _ in range(count):
        raw = "".join(secrets.choice(alphabet) for _ in range(10))
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes


def verify_recovery_code_hash(stored_hash: str, raw_code: str) -> bool:
    if not raw_code or not stored_hash:
        return False
    return hmac.compare_digest(stored_hash, hash_recovery_code(raw_code))


# ---------------------------------------------------------------------------
# Optional WebAuthn / Passkeys (py-webauthn)
# ---------------------------------------------------------------------------


def _load_webauthn_module() -> Any | None:
    try:
        return importlib.import_module("webauthn")
    except ImportError:
        return None


def is_webauthn_available() -> bool:
    return _load_webauthn_module() is not None


def _webauthn_not_installed_error() -> ProblemError:
    return ProblemError(
        status=501,
        title="Passkeys Unavailable",
        detail="Optional 'webauthn' dependency is not installed (install extra: .[passkeys]).",
        error_type="https://mailforge.dev/problems/passkeys-unavailable",
    )


def create_passkey_registration_options(
    *,
    rp_id: str,
    rp_name: str,
    user_id: bytes,
    user_name: str,
) -> dict[str, Any]:
    """Generate WebAuthn registration options via optional ``py-webauthn``."""
    mod = _load_webauthn_module()
    if mod is None:
        raise _webauthn_not_installed_error()
    options = mod.generate_registration_options(
        rp_id=rp_id,
        rp_name=rp_name,
        user_id=user_id,
        user_name=user_name,
    )
    return dict(
        mod.options_to_json(options) if isinstance(options, dict) else {"options": str(options)}
    )


def verify_passkey_registration_response(
    *,
    credential: Any,
    expected_challenge: bytes,
    expected_origin: str,
    expected_rp_id: str,
) -> Any:
    """Verify WebAuthn registration response via optional ``py-webauthn``."""
    mod = _load_webauthn_module()
    if mod is None:
        raise _webauthn_not_installed_error()
    return mod.verify_registration_response(
        credential=credential,
        expected_challenge=expected_challenge,
        expected_origin=expected_origin,
        expected_rp_id=expected_rp_id,
    )


# ---------------------------------------------------------------------------
# Admin MFA enforcement helper
# ---------------------------------------------------------------------------


def is_admin_mfa_enforced(app_env: str) -> bool:
    """Check ``MF_ENFORCE_ADMIN_MFA`` (defaults false in dev/test, true in staging/prod)."""
    raw = os.environ.get("MF_ENFORCE_ADMIN_MFA")
    if raw is not None and raw.strip() != "":
        return raw.strip().lower() in {"1", "true", "yes", "on"}
    return app_env in {"staging", "prod"}


def require_admin_mfa(
    *,
    is_admin: bool,
    is_mfa_verified: bool,
    app_env: str,
) -> None:
    """Raise 403 problem+json if admin MFA is enforced and session is unverified."""
    if is_admin and is_admin_mfa_enforced(app_env) and not is_mfa_verified:
        raise ProblemError(
            status=403,
            title="Admin MFA Required",
            detail="Admin actions require a session verified with TOTP or a passkey.",
            error_type="https://mailforge.dev/problems/admin-mfa-required",
        )
