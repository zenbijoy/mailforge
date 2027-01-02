"""Per-user AES-256-GCM encryption-at-rest primitives (DEK wrapped by master KEK)."""

from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEK_LENGTH_BYTES = 32
NONCE_LENGTH_BYTES = 12


@dataclass(frozen=True)
class WrappedDek:
    ciphertext: bytes
    nonce: bytes
    key_version: int = 1


@dataclass(frozen=True)
class EncryptedPayload:
    ciphertext: bytes
    nonce: bytes
    key_version: int = 1


def _validate_key(key: bytes, name: str) -> None:
    if len(key) != DEK_LENGTH_BYTES:
        raise ValueError(f"{name} must be exactly {DEK_LENGTH_BYTES} bytes (got {len(key)})")


def generate_dek() -> bytes:
    """Generate a random 32-byte (256-bit) per-user Data Encryption Key."""
    return os.urandom(DEK_LENGTH_BYTES)


def build_dek_aad(user_id: str, key_version: int = 1) -> bytes:
    return f"dek:v{key_version}:user:{user_id}".encode()


def build_message_aad(user_id: str, message_id: str, field: str = "body") -> bytes:
    return f"msg:user:{user_id}:id:{message_id}:field:{field}".encode()


def build_attachment_aad(user_id: str, message_id: str, attachment_id: str) -> bytes:
    return f"att:user:{user_id}:msg:{message_id}:id:{attachment_id}".encode()


def build_push_auth_aad(subscription_id: str) -> bytes:
    return f"push:sub:{subscription_id}:field:auth_secret".encode()


def wrap_dek(kek: bytes, dek: bytes, user_id: str, *, key_version: int = 1) -> WrappedDek:
    _validate_key(kek, "KEK")
    _validate_key(dek, "DEK")
    nonce = os.urandom(NONCE_LENGTH_BYTES)
    ciphertext = AESGCM(kek).encrypt(nonce, dek, build_dek_aad(user_id, key_version))
    return WrappedDek(ciphertext=ciphertext, nonce=nonce, key_version=key_version)


def unwrap_dek(kek: bytes, wrapped: WrappedDek, user_id: str) -> bytes:
    _validate_key(kek, "KEK")
    if len(wrapped.nonce) != NONCE_LENGTH_BYTES:
        raise ValueError(f"DEK nonce must be {NONCE_LENGTH_BYTES} bytes")
    return AESGCM(kek).decrypt(
        wrapped.nonce,
        wrapped.ciphertext,
        build_dek_aad(user_id, wrapped.key_version),
    )


def rewrap_dek(
    old_kek: bytes,
    new_kek: bytes,
    wrapped: WrappedDek,
    user_id: str,
    *,
    new_key_version: int,
) -> WrappedDek:
    """Rotate master KEK without re-encrypting stored user messages."""
    dek = unwrap_dek(old_kek, wrapped, user_id)
    return wrap_dek(new_kek, dek, user_id, key_version=new_key_version)


def encrypt_bytes(
    dek: bytes,
    plaintext: bytes,
    aad: bytes,
    *,
    key_version: int = 1,
) -> EncryptedPayload:
    _validate_key(dek, "DEK")
    nonce = os.urandom(NONCE_LENGTH_BYTES)
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)
    return EncryptedPayload(ciphertext=ciphertext, nonce=nonce, key_version=key_version)


def decrypt_bytes(dek: bytes, payload: EncryptedPayload, aad: bytes) -> bytes:
    _validate_key(dek, "DEK")
    if len(payload.nonce) != NONCE_LENGTH_BYTES:
        raise ValueError(f"Payload nonce must be {NONCE_LENGTH_BYTES} bytes")
    return AESGCM(dek).decrypt(payload.nonce, payload.ciphertext, aad)


def encrypt_text(
    dek: bytes,
    text: str,
    aad: bytes,
    *,
    key_version: int = 1,
) -> EncryptedPayload:
    return encrypt_bytes(dek, text.encode("utf-8"), aad, key_version=key_version)


def decrypt_text(dek: bytes, payload: EncryptedPayload, aad: bytes) -> str:
    return decrypt_bytes(dek, payload, aad).decode("utf-8")
