"""HMAC-SHA256 verification matching mailforge/edge-worker/src/signer.ts byte-for-byte."""

from __future__ import annotations

import hashlib
import hmac
import time

MAX_TIMESTAMP_SKEW_SECONDS = 300


def compute_body_sha256(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def build_canonical_string(
    timestamp: str | int,
    recipient: str,
    sender: str,
    body_sha256_hex: str,
) -> str:
    return f"{timestamp}\n{recipient}\n{sender}\n{body_sha256_hex}"


def compute_signature(
    secret: str | bytes,
    timestamp: str | int,
    recipient: str,
    sender: str,
    body: bytes,
    body_sha256_hex: str | None = None,
) -> str:
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    digest_hex = body_sha256_hex if body_sha256_hex is not None else compute_body_sha256(body)
    canonical = build_canonical_string(timestamp, recipient, sender, digest_hex).encode("utf-8")
    mac_hex = hmac.new(secret_bytes, canonical, hashlib.sha256).hexdigest()
    return f"v1={mac_hex}"


def verify_ingest_signature(
    secret: str | bytes,
    recipient: str,
    sender: str,
    timestamp_header: str | None,
    signature_header: str | None,
    body: bytes,
    *,
    now_ts: int | None = None,
    max_skew_seconds: int = MAX_TIMESTAMP_SKEW_SECONDS,
) -> tuple[bool, str]:
    """Verify X-MF-Timestamp and X-MF-Signature in constant time.

    Returns (True, "ok") or (False, reason_code). Never logs secrets or body.
    """
    if not secret:
        return False, "missing_secret"
    if not timestamp_header or not signature_header:
        return False, "missing_headers"

    ts_raw = timestamp_header.strip()
    if not ts_raw.isdigit():
        return False, "invalid_timestamp"
    ts_value = int(ts_raw)

    current_ts = int(time.time()) if now_ts is None else int(now_ts)
    if abs(current_ts - ts_value) > max_skew_seconds:
        return False, "stale_timestamp"

    sig_raw = signature_header.strip()
    if not sig_raw.startswith("v1=") or len(sig_raw) != 3 + 64:
        return False, "invalid_signature_format"

    expected = compute_signature(secret, ts_raw, recipient, sender, body)
    if not hmac.compare_digest(expected, sig_raw.lower()):
        return False, "signature_mismatch"
    return True, "ok"
