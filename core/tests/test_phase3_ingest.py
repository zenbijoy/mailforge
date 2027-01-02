"""Phase 3 tests: cross-language HMAC, AES-256-GCM DEK/KEK, MIME limits, nh3 sanitizer, ingest service."""

from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidTag

from mailforge.ingest.crypto import (
    build_message_aad,
    decrypt_text,
    encrypt_text,
    generate_dek,
    rewrap_dek,
    unwrap_dek,
    wrap_dek,
)
from mailforge.ingest.hmac_auth import (
    compute_body_sha256,
    compute_signature,
    verify_ingest_signature,
)
from mailforge.ingest.mime_parser import (
    MimeLimitError,
    parse_email_bytes,
    sanitize_filename,
)
from mailforge.ingest.sanitizer import sanitize_html
from mailforge.ingest.service import (
    IngestPolicy,
    IngestRequest,
    RecipientLookup,
    handle_ingest,
    normalize_recipient,
)

# Shared cross-language test vector — MUST match mailforge/edge-worker/src/worker.test.mjs byte-for-byte.
VECTOR_SECRET = "mf-test-hmac-secret-2026"
VECTOR_TIMESTAMP = 1766830000
VECTOR_RECIPIENT = "alice@example.com"
VECTOR_SENDER = "noreply@sender.example"
VECTOR_BODY = b"From: noreply@sender.example\r\nTo: alice@example.com\r\nSubject: Hi\r\n\r\nYour code is 482910.\r\n"
VECTOR_BODY_SHA256 = "6baf2e2e8ece7cc02703188b1f114bfeff608fe72f9c0e9969f3608127a084bc"
VECTOR_SIGNATURE = "v1=ab5acc8bb5c5aa0ce018e4a3f8b6920c9acebeaa67bb76c53057f8a42e106c9f"


def test_hmac_matches_edge_worker_cross_language_vector() -> None:
    digest = compute_body_sha256(VECTOR_BODY)
    sig = compute_signature(
        VECTOR_SECRET, VECTOR_TIMESTAMP, VECTOR_RECIPIENT, VECTOR_SENDER, VECTOR_BODY
    )
    assert digest == VECTOR_BODY_SHA256
    assert sig == VECTOR_SIGNATURE

    ok, reason = verify_ingest_signature(
        VECTOR_SECRET,
        VECTOR_RECIPIENT,
        VECTOR_SENDER,
        str(VECTOR_TIMESTAMP),
        VECTOR_SIGNATURE,
        VECTOR_BODY,
        now_ts=VECTOR_TIMESTAMP + 60,
    )
    assert (ok, reason) == (True, "ok")


def test_hmac_rejects_stale_future_tampered_and_bad_format() -> None:
    # Stale (> 300 s)
    ok, reason = verify_ingest_signature(
        VECTOR_SECRET,
        VECTOR_RECIPIENT,
        VECTOR_SENDER,
        str(VECTOR_TIMESTAMP),
        VECTOR_SIGNATURE,
        VECTOR_BODY,
        now_ts=VECTOR_TIMESTAMP + 301,
    )
    assert (ok, reason) == (False, "stale_timestamp")

    # Future (> 300 s)
    ok, reason = verify_ingest_signature(
        VECTOR_SECRET,
        VECTOR_RECIPIENT,
        VECTOR_SENDER,
        str(VECTOR_TIMESTAMP),
        VECTOR_SIGNATURE,
        VECTOR_BODY,
        now_ts=VECTOR_TIMESTAMP - 301,
    )
    assert (ok, reason) == (False, "stale_timestamp")

    # Tampered body
    ok, reason = verify_ingest_signature(
        VECTOR_SECRET,
        VECTOR_RECIPIENT,
        VECTOR_SENDER,
        str(VECTOR_TIMESTAMP),
        VECTOR_SIGNATURE,
        VECTOR_BODY + b"!",
        now_ts=VECTOR_TIMESTAMP,
    )
    assert (ok, reason) == (False, "signature_mismatch")

    # Wrong signature prefix/format
    ok, reason = verify_ingest_signature(
        VECTOR_SECRET,
        VECTOR_RECIPIENT,
        VECTOR_SENDER,
        str(VECTOR_TIMESTAMP),
        "sha256=abc",
        VECTOR_BODY,
        now_ts=VECTOR_TIMESTAMP,
    )
    assert (ok, reason) == (False, "invalid_signature_format")


def test_aes_256_gcm_round_trip_wrong_aad_and_kek_rotation() -> None:
    kek_v1 = generate_dek()
    kek_v2 = generate_dek()
    dek = generate_dek()

    wrapped_v1 = wrap_dek(kek_v1, dek, "user-1", key_version=1)
    assert unwrap_dek(kek_v1, wrapped_v1, "user-1") == dek

    # Wrong user_id AAD must fail
    with pytest.raises(InvalidTag):
        unwrap_dek(kek_v1, wrapped_v1, "user-2")

    # Rotate KEK without re-encrypting message payload
    wrapped_v2 = rewrap_dek(kek_v1, kek_v2, wrapped_v1, "user-1", new_key_version=2)
    assert wrapped_v2.key_version == 2
    assert unwrap_dek(kek_v2, wrapped_v2, "user-1") == dek

    aad = build_message_aad("user-1", "msg-123", "body")
    encrypted = encrypt_text(dek, "আপনার যাচাইকরণ কোড: ৪৮২৯১০", aad, key_version=1)
    assert decrypt_text(dek, encrypted, aad) == "আপনার যাচাইকরণ কোড: ৪৮২৯১০"

    # Wrong message AAD must fail
    with pytest.raises(InvalidTag):
        decrypt_text(dek, encrypted, build_message_aad("user-1", "msg-999", "body"))


def test_mime_parser_limits_and_hostile_fixtures() -> None:
    # 1. Deeply nested multipart (> max_depth=8)
    depth = 10
    nested = b"Content-Type: text/plain\r\n\r\nhello"
    for i in range(depth):
        b = f"b{i}".encode()
        nested = (
            b'Content-Type: multipart/mixed; boundary="'
            + b
            + b'"\r\n\r\n'
            + b"--"
            + b
            + b"\r\n"
            + nested
            + b"\r\n--"
            + b
            + b"--\r\n"
        )
    with pytest.raises(MimeLimitError, match="depth"):
        parse_email_bytes(nested, max_depth=8)

    # 2. Too many parts (100 > max_parts=64)
    parts = [b"--bb\r\nContent-Type: text/plain\r\n\r\nx\r\n" for _ in range(100)]
    many_parts = (
        b'Content-Type: multipart/mixed; boundary="bb"\r\n\r\n' + b"".join(parts) + b"--bb--\r\n"
    )
    with pytest.raises(MimeLimitError, match="part count"):
        parse_email_bytes(many_parts, max_parts=64)

    # 3. Huge header (> 64 KB)
    huge_header = b"Subject: " + (b"A" * (65 * 1024)) + b"\r\n\r\nbody"
    with pytest.raises(MimeLimitError, match="Header"):
        parse_email_bytes(huge_header)

    # 4. Broken charset + Bangla UTF-8 + dangerous HTML attachment + Authentication-Results
    eml = (
        b"From: sender@bank.example\r\n"
        b"To: alice@example.com\r\n"
        b"Subject: OTP\r\n"
        b"Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass; dmarc=fail\r\n"
        b"MIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="mix"\r\n\r\n'
        b"--mix\r\n"
        b'Content-Type: text/plain; charset="utf-8"\r\n'
        b"Content-Transfer-Encoding: 8bit\r\n\r\n" + "আপনার লগইন কোড ৪৮২৯১০".encode() + b"\r\n"
        b"--mix\r\n"
        b'Content-Type: text/plain; charset="invalid-charset-xyz"\r\n\r\n'
        b"fallback\xffbytes\r\n"
        b"--mix\r\n"
        b'Content-Type: text/html; name="../../evil.html"\r\n'
        b'Content-Disposition: attachment; filename="../../evil.html"\r\n\r\n'
        b"<script>alert(1)</script>\r\n"
        b"--mix--\r\n"
    )
    # Auth-Results only trusted from the configured receiving hop.
    assert parse_email_bytes(eml).auth_results.spf == "none"
    parsed = parse_email_bytes(eml, trusted_authserv_id="mx.cloudflare.net")
    assert "আপনার লগইন কোড" in parsed.text_plain
    assert "fallback" in parsed.text_plain
    assert parsed.auth_results.spf == "pass"
    assert parsed.auth_results.dkim == "pass"
    assert parsed.auth_results.dmarc == "fail"
    assert len(parsed.attachments) == 1
    att = parsed.attachments[0]
    assert att.filename == "evil.html"
    assert att.is_dangerous_inline is True
    assert len(att.sha256) == 64

    assert sanitize_filename("..\\..\\secret\x00.pdf") == "secret.pdf"


def test_nh3_sanitizer_blocks_scripts_svg_js_urls_and_remote_images() -> None:
    dirty = (
        "<p>Hello <strong>world</strong></p>"
        "<script>alert(1)</script>"
        "<style>body{display:none}</style>"
        '<svg onload="alert(2)"><circle /></svg>'
        '<iframe src="https://evil.example"></iframe>'
        '<a href="javascript:alert(3)" onclick="alert(4)">Click</a>'
        '<a href="https://example.com/verify">Verify</a>'
        '<img src="https://tracker.example/open.png" alt="Logo" />'
        '<img src="https://tracker.example/pixel.gif" width="1" height="1" />'
    )
    res = sanitize_html(dirty, allow_remote_images=False)
    assert "<script" not in res.html.lower()
    assert "alert(1)" not in res.html
    assert "<style" not in res.html.lower()
    assert "<svg" not in res.html.lower()
    assert "<iframe" not in res.html.lower()
    assert "javascript:" not in res.html.lower()
    assert "onclick" not in res.html.lower()
    assert "tracker.example" not in res.html.lower()
    assert "<strong>world</strong>" in res.html
    assert 'href="https://example.com/verify"' in res.html
    assert "noopener noreferrer nofollow" in res.html
    assert 'data-mf-blocked-img="true"' in res.html
    assert res.blocked_remote_images == 1
    assert res.blocked_tracking_pixels == 1


class _FakeStore:
    def __init__(
        self,
        *,
        lookup: RecipientLookup | None = None,
        duplicate_id: str | None = None,
        rate_ok: bool = True,
        quota_ok: bool = True,
        created: bool = True,
        fail: bool = False,
    ) -> None:
        self.lookup = lookup or RecipientLookup(exists=True, user_id="u1", alias_id="a1")
        self.duplicate_id = duplicate_id
        self.rate_ok = rate_ok
        self.quota_ok = quota_ok
        self.created = created
        self.fail = fail
        self.committed = 0

    async def lookup_recipient(self, recipient_normalized: str) -> RecipientLookup:
        if self.fail:
            raise RuntimeError("db down")
        return self.lookup

    async def find_receipt(self, recipient_normalized: str, body_sha256: str) -> str | None:
        return self.duplicate_id

    async def check_rate_limit(self, alias_id: str, recipient_normalized: str) -> bool:
        return self.rate_ok

    async def check_quota(self, user_id: str, size_bytes: int) -> bool:
        return self.quota_ok

    async def commit_inbound(self, **kwargs) -> tuple[bool, str]:
        self.committed += 1
        return self.created, "rcpt-1"


def _make_req(
    body: bytes = VECTOR_BODY,
    recipient: str = VECTOR_RECIPIENT,
    sig: str | None = None,
    ts: int = VECTOR_TIMESTAMP,
) -> IngestRequest:
    signature = (
        sig
        if sig is not None
        else compute_signature(VECTOR_SECRET, ts, recipient, VECTOR_SENDER, body)
    )
    return IngestRequest(
        recipient=recipient, sender=VECTOR_SENDER, timestamp=str(ts), signature=signature, body=body
    )


async def test_handle_ingest_status_mapping() -> None:
    policy = IngestPolicy(hmac_secret=VECTOR_SECRET, max_body_bytes=1024)

    # 202 accepted
    store_ok = _FakeStore()
    r202 = await handle_ingest(_make_req(), policy, store_ok, now_ts=VECTOR_TIMESTAMP)
    assert r202.status_code == 202
    assert r202.receipt_id == "rcpt-1"
    assert store_ok.committed == 1

    # 200 duplicate
    r200 = await handle_ingest(
        _make_req(), policy, _FakeStore(duplicate_id="rcpt-0"), now_ts=VECTOR_TIMESTAMP
    )
    assert r200.status_code == 200
    assert r200.status == "duplicate"

    # 200 concurrent duplicate
    r200_race = await handle_ingest(
        _make_req(), policy, _FakeStore(created=False), now_ts=VECTOR_TIMESTAMP
    )
    assert r200_race.status_code == 200

    # 401 bad signature
    r401 = await handle_ingest(
        _make_req(sig="v1=" + "0" * 64), policy, _FakeStore(), now_ts=VECTOR_TIMESTAMP
    )
    assert r401.status_code == 401

    # 404 unknown / tombstoned / expired / reserved
    for bad_lookup in [
        RecipientLookup(exists=False),
        RecipientLookup(exists=True, tombstoned=True, user_id="u1", alias_id="a1"),
        RecipientLookup(exists=True, expired=True, user_id="u1", alias_id="a1"),
        RecipientLookup(exists=True, reserved=True, user_id="u1", alias_id="a1"),
    ]:
        r404 = await handle_ingest(
            _make_req(), policy, _FakeStore(lookup=bad_lookup), now_ts=VECTOR_TIMESTAMP
        )
        assert r404.status_code == 404

    # 413 oversize
    big_body = b"X" * 2048
    r413 = await handle_ingest(
        _make_req(body=big_body), policy, _FakeStore(), now_ts=VECTOR_TIMESTAMP
    )
    assert r413.status_code == 413

    # 429 rate limit
    r429 = await handle_ingest(
        _make_req(), policy, _FakeStore(rate_ok=False), now_ts=VECTOR_TIMESTAMP
    )
    assert r429.status_code == 429

    # 507 quota exceeded
    r507 = await handle_ingest(
        _make_req(), policy, _FakeStore(quota_ok=False), now_ts=VECTOR_TIMESTAMP
    )
    assert r507.status_code == 507

    # 500 storage error (Edge Worker buffers for retry)
    r500 = await handle_ingest(_make_req(), policy, _FakeStore(fail=True), now_ts=VECTOR_TIMESTAMP)
    assert r500.status_code == 500

    # Recipient normalization
    assert normalize_recipient("  Alice+Shop@Example.COM ") == "alice@example.com"
    assert normalize_recipient("аdmin@example.com") is None
