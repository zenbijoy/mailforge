"""Regression tests for the 2026-12-29 core bug hunt.

Each test names the confirmed bug it guards. See
``notes/core.md`` (workspace) for severity/root-cause details.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from uuid import UUID

import httpx
import pytest
from sqlalchemy import select

from mailforge import models
from mailforge.config import Settings
from mailforge.db import Base
from mailforge.domains.stalwart_adapter import JmapError, StalwartJmapAdapter, StalwartJmapConfig
from mailforge.ingest import compute_signature, normalize_recipient, parse_email_bytes
from mailforge.main import create_app
from mailforge.mfa import generate_totp_secret, verify_totp_code
from mailforge.otp import extract_otp
from mailforge.webhooks import SSRFBlockedError, validate_webhook_url

HMAC_SECRET = "bug-hunt-test-ingest-secret"
PASSWORD = "VeryStrongPass!123"


@pytest.fixture
async def env():
    settings = Settings(
        app_env="test",
        database_url="sqlite+aiosqlite:///:memory:",
        managed_domains=["mailforge.test", "temp.mailforge.test"],
        ingest_hmac_secret=HMAC_SECRET,
        trusted_authserv_id="mx.mailforge.test",
        cookie_secure=True,
    )
    app = create_app(settings)
    app.state.webhook_resolver = lambda host, port: ["93.184.216.34"]
    app.state.push_resolver = lambda host, port: ["93.184.216.34"]
    async with app.state.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport, base_url="https://api.mailforge.test"
    ) as client:
        yield app, client
    await app.state.engine.dispose()


async def _register(client, email: str) -> None:
    r = await client.post("/api/v1/auth/register", json={"email": email, "password": PASSWORD})
    assert r.status_code == 201, r.text


async def _verify_and_login(app, client, email: str, *, is_admin: bool = False) -> str:
    async with app.state.session_factory() as db:
        user = (
            await db.execute(
                select(models.User).where(models.User.email_normalized == email.lower())
            )
        ).scalar_one()
        user.is_verified = True
        user.is_admin = is_admin
        await db.commit()
    client.cookies.clear()
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    csrf = client.cookies.get("mf_csrf")
    assert csrf
    return csrf


def _csrf(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf}


async def _make_api_key(client, csrf: str, scopes: list[str]) -> str:
    r = await client.post(
        "/api/v1/api-keys", json={"name": "k", "scopes": scopes}, headers=_csrf(csrf)
    )
    assert r.status_code == 201, r.text
    return r.json()["key"]


def _signed_ingest(recipient: str, sender: str, subject: str, body: str):
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg.set_content(body, subtype="plain", charset="utf-8")
    raw = msg.as_bytes()
    ts = str(int(time.time()))
    headers = {
        "Content-Type": "message/rfc822",
        "X-MF-Recipient": recipient,
        "X-MF-Sender": sender,
        "X-MF-Timestamp": ts,
        "X-MF-Signature": compute_signature(HMAC_SECRET, ts, recipient, sender, raw),
    }
    return raw, headers


# --- Critical: API-key scope escalation ------------------------------------


async def test_api_key_cannot_escalate_to_account_or_admin(env):
    app, client = env
    await _register(client, "admin@external.example")
    csrf = await _verify_and_login(app, client, "admin@external.example", is_admin=True)
    key = await _make_api_key(client, csrf, ["messages:read"])
    client.cookies.clear()
    auth = {"Authorization": f"Bearer {key}"}
    # Minting a new key, MFA setup, account delete/export, admin: all 403.
    assert (
        await client.post(
            "/api/v1/api-keys",
            json={"name": "evil", "scopes": ["aliases:write"]},
            headers=auth,
        )
    ).status_code == 403
    assert (await client.post("/api/v1/mfa/totp/setup", json={}, headers=auth)).status_code == 403
    assert (await client.delete("/api/v1/account", headers=auth)).status_code == 403
    assert (await client.post("/api/v1/account/export", headers=auth)).status_code == 403
    assert (await client.get("/api/v1/admin/overview", headers=auth)).status_code == 403
    assert (await client.get("/api/v1/push/subscriptions", headers=auth)).status_code == 403
    # Scoped endpoint still works with the key.
    assert (await client.get("/api/v1/messages", headers=auth)).status_code == 200


async def test_unverified_user_cannot_login(env):
    app, client = env
    await _register(client, "unverified@external.example")
    client.cookies.clear()
    r = await client.post(
        "/api/v1/auth/login",
        json={"email": "unverified@external.example", "password": PASSWORD},
    )
    assert r.status_code == 403
    assert "verif" in r.json()["detail"].lower()


async def test_signups_kill_switch_is_enforced(env):
    app, client = env
    app.state.kill_switches = {
        "signups_paused": True,
        "temp_inboxes_paused": False,
        "paused_domains": [],
    }
    r = await client.post(
        "/api/v1/auth/register",
        json={"email": "late@external.example", "password": PASSWORD},
    )
    assert r.status_code == 503


async def test_push_invalid_endpoint_is_422_not_500(env):
    app, client = env
    await _register(client, "push@external.example")
    csrf = await _verify_and_login(app, client, "push@external.example")
    r = await client.post(
        "/api/v1/push/subscriptions",
        json={
            "endpoint": "https://evil.example.com/push/abc",
            "p256dh": "BTestP256dhKeyValue1234567890",
            "auth_secret": "TestAuthSecret123",
        },
        headers=_csrf(csrf),
    )
    assert r.status_code == 422, r.text


# --- SSRF / webhook URL validation ------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com:99999/x",  # port out of range raised ValueError -> 500
        "https://example.com:abc/x",
        "https://[::1/x",
        "https://127.0.0.1/x",  # literal check was swallowed by except ValueError
        "https://0x7f000001/x",  # non-canonical IPv4 forms
        "https://2130706433/x",
        "https://0177.0.0.1/x",
        "https://[fec0::1]/x",  # deprecated site-local
        "https://[2002:7f00:1::]/x",  # 6to4 embedding 127.0.0.1
    ],
)
def test_webhook_url_ssrf_bypasses_blocked(url):
    with pytest.raises(SSRFBlockedError):
        validate_webhook_url(url, resolver=lambda host, port: ["93.184.216.34"])


# --- MFA / MIME robustness ---------------------------------------------------


def test_totp_unicode_digits_do_not_crash():
    assert verify_totp_code(generate_totp_secret(), "١٢٣٤٥٦").valid is False


def test_mime_hostile_charset_does_not_crash():
    raw = (
        b"From: a@b.example\r\nSubject: hi\r\n"
        b"Content-Type: text/plain; charset=undefined\r\n\r\nhello\r\n"
    )
    assert "hello" in parse_email_bytes(raw).text_plain


def test_authentication_results_untrusted_by_default():
    raw = (
        b"From: a@b.example\r\nSubject: hi\r\n"
        b"Authentication-Results: forged.example; spf=pass; dkim=pass; dmarc=pass\r\n"
        b"Content-Type: text/plain\r\n\r\nhello\r\n"
    )
    assert parse_email_bytes(raw).auth_results.spf == "none"
    trusted = parse_email_bytes(raw, trusted_authserv_id="forged.example")
    assert trusted.auth_results.spf == "pass"


# --- OTP engine ---------------------------------------------------------------


def test_otp_spaced_and_lowercase_codes():
    r = extract_otp(
        subject="Your verification code",
        text_plain="Your verification code is 1 2 3 4 5 6. It expires in 5 minutes.",
    )
    assert r.code == "123456" and r.status == "confirmed"
    r = extract_otp(
        subject="Your verification code",
        text_plain="Your verification code is a1b2c3. It expires in 5 minutes.",
    )
    assert r.code == "a1b2c3" and r.status == "confirmed"


def test_otp_white_hidden_text_ignored():
    html = "<p>Your verification code is</p><p style='color:#ffffff'>999999</p><p>123456</p>"
    r = extract_otp(subject="Verify", html_body=html)
    assert r.code == "123456"


def test_otp_number_dense_body_is_not_quadratic():
    body = "Your verification code is 123456.\n" + (
        "Order 12345678 total 98765 tracking 555444333 date 2026 verify otp code " * 2000
    )
    start = time.time()
    r = extract_otp(subject="Verify", text_plain=body)
    elapsed = time.time() - start
    assert r.code == "123456"
    # Was ~211 s before the fix (per-candidate full-body keyword scans).
    assert elapsed < 10, f"OTP extraction took {elapsed:.1f}s"


# --- Ingest -------------------------------------------------------------------


async def test_ingest_oversize_body_rejected_413(env):
    _app, client = env
    big = b"x" * (1_500_001)
    r = await client.post(
        "/internal/v1/ingest",
        content=big,
        headers={"Content-Type": "message/rfc822", "X-MF-Recipient": "a@mailforge.test"},
    )
    assert r.status_code == 413


def test_normalize_recipient_trailing_dot_and_empty_tag():
    assert normalize_recipient("Alias+tag@MailForge.Test.") == "alias@mailforge.test"
    assert normalize_recipient("alias+@mailforge.test") is None


async def test_sender_rule_allow_and_archive_folders(env):
    app, client = env
    await _register(client, "rules@external.example")
    csrf = await _verify_and_login(app, client, "rules@external.example")
    alias = (
        await client.post(
            "/api/v1/aliases", json={"local_part": "ruletest"}, headers=_csrf(csrf)
        )
    ).json()
    for pattern, action in [("good.example", "allow"), ("news.example", "archive")]:
        r = await client.post(
            f"/api/v1/aliases/{alias['id']}/rules",
            json={"match_field": "sender_domain", "match_pattern": pattern, "action": action},
            headers=_csrf(csrf),
        )
        assert r.status_code == 201, r.text
    for sender in ("a@good.example", "b@news.example"):
        raw, headers = _signed_ingest(alias["address"], sender, "hi", "hello there")
        r = await client.post("/internal/v1/ingest", content=raw, headers=headers)
        assert r.status_code == 202, r.text
    msgs = (await client.get("/api/v1/messages?limit=10")).json()["items"]
    by_sender = {m["sender_address"]: m["folder"] for m in msgs}
    assert by_sender["a@good.example"] == "inbox"  # allow must not land in spam
    assert by_sender["b@news.example"] == "archive"


# --- Aliases / temp inboxes / idempotency -------------------------------------


async def test_expired_temp_inboxes_do_not_block_new_ones(env):
    app, client = env
    await _register(client, "temp@external.example")
    csrf = await _verify_and_login(app, client, "temp@external.example")
    for _ in range(3):
        r = await client.post(
            "/api/v1/temporary-inboxes", json={"ttl_seconds": 300}, headers=_csrf(csrf)
        )
        assert r.status_code == 201, r.text
    async with app.state.session_factory() as db:
        rows = (await db.execute(select(models.EmailAlias))).scalars().all()
        for row in rows:
            row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        await db.commit()
    assert (await client.get("/api/v1/temporary-inboxes")).json()["items"] == []
    r = await client.post(
        "/api/v1/temporary-inboxes", json={"ttl_seconds": 300}, headers=_csrf(csrf)
    )
    assert r.status_code == 201, r.text


async def test_idempotency_key_bound_to_payload(env):
    app, client = env
    await _register(client, "idem@external.example")
    csrf = await _verify_and_login(app, client, "idem@external.example")
    headers = {**_csrf(csrf), "Idempotency-Key": "key-1"}
    r1 = await client.post("/api/v1/aliases", json={"local_part": "firstone"}, headers=headers)
    assert r1.status_code == 201, r1.text
    r2 = await client.post("/api/v1/aliases", json={"local_part": "firstone"}, headers=headers)
    assert r2.status_code == 201 and r2.json()["id"] == r1.json()["id"]
    r3 = await client.post("/api/v1/aliases", json={"local_part": "secondone"}, headers=headers)
    assert r3.status_code == 409


async def test_expired_alias_cannot_be_reactivated(env):
    app, client = env
    await _register(client, "exp@external.example")
    csrf = await _verify_and_login(app, client, "exp@external.example")
    inbox = (
        await client.post(
            "/api/v1/temporary-inboxes", json={"ttl_seconds": 300}, headers=_csrf(csrf)
        )
    ).json()
    async with app.state.session_factory() as db:
        row = (
            await db.execute(
                select(models.EmailAlias).where(models.EmailAlias.id == UUID(inbox["id"]))
            )
        ).scalar_one()
        row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        row.status = "expired"
        await db.commit()
    r = await client.patch(
        f"/api/v1/aliases/{inbox['id']}", json={"status": "active"}, headers=_csrf(csrf)
    )
    assert r.status_code == 409


# --- API keys / webhooks / usage ----------------------------------------------


async def test_api_key_must_expire_and_have_scopes(env):
    app, client = env
    await _register(client, "keys@external.example")
    csrf = await _verify_and_login(app, client, "keys@external.example")
    r = await client.post(
        "/api/v1/api-keys",
        json={"name": "k", "scopes": ["messages:read"], "expires_in_days": None},
        headers=_csrf(csrf),
    )
    assert r.status_code == 422
    r = await client.post(
        "/api/v1/api-keys", json={"name": "k", "scopes": []}, headers=_csrf(csrf)
    )
    assert r.status_code == 422


async def test_webhook_invalid_event_rejected(env):
    app, client = env
    await _register(client, "hook@external.example")
    csrf = await _verify_and_login(app, client, "hook@external.example")
    r = await client.post(
        "/api/v1/webhooks",
        json={"url": "https://example.com/hook", "events": ["bogus.event"]},
        headers=_csrf(csrf),
    )
    assert r.status_code == 400


async def test_delete_message_frees_storage(env):
    app, client = env
    await _register(client, "store@external.example")
    csrf = await _verify_and_login(app, client, "store@external.example")
    alias = (
        await client.post("/api/v1/aliases", json={"local_part": "storebox"}, headers=_csrf(csrf))
    ).json()
    raw, headers = _signed_ingest(alias["address"], "a@sender.example", "hi", "x" * 500)
    assert (await client.post("/internal/v1/ingest", content=raw, headers=headers)).status_code == 202
    usage1 = (await client.get("/api/v1/usage")).json()
    assert usage1["storage_used_bytes"] > 0
    msg_id = (await client.get("/api/v1/messages")).json()["items"][0]["id"]
    r = await client.delete(f"/api/v1/messages/{msg_id}", headers=_csrf(csrf))
    assert r.status_code == 200
    usage2 = (await client.get("/api/v1/usage")).json()
    assert usage2["storage_used_bytes"] == 0


# --- Config / Stalwart ----------------------------------------------------------


def test_config_rejects_wildcard_cors_and_empty_domains():
    with pytest.raises(ValueError):
        Settings(allowed_origins=["*"])
    with pytest.raises(ValueError):
        Settings(managed_domains=[])


async def test_stalwart_rejects_plaintext_base_url():
    adapter = StalwartJmapAdapter(
        StalwartJmapConfig(base_url="http://stalwart.example.com", bearer_token="t")
    )
    with pytest.raises(JmapError):
        await adapter.add_alias(principal_id="1", alias_email="a@example.com")
