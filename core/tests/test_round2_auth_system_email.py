"""Round-2 Area A tests: system email, MFA login, invites, delete re-auth,
rate limiting, and auth sweep regressions.

No real email is ever sent: transports are capturing fakes or
httpx.MockTransport.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import select

from mailforge import models
from mailforge.config import Settings
from mailforge.db import Base
from mailforge.main import create_app
from mailforge.mfa import compute_totp
from mailforge.rate_limit import RateLimiter
from mailforge.security import sha256_hex
from mailforge.system_email import (
    BrevoTransport,
    LogTransport,
    SystemEmail,
    UnconfiguredTransport,
    build_transport,
)

PASSWORD = "correct-horse-battery-42"


class CapturingTransport:
    def __init__(self) -> None:
        self.sent: list[SystemEmail] = []

    async def send(self, message: SystemEmail) -> bool:
        self.sent.append(message)
        return True


def _settings(**overrides: object) -> Settings:
    base: dict[str, object] = {
        "app_env": "test",
        "database_url": "sqlite+aiosqlite:///:memory:",
        "managed_domains": ["mailforge.test", "temp.mailforge.test"],
        "cookie_secure": True,
        "public_base_url": "https://app.mailforge.test",
    }
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]


@pytest.fixture
async def env():
    app = create_app(_settings())
    transport = CapturingTransport()
    app.state.system_email_transport = transport
    async with app.state.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.mailforge.test"
    ) as client:
        yield app, client, transport
    await app.state.engine.dispose()


async def _drain_mail(app) -> None:
    while app.state.system_email_tasks:
        await asyncio.gather(*list(app.state.system_email_tasks))


async def _register(client, email: str, **extra: object):
    return await client.post(
        "/api/v1/auth/register", json={"email": email, "password": PASSWORD, **extra}
    )


def _token_from_link(text: str, param: str) -> str:
    match = re.search(rf"{param}=([A-Za-z0-9_\-]+)", text)
    assert match, text
    return match.group(1)


async def _register_verify_login(app, client, transport, email: str) -> str:
    assert (await _register(client, email)).status_code == 201
    await _drain_mail(app)
    token = _token_from_link(transport.sent[-1].text, "verify_token")
    r = await client.post("/api/v1/auth/verify-email", json={"token": token})
    assert r.status_code == 200, r.text
    client.cookies.clear()
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    assert r.json()["mfa_required"] is False
    csrf = client.cookies.get("mf_csrf")
    assert csrf
    return csrf


# --- System email: register -> verify -> login end to end --------------------


async def test_register_sends_verification_email_with_dashboard_link(env):
    app, client, transport = env
    r = await _register(client, "new@external.example")
    assert r.status_code == 201
    await _drain_mail(app)
    assert len(transport.sent) == 1
    mail = transport.sent[0]
    assert mail.kind == "verify_email"
    assert mail.to == "new@external.example"
    assert "https://app.mailforge.test/?verify_token=" in mail.text
    assert "verify_token=" in mail.html

    # Login is blocked until verified, then the emailed token unblocks it.
    r = await client.post(
        "/api/v1/auth/login",
        json={"email": "new@external.example", "password": PASSWORD},
    )
    assert r.status_code == 403
    token = _token_from_link(mail.text, "verify_token")
    assert (
        await client.post("/api/v1/auth/verify-email", json={"token": token})
    ).status_code == 200
    # Token is single-use.
    assert (
        await client.post("/api/v1/auth/verify-email", json={"token": token})
    ).status_code == 400
    r = await client.post(
        "/api/v1/auth/login",
        json={"email": "new@external.example", "password": PASSWORD},
    )
    assert r.status_code == 200, r.text


async def test_register_existing_email_uniform_and_no_second_email(env):
    app, client, transport = env
    first = await _register(client, "dup@external.example")
    await _drain_mail(app)
    second = await _register(client, "dup@external.example")
    await _drain_mail(app)
    assert first.status_code == second.status_code == 201
    assert first.json() == second.json()
    assert len(transport.sent) == 1


async def test_forgot_sends_reset_email_uniform_and_reset_revokes_keys(env):
    app, client, transport = env
    csrf = await _register_verify_login(app, client, transport, "reset@external.example")
    key_resp = await client.post(
        "/api/v1/api-keys",
        json={"name": "k", "scopes": ["messages:read"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert key_resp.status_code == 201, key_resp.text
    api_key = key_resp.json()["key"]
    transport.sent.clear()

    known = await client.post(
        "/api/v1/auth/password/forgot", json={"email": "reset@external.example"}
    )
    unknown = await client.post(
        "/api/v1/auth/password/forgot", json={"email": "ghost@external.example"}
    )
    await _drain_mail(app)
    assert known.status_code == unknown.status_code == 200
    assert known.json() == unknown.json()
    assert len(transport.sent) == 1
    mail = transport.sent[0]
    assert mail.kind == "password_reset"
    assert "https://app.mailforge.test/?reset_token=" in mail.text

    token = _token_from_link(mail.text, "reset_token")
    r = await client.post(
        "/api/v1/auth/password/reset",
        json={"token": token, "new_password": "a-brand-new-password-99"},
    )
    assert r.status_code == 200, r.text
    # Old session and API key are both dead after reset.
    assert (await client.get("/api/v1/auth/me")).status_code == 401
    client.cookies.clear()
    r = await client.get("/api/v1/aliases", headers={"Authorization": f"Bearer {api_key}"})
    assert r.status_code == 401


async def test_resend_verification_rotates_token_uniform(env):
    app, client, transport = env
    await _register(client, "resend@external.example")
    await _drain_mail(app)
    old_token = _token_from_link(transport.sent[-1].text, "verify_token")
    transport.sent.clear()

    r = await client.post(
        "/api/v1/auth/verify-email/resend", json={"email": "resend@external.example"}
    )
    ghost = await client.post(
        "/api/v1/auth/verify-email/resend", json={"email": "ghost@external.example"}
    )
    await _drain_mail(app)
    assert r.status_code == ghost.status_code == 200
    assert r.json() == ghost.json()
    assert len(transport.sent) == 1
    new_token = _token_from_link(transport.sent[0].text, "verify_token")
    assert new_token != old_token
    assert (
        await client.post("/api/v1/auth/verify-email", json={"token": old_token})
    ).status_code == 400
    assert (
        await client.post("/api/v1/auth/verify-email", json={"token": new_token})
    ).status_code == 200
    # Already verified: uniform response, no further mail.
    transport.sent.clear()
    await client.post("/api/v1/auth/verify-email/resend", json={"email": "resend@external.example"})
    await _drain_mail(app)
    assert transport.sent == []


async def test_brevo_transport_payload_and_redacted_failure(caplog):
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["api_key"] = request.headers.get("api-key")
        seen["body"] = request.content.decode()
        return httpx.Response(201, json={"messageId": "x"})

    transport = BrevoTransport(
        api_key="test-key-not-real",
        from_email="no-reply@mailforge.test",
        from_name="MailForge",
        client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    message = SystemEmail(
        to="user@external.example",
        subject="Verify",
        text="link https://app.mailforge.test/?verify_token=SECRETTOKEN",
        html="<p>link</p>",
        kind="verify_email",
    )
    assert await transport.send(message) is True
    assert seen["url"] == "https://api.brevo.com/v3/smtp/email"
    assert seen["api_key"] == "test-key-not-real"
    assert '"sender"' in str(seen["body"]) and "textContent" in str(seen["body"])

    failing = BrevoTransport(
        api_key="test-key-not-real",
        from_email="no-reply@mailforge.test",
        from_name="MailForge",
        client=httpx.AsyncClient(
            transport=httpx.MockTransport(lambda req: httpx.Response(401, text="nope"))
        ),
    )
    with caplog.at_level(logging.INFO, logger="mailforge.system_email"):
        assert await failing.send(message) is False
    assert "SECRETTOKEN" not in caplog.text
    assert "user@external.example" not in caplog.text
    assert "test-key-not-real" not in caplog.text


async def test_unconfigured_and_log_transport_fail_closed_in_prod(caplog):
    prod = _settings(app_env="prod", system_email_provider="brevo")
    transport = build_transport(prod)
    assert isinstance(transport, UnconfiguredTransport)
    message = SystemEmail(
        to="user@external.example",
        subject="Verify",
        text="https://app.mailforge.test/?verify_token=SECRETTOKEN",
        html="x",
        kind="verify_email",
    )
    with caplog.at_level(logging.INFO, logger="mailforge.system_email"):
        assert await transport.send(message) is False
    assert "SECRETTOKEN" not in caplog.text
    assert "user@external.example" not in caplog.text

    # Log transport is explicit dev opt-in only.
    assert isinstance(
        build_transport(_settings(app_env="prod", system_email_provider="log")),
        UnconfiguredTransport,
    )
    assert isinstance(
        build_transport(_settings(app_env="dev", system_email_provider="log")),
        LogTransport,
    )
    # Brevo configured via env-alias field names.
    configured = build_transport(
        _settings(
            app_env="prod",
            brevo_api_key="k",
            system_email_from="no-reply@mailforge.test",
        )
    )
    assert isinstance(configured, BrevoTransport)


# --- MFA at login -------------------------------------------------------------


async def _enroll_totp(client, csrf: str) -> tuple[str, list[str]]:
    headers = {"X-CSRF-Token": csrf}
    setup = await client.post("/api/v1/mfa/totp/setup", json={}, headers=headers)
    assert setup.status_code == 201, setup.text
    secret = setup.json()["secret"]
    ver = await client.post(
        "/api/v1/mfa/totp/verify", json={"code": compute_totp(secret)}, headers=headers
    )
    assert ver.status_code == 200, ver.text
    return secret, ver.json()["recovery_codes"]


async def _logout(client, csrf: str) -> None:
    r = await client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200, r.text
    client.cookies.clear()


async def test_mfa_login_challenge_totp_and_replay(env):
    app, client, transport = env
    csrf = await _register_verify_login(app, client, transport, "mfa@external.example")
    secret, _codes = await _enroll_totp(client, csrf)
    await _logout(client, csrf)

    # Password alone: challenge, and crucially NO session cookie.
    r = await client.post(
        "/api/v1/auth/login", json={"email": "mfa@external.example", "password": PASSWORD}
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mfa_required"] is True
    assert body["mfa_challenge_token"]
    assert "mf_session" not in client.cookies
    assert (await client.get("/api/v1/auth/me")).status_code == 401

    # Wrong code rejected; challenge still usable within its TTL.
    bad = await client.post(
        "/api/v1/auth/login/mfa",
        json={"challenge_token": body["mfa_challenge_token"], "code": "000000"},
    )
    assert bad.status_code == 401
    # Next-step code (enrollment claimed the current step; +1 skew allowed).
    code = compute_totp(secret, timestamp=time.time() + 30)
    ok = await client.post(
        "/api/v1/auth/login/mfa",
        json={"challenge_token": body["mfa_challenge_token"], "code": code},
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["mfa_required"] is False
    assert ok.json()["email"] == "mfa@external.example"
    assert (await client.get("/api/v1/auth/me")).status_code == 200

    # Replay: same TOTP code against a fresh challenge must fail.
    csrf2 = client.cookies.get("mf_csrf")
    await _logout(client, csrf2)
    r = await client.post(
        "/api/v1/auth/login", json={"email": "mfa@external.example", "password": PASSWORD}
    )
    replay = await client.post(
        "/api/v1/auth/login/mfa",
        json={"challenge_token": r.json()["mfa_challenge_token"], "code": code},
    )
    assert replay.status_code == 401
    # Tampered challenge rejected.
    tampered = r.json()["mfa_challenge_token"][:-2] + "xx"
    bad_challenge = await client.post(
        "/api/v1/auth/login/mfa",
        json={
            "challenge_token": tampered,
            "code": compute_totp(secret, timestamp=time.time() + 60),
        },
    )
    assert bad_challenge.status_code == 401


async def test_mfa_login_recovery_code_single_use(env):
    app, client, transport = env
    csrf = await _register_verify_login(app, client, transport, "rec@external.example")
    _secret, codes = await _enroll_totp(client, csrf)
    await _logout(client, csrf)

    async def login_with_recovery(code: str):
        r = await client.post(
            "/api/v1/auth/login",
            json={"email": "rec@external.example", "password": PASSWORD},
        )
        assert r.json()["mfa_required"] is True
        return await client.post(
            "/api/v1/auth/login/mfa",
            json={"challenge_token": r.json()["mfa_challenge_token"], "recovery_code": code},
        )

    assert (await login_with_recovery(codes[0])).status_code == 200
    csrf2 = client.cookies.get("mf_csrf")
    await _logout(client, csrf2)
    # Same recovery code again: single-use claim must reject it.
    assert (await login_with_recovery(codes[0])).status_code == 401
    assert (await login_with_recovery(codes[1])).status_code == 200


# --- Invite-only registration ---------------------------------------------------


@pytest.fixture
async def invite_env():
    app = create_app(_settings(invite_only=True))
    transport = CapturingTransport()
    app.state.system_email_transport = transport
    async with app.state.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.mailforge.test"
    ) as client:
        yield app, client, transport
    await app.state.engine.dispose()


async def _add_invite(app, raw_code: str, **kw: object) -> None:
    async with app.state.session_factory() as db:
        db.add(models.InviteCode(code_hash=sha256_hex(raw_code), **kw))
        await db.commit()


async def _invite_uses(app, raw_code: str) -> int:
    async with app.state.session_factory() as db:
        invite = (
            await db.execute(
                select(models.InviteCode).where(models.InviteCode.code_hash == sha256_hex(raw_code))
            )
        ).scalar_one()
        return invite.uses_count


async def test_invite_only_enforced_and_atomic_redemption(invite_env):
    app, client, transport = invite_env
    await _add_invite(app, "INVITE-ONE")
    await _add_invite(app, "INVITE-MULTI", max_uses=2)
    await _add_invite(app, "INVITE-EXPIRED", expires_at=datetime.now(UTC) - timedelta(days=1))
    await _add_invite(app, "INVITE-REVOKED", revoked_at=datetime.now(UTC))

    assert (await _register(client, "a@external.example")).status_code == 403
    assert (await _register(client, "a@external.example", invite_code="WRONG")).status_code == 403
    assert (
        await _register(client, "a@external.example", invite_code="INVITE-EXPIRED")
    ).status_code == 403
    assert (
        await _register(client, "a@external.example", invite_code="INVITE-REVOKED")
    ).status_code == 403

    ok = await _register(client, "a@external.example", invite_code="INVITE-ONE")
    assert ok.status_code == 201, ok.text
    await _drain_mail(app)
    assert await _invite_uses(app, "INVITE-ONE") == 1
    # Single-use code cannot register a second account.
    assert (
        await _register(client, "b@external.example", invite_code="INVITE-ONE")
    ).status_code == 403
    # Existing email + valid code: uniform 201, code NOT consumed.
    dup = await _register(client, "a@external.example", invite_code="INVITE-MULTI")
    assert dup.status_code == 201
    assert await _invite_uses(app, "INVITE-MULTI") == 0
    # Multi-use code works up to max_uses.
    assert (
        await _register(client, "c@external.example", invite_code="INVITE-MULTI")
    ).status_code == 201
    assert (
        await _register(client, "d@external.example", invite_code="INVITE-MULTI")
    ).status_code == 201
    assert (
        await _register(client, "e@external.example", invite_code="INVITE-MULTI")
    ).status_code == 403
    assert await _invite_uses(app, "INVITE-MULTI") == 2


# --- DELETE /account password re-auth -------------------------------------------


async def test_delete_account_requires_password_reauth(env):
    app, client, transport = env
    csrf = await _register_verify_login(app, client, transport, "del@external.example")
    headers = {"X-CSRF-Token": csrf}

    no_body = await client.request("DELETE", "/api/v1/account", headers=headers)
    assert no_body.status_code == 422
    wrong = await client.request(
        "DELETE", "/api/v1/account", json={"password": "not-the-password-1"}, headers=headers
    )
    assert wrong.status_code == 403
    assert (await client.get("/api/v1/auth/me")).status_code == 200

    ok = await client.request(
        "DELETE", "/api/v1/account", json={"password": PASSWORD}, headers=headers
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["deleted"] is True
    assert (await client.get("/api/v1/auth/me")).status_code == 401
    async with app.state.session_factory() as db:
        user = (
            await db.execute(
                select(models.User).where(models.User.email_normalized == "del@external.example")
            )
        ).scalar_one()
        assert user.is_active is False


# --- Rate limiting ---------------------------------------------------------------


def test_rate_limiter_window_and_retry_after():
    limiter = RateLimiter()
    for i in range(3):
        decision = limiter.check("k", limit=3, window_seconds=60, now=1000.0 + i)
        assert decision.allowed
        assert decision.remaining == 2 - i
    blocked = limiter.check("k", limit=3, window_seconds=60, now=1003.0)
    assert not blocked.allowed
    assert blocked.retry_after >= 1
    # New window after expiry.
    assert limiter.check("k", limit=3, window_seconds=60, now=1061.0).allowed
    # Independent keys do not share counters.
    assert limiter.check("other", limit=3, window_seconds=60, now=1003.0).allowed


async def test_auth_rate_limit_returns_429_with_retry_after(env):
    _app, client, _transport = env
    # Forgot-password per-email limit is 5/hour.
    for _ in range(5):
        r = await client.post("/api/v1/auth/password/forgot", json={"email": "rl@external.example"})
        assert r.status_code == 200
    blocked = await client.post(
        "/api/v1/auth/password/forgot", json={"email": "rl@external.example"}
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) >= 1
    assert blocked.headers["X-RateLimit-Remaining"] == "0"


async def test_api_rate_limit_headers_are_real(env):
    app, client, transport = env
    await _register_verify_login(app, client, transport, "hdr@external.example")
    first = await client.get("/api/v1/auth/me")
    second = await client.get("/api/v1/auth/me")
    assert first.headers["X-RateLimit-Limit"] == "600"
    assert (
        int(second.headers["X-RateLimit-Remaining"])
        == int(first.headers["X-RateLimit-Remaining"]) - 1
    )


# --- Sweep regressions -------------------------------------------------------------


async def test_csrf_token_stored_hashed(env):
    app, client, transport = env
    csrf = await _register_verify_login(app, client, transport, "csrf@external.example")
    async with app.state.session_factory() as db:
        session = (await db.execute(select(models.UserSession))).scalars().first()
        assert session is not None
        assert session.csrf_token != csrf
        assert session.csrf_token == sha256_hex(csrf)
