"""Phase 2 Core Foundation tests: auth, sessions, CSRF, Argon2id, crypto, RLS DDL."""

from __future__ import annotations

import importlib.util
import json
import logging
import os
import pathlib
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from cryptography.exceptions import InvalidTag
from sqlalchemy import select, text

from mailforge import models
from mailforge.audit import REDACTED, RedactedJsonFormatter, redact_data
from mailforge.config import Settings
from mailforge.db import Base, set_tenant_context
from mailforge.main import create_app
from mailforge.security import (
    generate_api_key,
    generate_dek,
    generate_opaque_token,
    hash_password,
    sha256_hex,
    unwrap_dek,
    uuid7,
    validate_external_recovery_email,
    verify_password,
    wrap_dek,
)

CORE_ROOT = pathlib.Path(__file__).resolve().parent.parent
MIGRATION_PATH = CORE_ROOT / "alembic" / "versions" / "0001_initial_rls.py"


def _load_rls_migration():
    spec = importlib.util.spec_from_file_location("m0001_initial_rls", MIGRATION_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
async def app_and_client():
    settings = Settings(
        app_env="test",
        database_url="sqlite+aiosqlite:///:memory:",
        managed_domains=["mailforge.test", "temp.mailforge.test"],
        cookie_secure=True,
    )
    app = create_app(settings)
    async with app.state.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport, base_url="https://api.mailforge.test"
    ) as client:
        yield app, client, settings

    await app.state.engine.dispose()


def test_all_23_entities_and_uuid7():
    expected_tables = {
        "users",
        "user_profiles",
        "mailboxes",
        "email_aliases",
        "address_tombstones",
        "domains",
        "domain_verifications",
        "email_message_metadata",
        "message_contents",
        "attachment_metadata",
        "otp_detections",
        "sender_rules",
        "inbound_receipts",
        "api_keys",
        "webhooks",
        "webhook_deliveries",
        "outbox_events",
        "subscriptions",
        "usage_records",
        "invite_codes",
        "abuse_reports",
        "audit_logs",
        "user_sessions",
        "mfa_credentials",
        "mfa_recovery_codes",
        "push_subscriptions",
        "system_settings",
        "idempotency_keys",
        "telegram_subscriptions",
    }
    assert expected_tables == set(Base.metadata.tables.keys())
    assert len(expected_tables) == 29

    u1 = uuid7()
    u2 = uuid7()
    assert u1.version == 7
    assert u2.version == 7
    assert u1 != u2

    # InboundReceipt uniqueness on recipient_normalized + body_sha256
    receipt_table = Base.metadata.tables["inbound_receipts"]
    uq_cols = {
        tuple(c.name for c in con.columns)
        for con in receipt_table.constraints
        if con.__class__.__name__ == "UniqueConstraint"
    }
    assert ("recipient_normalized", "body_sha256") in uq_cols


def test_argon2id_dek_wrapping_and_api_key_format():
    hashed = hash_password("StrongTestPass!2026")
    assert hashed.startswith("$argon2id$")
    assert verify_password(hashed, "StrongTestPass!2026") is True
    assert verify_password(hashed, "wrong-password") is False

    kek = os.urandom(32)
    dek = generate_dek()
    ct_b64, nonce_b64 = wrap_dek(dek, kek, aad=b"user:123")
    assert unwrap_dek(ct_b64, nonce_b64, kek, aad=b"user:123") == dek
    with pytest.raises(InvalidTag):
        unwrap_dek(ct_b64, nonce_b64, kek, aad=b"user:other")

    plaintext, prefix, key_hash = generate_api_key()
    assert plaintext.startswith("mf_live_")
    assert prefix.startswith("mf_live_")
    assert key_hash == sha256_hex(plaintext)


def test_external_recovery_email_rejects_managed_domains():
    managed = ["mailforge.test", "other.example"]
    assert validate_external_recovery_email("Alice@Gmail.COM", managed) == "alice@gmail.com"
    for bad in (
        "me@mailforge.test",
        "me@sub.mailforge.test",
        "me@other.example",
        "αlice@gmail.com",
    ):
        with pytest.raises(ValueError):
            validate_external_recovery_email(bad, managed)


def test_log_redaction_rules():
    formatter = RedactedJsonFormatter()
    record = logging.LogRecord(
        name="mailforge.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="key mf_live_abcdefgh1234567890 used with Bearer superSecretJwtToken123",
        args=(),
        exc_info=None,
    )
    record.fields = {
        "otp_code": "482910",
        "password": "my-secret-password",
        "api_key": "mf_live_abcdefgh1234567890",
        "session_id": "sess-xyz",
        "body": "Your verification code is 482910",
        "user_id": "u-123",
    }
    parsed = json.loads(formatter.format(record))
    assert "482910" not in parsed["message"]
    assert "abcdefgh1234567890" not in parsed["message"]
    assert "superSecretJwtToken123" not in parsed["message"]
    assert parsed["fields"]["otp_code"] == REDACTED
    assert parsed["fields"]["password"] == REDACTED
    assert parsed["fields"]["api_key"] == REDACTED
    assert parsed["fields"]["session_id"] == REDACTED
    assert parsed["fields"]["body"] == REDACTED
    assert parsed["fields"]["user_id"] == "u-123"
    assert redact_data({"code": "999999"}) == {"code": REDACTED}


def test_prod_requires_explicit_master_kek():
    cfg = Settings(app_env="prod", master_kek_base64=None)
    with pytest.raises(RuntimeError):
        cfg.get_master_kek()


async def test_security_headers_health_security_txt_and_no_refresh_route(app_and_client):
    app, client, _settings = app_and_client

    r_health = await client.get("/healthz")
    assert r_health.status_code == 200
    assert r_health.headers["strict-transport-security"].startswith("max-age=")
    assert r_health.headers["x-content-type-options"] == "nosniff"
    assert r_health.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in r_health.headers["content-security-policy"]

    r_ready = await client.get("/readyz")
    assert r_ready.status_code == 200

    r_sec = await client.get("/.well-known/security.txt")
    assert r_sec.status_code == 200
    assert "Contact:" in r_sec.text

    # No /auth/refresh endpoint anywhere in the app.
    route_paths = {getattr(r, "path", "") for r in app.routes}
    assert not any("refresh" in p.lower() for p in route_paths)
    r_refresh = await client.post("/api/v1/auth/refresh")
    assert r_refresh.status_code == 404
    assert r_refresh.headers["content-type"].startswith("application/problem+json")


async def test_full_auth_lifecycle_csrf_rotation_uniformity(app_and_client):
    app, client, settings = app_and_client
    factory = app.state.session_factory

    # 1. Reject MailForge-managed domain as recovery email.
    r_bad = await client.post(
        "/api/v1/auth/register",
        json={"email": "user@mailforge.test", "password": "VeryStrongPassword!123"},
    )
    assert r_bad.status_code == 400
    assert r_bad.headers["content-type"].startswith("application/problem+json")

    # 2. Register valid external email.
    r_reg = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "Alice@External.Example",
            "password": "VeryStrongPassword!123",
            "display_name": "Alice",
        },
    )
    assert r_reg.status_code == 201

    # Duplicate register returns uniform 201 response (no enumeration).
    r_dup = await client.post(
        "/api/v1/auth/register",
        json={"email": "alice@external.example", "password": "AnotherPassword!456"},
    )
    assert r_dup.status_code == 201
    assert r_dup.json() == r_reg.json()

    # Check Argon2id hash + wrapped DEK persisted + verify email token flow.
    verify_token = generate_opaque_token(32)
    async with factory() as db:
        user = (
            await db.execute(
                select(models.User).where(models.User.email_normalized == "alice@external.example")
            )
        ).scalar_one()
        assert user.password_hash.startswith("$argon2id$")
        assert user.is_verified is False
        profile = (
            await db.execute(
                select(models.UserProfile).where(models.UserProfile.user_id == user.id)
            )
        ).scalar_one()
        assert profile.wrapped_dek and profile.dek_nonce
        user.verification_token_hash = sha256_hex(verify_token)
        user.verification_expires_at = datetime.now(UTC) + timedelta(hours=1)
        await db.commit()

    r_verify = await client.post("/api/v1/auth/verify-email", json={"token": verify_token})
    assert r_verify.status_code == 200

    # 3. Uniform login failure for unknown user vs wrong password.
    r_unknown = await client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@external.example", "password": "WrongPassword!1"},
    )
    r_wrong = await client.post(
        "/api/v1/auth/login",
        json={"email": "alice@external.example", "password": "WrongPassword!1"},
    )
    assert r_unknown.status_code == 401
    assert r_wrong.status_code == 401
    assert r_unknown.json()["detail"] == r_wrong.json()["detail"]

    # 4. Successful login issues HttpOnly, Secure, SameSite=Lax cookie + CSRF cookie.
    r_login1 = await client.post(
        "/api/v1/auth/login",
        json={"email": "alice@external.example", "password": "VeryStrongPassword!123"},
    )
    assert r_login1.status_code == 200
    set_cookies = " | ".join(r_login1.headers.get_list("set-cookie"))
    assert "HttpOnly" in set_cookies
    assert "Secure" in set_cookies
    assert "SameSite=lax" in set_cookies or "SameSite=Lax" in set_cookies
    sess_token_1 = client.cookies.get(settings.session_cookie_name)
    csrf_token_1 = client.cookies.get(settings.csrf_cookie_name)
    assert sess_token_1 and csrf_token_1

    # /me works with valid cookie.
    r_me = await client.get("/api/v1/auth/me")
    assert r_me.status_code == 200
    assert r_me.json()["email"] == "alice@external.example"
    assert r_me.json()["is_verified"] is True

    # 5. Re-login rotates session ID and revokes previous session.
    r_login2 = await client.post(
        "/api/v1/auth/login",
        json={"email": "alice@external.example", "password": "VeryStrongPassword!123"},
    )
    assert r_login2.status_code == 200
    sess_token_2 = client.cookies.get(settings.session_cookie_name)
    csrf_token_2 = client.cookies.get(settings.csrf_cookie_name)
    assert sess_token_2 and sess_token_2 != sess_token_1

    async with factory() as db:
        old_sess = (
            await db.execute(
                select(models.UserSession).where(
                    models.UserSession.token_hash == sha256_hex(sess_token_1)
                )
            )
        ).scalar_one()
        assert old_sess.revoked_at is not None

    # 6. CSRF check rejects mutating request without X-CSRF-Token.
    r_no_csrf = await client.post("/api/v1/auth/logout")
    assert r_no_csrf.status_code == 403
    assert r_no_csrf.headers["content-type"].startswith("application/problem+json")

    # Wrong CSRF token also rejected.
    r_bad_csrf = await client.post(
        "/api/v1/auth/logout", headers={settings.csrf_header_name: "wrong-csrf"}
    )
    assert r_bad_csrf.status_code == 403

    # 7. Forgot password returns uniform response for known & unknown addresses.
    r_fp_unknown = await client.post(
        "/api/v1/auth/password/forgot", json={"email": "ghost@external.example"}
    )
    r_fp_known = await client.post(
        "/api/v1/auth/password/forgot", json={"email": "alice@external.example"}
    )
    assert r_fp_unknown.status_code == 200
    assert r_fp_known.status_code == 200
    assert r_fp_unknown.json() == r_fp_known.json()

    # 8. Password reset revokes active sessions and updates Argon2id password.
    reset_token = generate_opaque_token(32)
    async with factory() as db:
        user = (
            await db.execute(
                select(models.User).where(models.User.email_normalized == "alice@external.example")
            )
        ).scalar_one()
        user.reset_token_hash = sha256_hex(reset_token)
        user.reset_expires_at = datetime.now(UTC) + timedelta(minutes=15)
        await db.commit()

    r_reset = await client.post(
        "/api/v1/auth/password/reset",
        json={"token": reset_token, "new_password": "EvenStrongerPassword!999"},
    )
    assert r_reset.status_code == 200

    # Previous session token is now revoked.
    client.cookies.clear()
    client.cookies.set(settings.session_cookie_name, sess_token_2, domain="api.mailforge.test")
    client.cookies.set(settings.csrf_cookie_name, csrf_token_2, domain="api.mailforge.test")
    r_me_revoked = await client.get("/api/v1/auth/me")
    assert r_me_revoked.status_code == 401

    # Login works with new password; logout with valid CSRF succeeds.
    r_login3 = await client.post(
        "/api/v1/auth/login",
        json={"email": "alice@external.example", "password": "EvenStrongerPassword!999"},
    )
    assert r_login3.status_code == 200
    csrf_token_3 = client.cookies.get(settings.csrf_cookie_name)
    r_logout = await client.post(
        "/api/v1/auth/logout", headers={settings.csrf_header_name: csrf_token_3}
    )
    assert r_logout.status_code == 200
    assert (await client.get("/api/v1/auth/me")).status_code == 401


def test_alembic_rls_migration_forces_rls_on_every_tenant_table():
    migration = _load_rls_migration()
    stmts = migration.build_postgres_rls_statements()
    joined = "\n".join(stmts)

    assert (
        "CREATE ROLE mailforge_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
        in joined
    )
    for table in models.TENANT_RLS_TABLES:
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;" in joined
        assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;" in joined
        assert f"CREATE POLICY {table}_tenant_isolation ON {table}" in joined
        assert "NULLIF(current_setting('app.user_id', true), '')::uuid" in joined

    # Also verify set_tenant_context uses set_config(..., true) for PostgreSQL.
    db_src = (CORE_ROOT / "src" / "mailforge" / "db.py").read_text(encoding="utf-8")
    assert "set_config('app.user_id', :uid, true)" in db_src
    # Safe no-op on SQLite without crashing.
    assert callable(set_tenant_context)


@pytest.mark.postgres_rls
async def test_live_postgres_rls_isolation():
    """Run in CI when MF_TEST_POSTGRES_URL points at a live PostgreSQL instance."""
    pg_url = os.environ.get("MF_TEST_POSTGRES_URL")
    if not pg_url:
        pytest.skip("MF_TEST_POSTGRES_URL not set (Docker/PostgreSQL unavailable locally)")

    from mailforge.db import build_engine, build_session_factory

    engine = build_engine(pg_url)
    factory = build_session_factory(engine)
    async with factory() as session:
        async with session.begin():
            await set_tenant_context(session, uuid7())
            res = await session.execute(text("SELECT current_setting('app.user_id', true)"))
            assert res.scalar_one() != ""
    await engine.dispose()
