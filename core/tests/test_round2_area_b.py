"""Round 2 Area B: RLS role model, webhook/SSE/push/telegram dispatch,
domain DNS verification, encrypted attachments, DB kill switches/idempotency.
"""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import os
import pathlib
import time
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from uuid import UUID

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import select, text, update

from mailforge import models
from mailforge.api_v1 import _sse_event_stream
from mailforge.config import Settings
from mailforge.db import (
    Base,
    _context_statements,
    build_engine,
    build_session_factory,
    current_context,
    set_system_context,
    set_tenant_context,
)
from mailforge.events import EventBus, build_tenant_event
from mailforge.ingest import build_message_aad, compute_signature, encrypt_text
from mailforge.main import create_app
from mailforge.notifications.web_push import (
    build_vapid_authorization,
    encrypt_web_push_payload,
    generate_vapid_keypair,
    send_web_push,
)
from mailforge.security import generate_opaque_token, sha256_hex, unwrap_dek, uuid7
from mailforge.tasks import broker, dispatch_event_notifications, dispatch_pending_outbox
from mailforge.webhooks import verify_standard_webhook

CORE_ROOT = pathlib.Path(__file__).resolve().parent.parent
HMAC_SECRET = "round2-test-hmac-secret"  # noqa: S105 - test fixture value
PUBLIC_RESOLVER = lambda host, port: ["93.184.216.34"]  # noqa: E731


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


@pytest.fixture
async def env():
    vapid_public, vapid_private = generate_vapid_keypair()
    settings = Settings(
        app_env="test",
        database_url="sqlite+aiosqlite:///:memory:",
        managed_domains=["mailforge.test", "temp.mailforge.test"],
        ingest_hmac_secret=HMAC_SECRET,
        trusted_authserv_id="mx.mailforge.test",
        cookie_secure=True,
        domain_mx_host="mail.example.com",
        vapid_public_key=vapid_public,
        vapid_private_key=vapid_private,
        vapid_subject="mailto:postmaster@mailforge.test",
        telegram_bot_token="123456:test-bot-token",
        sse_heartbeat_seconds=0.05,
        sse_poll_seconds=0.05,
    )
    app = create_app(settings)
    app.state.webhook_resolver = PUBLIC_RESOLVER
    app.state.push_resolver = PUBLIC_RESOLVER
    async with app.state.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport, base_url="https://api.mailforge.test"
    ) as client:
        yield app, client, settings
    await app.state.engine.dispose()


async def _register_and_login(client, factory, *, email, is_admin=False):
    password = "StrongTestPass!2026"  # noqa: S105 - test fixture value
    r_reg = await client.post("/api/v1/auth/register", json={"email": email, "password": password})
    assert r_reg.status_code == 201
    async with factory() as db:
        user = (
            await db.execute(
                select(models.User).where(models.User.email_normalized == email.lower())
            )
        ).scalar_one()
        user.is_verified = True
        user.is_admin = is_admin
        user_id = user.id
        await db.commit()
    client.cookies.clear()
    r_login = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r_login.status_code == 200
    csrf = client.cookies.get("mf_csrf")
    assert csrf
    return user_id, csrf


def _headers(csrf, extra=None):
    hdrs = {"X-CSRF-Token": csrf}
    if extra:
        hdrs.update(extra)
    return hdrs


def _signed_eml(*, recipient, sender, subject, body_text, attachment=None):
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Message-ID"] = f"<{generate_opaque_token(8)}@sender.example>"
    msg["Authentication-Results"] = "mx.mailforge.test; spf=pass; dkim=pass; dmarc=pass"
    msg.set_content(body_text, subtype="plain", charset="utf-8")
    if attachment:
        name, content = attachment
        msg.add_attachment(content, maintype="application", subtype="octet-stream", filename=name)
    raw = msg.as_bytes()
    ts = str(int(time.time()))
    sig = compute_signature(HMAC_SECRET, ts, recipient, sender, raw)
    return raw, {
        "Content-Type": "message/rfc822",
        "X-MF-Recipient": recipient,
        "X-MF-Sender": sender,
        "X-MF-Timestamp": ts,
        "X-MF-Signature": sig,
    }


async def _mailbox_dek(factory, settings, user_id):
    async with factory() as db:
        mailbox = (
            await db.execute(
                select(models.Mailbox).where(
                    models.Mailbox.user_id == user_id, models.Mailbox.is_default.is_(True)
                )
            )
        ).scalar_one()
        return mailbox, unwrap_dek(
            mailbox.wrapped_dek,
            mailbox.dek_nonce,
            settings.get_master_kek(),
            aad=f"mailbox:{user_id}".encode("ascii"),
        )


# ---------------------------------------------------------------------------
# 1. RLS role model
# ---------------------------------------------------------------------------


def test_rls_context_statements():
    tenant = _context_statements({"kind": "tenant", "user_id": str(uuid7())})
    assert tenant[0][0] == "SET LOCAL ROLE mailforge_app"
    assert "set_config('app.user_id', :uid, true)" in tenant[1][0]
    system = _context_statements({"kind": "system"})
    assert system[0][0] == "SET LOCAL ROLE mailforge_system"


async def test_session_context_recorded_and_survives_commit(env):
    app, _client, _settings = env
    factory = app.state.session_factory
    uid = uuid7()
    async with factory() as db:
        await set_system_context(db)
        assert current_context(db) == {"kind": "system"}
        await set_tenant_context(db, uid)
        assert current_context(db) == {"kind": "tenant", "user_id": str(uid)}
        await db.commit()
        # Recorded context is re-applied by after_begin on the next
        # transaction, so a mid-request commit cannot drop tenant scope.
        assert current_context(db) == {"kind": "tenant", "user_id": str(uid)}


def test_migration_0003_role_model_statements():
    spec = importlib.util.spec_from_file_location(
        "m0003", CORE_ROOT / "alembic" / "versions" / "0003_rls_roles_and_stubs.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    joined = "\n".join(module.build_postgres_rls_statements())
    assert "CREATE ROLE mailforge_system NOLOGIN NOSUPERUSER" in joined
    assert "CREATE ROLE mailforge_login NOLOGIN NOSUPERUSER" in joined
    assert "ALTER ROLE mailforge_login NOSUPERUSER NOBYPASSRLS NOINHERIT" in joined
    assert "GRANT mailforge_app, mailforge_system TO mailforge_login" in joined
    assert "REVOKE mailforge_system FROM mailforge_app" in joined
    # Login role itself gets no direct table grants (fail closed).
    for line in joined.splitlines():
        if "GRANT SELECT" in line:
            assert "mailforge_login" not in line
    for table in models.TENANT_RLS_TABLES:
        assert f"CREATE POLICY {table}_tenant_isolation ON {table}" in joined
        assert "FOR ALL TO mailforge_app" in joined
        assert f"CREATE POLICY {table}_system_access ON {table}" in joined
        assert "FOR ALL TO mailforge_system" in joined
        assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;" in joined


@pytest.mark.postgres_rls
async def test_live_postgres_rls_isolation_comprehensive():
    """Live PG: tenant select/insert/update/delete isolation, fail-closed
    login role, system-role bootstrap, tenant cannot assume system role.

    Requires migrations applied (CI runs `alembic upgrade head` first).
    Exact CI command:
      MF_TEST_POSTGRES_URL=postgresql+asyncpg://postgres:***@localhost:5432/mailforge_test \
      MF_DATABASE_URL=$MF_TEST_POSTGRES_URL uv run alembic -c alembic.ini upgrade head
      MF_TEST_POSTGRES_URL=... uv run pytest -m postgres_rls -v
    """
    pg_url = os.environ.get("MF_TEST_POSTGRES_URL")
    if not pg_url:
        pytest.skip("MF_TEST_POSTGRES_URL not set (no live PostgreSQL in this VM)")

    engine = build_engine(pg_url)
    factory = build_session_factory(engine)
    user_a, user_b = uuid7(), uuid7()
    mailbox_a, mailbox_b = uuid7(), uuid7()
    alias_a, alias_b = uuid7(), uuid7()
    session_token_hash = sha256_hex("live-rls-session-token")
    try:
        # Seed under the system role (owner/superuser connection + SET ROLE).
        async with factory() as db:
            async with db.begin():
                await set_system_context(db)
                await db.execute(
                    text(
                        "DELETE FROM users WHERE email_normalized IN "
                        "('alice-rls@external.example', 'bob-rls@external.example')"
                    )
                )
                for uid, mid, aid, local in (
                    (user_a, mailbox_a, alias_a, "alice-rls"),
                    (user_b, mailbox_b, alias_b, "bob-rls"),
                ):
                    await db.execute(
                        text(
                            "INSERT INTO users (id, email_normalized, password_hash, "
                            "is_active, is_verified, is_admin, created_at, updated_at) "
                            "VALUES (:id, :email, 'x', true, true, false, now(), now())"
                        ),
                        {"id": uid, "email": f"{local}@external.example"},
                    )
                    await db.execute(
                        text(
                            "INSERT INTO mailboxes (id, user_id, name, is_default, "
                            "wrapped_dek, dek_nonce, kek_version, storage_used_bytes, "
                            "created_at, updated_at) VALUES (:id, :uid, 'Primary', true, "
                            "'x', 'x', 1, 0, now(), now())"
                        ),
                        {"id": mid, "uid": uid},
                    )
                    await db.execute(
                        text(
                            "INSERT INTO email_aliases (id, user_id, mailbox_id, "
                            "address_normalized, local_part, domain, kind, status, "
                            "created_at, updated_at) VALUES (:id, :uid, :mid, :addr, "
                            ":local, 'mailforge.test', 'permanent', 'active', now(), now())"
                        ),
                        {
                            "id": aid,
                            "uid": uid,
                            "mid": mid,
                            "addr": f"{local}@mailforge.test",
                            "local": local,
                        },
                    )
                await db.execute(
                    text(
                        "INSERT INTO user_sessions (id, user_id, token_hash, csrf_token, "
                        "expires_at, is_admin_verified, created_at, updated_at) VALUES "
                        "(:id, :uid, :hash, 'csrf', now() + interval '1 day', false, "
                        "now(), now())"
                    ),
                    {"id": uuid7(), "uid": user_a, "hash": session_token_hash},
                )

        # Tenant A: sees only own alias; cross-tenant write paths denied.
        async with factory() as db:
            async with db.begin():
                await set_tenant_context(db, user_a)
                rows = (
                    (await db.execute(text("SELECT id FROM email_aliases ORDER BY local_part")))
                    .scalars()
                    .all()
                )
                assert [str(r) for r in rows] == [str(alias_a)]
                upd = await db.execute(
                    text("UPDATE email_aliases SET notes='x' WHERE id=:id"), {"id": alias_b}
                )
                assert upd.rowcount == 0
                dele = await db.execute(
                    text("DELETE FROM email_aliases WHERE id=:id"), {"id": alias_b}
                )
                assert dele.rowcount == 0
        async with factory() as db:
            with pytest.raises(Exception):  # noqa: B017 - RLS WITH CHECK violation
                async with db.begin():
                    await set_tenant_context(db, user_a)
                    await db.execute(
                        text(
                            "INSERT INTO email_aliases (id, user_id, mailbox_id, "
                            "address_normalized, local_part, domain, kind, status, "
                            "created_at, updated_at) VALUES (:id, :uid, :mid, "
                            "'evil@mailforge.test', 'evil', 'mailforge.test', "
                            "'permanent', 'active', now(), now())"
                        ),
                        {"id": uuid7(), "uid": user_b, "mid": mailbox_b},
                    )
        # A login that is only a member of mailforge_app cannot assume the
        # system role (SET ROLE checks session-user membership, so this
        # must be tested from a tenant-only login, not the superuser).
        async with factory() as db:
            async with db.begin():
                await db.execute(
                    text(
                        "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles "
                        "WHERE rolname='mf_test_tenant_only') THEN "
                        "CREATE ROLE mf_test_tenant_only LOGIN PASSWORD 'test-only'; "
                        "END IF; END $$"
                    )
                )
                await db.execute(text("GRANT mailforge_app TO mf_test_tenant_only"))
        from sqlalchemy.engine import make_url

        tenant_url = make_url(pg_url).set(username="mf_test_tenant_only", password="test-only")
        tenant_engine = build_engine(tenant_url.render_as_string(hide_password=False))
        tenant_factory = build_session_factory(tenant_engine)
        try:
            async with tenant_factory() as db:
                async with db.begin():
                    await set_tenant_context(db, user_a)
                    rows = (await db.execute(text("SELECT id FROM email_aliases"))).scalars().all()
                    assert [str(r) for r in rows] == [str(alias_a)]
            async with tenant_factory() as db:
                with pytest.raises(Exception):  # noqa: B017 - permission denied
                    async with db.begin():
                        await db.execute(text("SET LOCAL ROLE mailforge_system"))
        finally:
            await tenant_engine.dispose()
        # Login role with no SET ROLE can read nothing (fail closed).
        async with factory() as db:
            with pytest.raises(Exception):  # noqa: B017 - permission denied
                async with db.begin():
                    await db.execute(text("SET LOCAL ROLE mailforge_login"))
                    await db.execute(text("SELECT count(*) FROM email_aliases"))
        # System role: bootstrap session lookup + cross-tenant admin count.
        async with factory() as db:
            async with db.begin():
                await set_system_context(db)
                found = (
                    await db.execute(
                        text("SELECT user_id FROM user_sessions WHERE token_hash=:h"),
                        {"h": session_token_hash},
                    )
                ).scalar_one()
                assert str(found) == str(user_a)
                count = (
                    await db.execute(
                        text("SELECT count(*) FROM email_aliases WHERE local_part LIKE '%-rls'")
                    )
                ).scalar_one()
                assert count == 2
    finally:
        async with factory() as db:
            async with db.begin():
                await set_system_context(db)
                await db.execute(
                    text("DELETE FROM users WHERE id IN (:a, :b)"),
                    {"a": user_a, "b": user_b},
                )
        async with factory() as db:
            async with db.begin():
                await db.execute(text("DROP ROLE IF EXISTS mf_test_tenant_only"))
        await engine.dispose()


# ---------------------------------------------------------------------------
# 2. Webhook dispatch
# ---------------------------------------------------------------------------


async def _seed_webhook(
    factory, settings, user_id, *, events, secret="whsec_" + _b64url(b"s" * 24)
):
    mailbox, dek = await _mailbox_dek(factory, settings, user_id)
    hook_id = uuid7()
    aad = build_message_aad(f"webhook:{hook_id}", str(hook_id), field="webhook_secret")
    enc = encrypt_text(dek, json.dumps({"primary": secret, "previous": None}), aad)
    async with factory() as db:
        db.add(
            models.Webhook(
                id=hook_id,
                user_id=user_id,
                url="https://hooks.example.com/inbound",
                events_json=events,
                signing_secret_ciphertext=enc.ciphertext,
                signing_secret_nonce=enc.nonce,
                key_version=1,
                enabled=True,
            )
        )
        await db.commit()
    return hook_id, secret


async def test_webhook_dispatch_retry_include_otp_and_signing(env):
    app, client, settings = env
    factory = app.state.session_factory
    user_id, _csrf = await _register_and_login(client, factory, email="hook@external.example")
    hook_otp, secret = await _seed_webhook(
        factory, settings, user_id, events=["otp.detected", "otp.detected.include_code"]
    )
    hook_plain, _ = await _seed_webhook(factory, settings, user_id, events=["message.received"])

    mailbox, dek = await _mailbox_dek(factory, settings, user_id)
    message_id, alias_id = uuid7(), uuid7()
    enc_otp = encrypt_text(
        dek, "482910", build_message_aad(str(user_id), str(message_id), field="otp")
    )
    async with factory() as db:
        db.add(
            models.EmailAlias(
                id=alias_id,
                user_id=user_id,
                mailbox_id=mailbox.id,
                address_normalized="hookbox@mailforge.test",
                local_part="hookbox",
                domain="mailforge.test",
                kind="permanent",
                status="active",
            )
        )
        db.add(
            models.EmailMessageMetadata(
                id=message_id,
                user_id=user_id,
                mailbox_id=mailbox.id,
                alias_id=alias_id,
                sender_address="noreply@bank.example",
                sender_domain="bank.example",
                recipient_normalized="hookbox@mailforge.test",
                subject_preview="Code",
                folder="inbox",
                size_bytes=100,
            )
        )
        await db.flush()
        db.add(
            models.OtpDetection(
                user_id=user_id,
                message_id=message_id,
                code_ciphertext=enc_otp.ciphertext,
                code_nonce=enc_otp.nonce,
                key_version=1,
                confidence=0.99,
                status="confirmed",
                signals_json={},
            )
        )
        event = models.OutboxEvent(
            user_id=user_id,
            event_type="otp.detected",
            payload_json={"message_id": str(message_id), "alias_id": str(alias_id)},
            status="pending",
        )
        db.add(event)
        await db.commit()
        event_id = event.id

    requests: list[httpx.Request] = []
    status_plan = [500, 500, 200, 200]

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(status_plan.pop(0) if status_plan else 200, json={})

    transport = httpx.MockTransport(handler)
    now = datetime.now(UTC)
    async with factory() as db:
        attempted = await dispatch_pending_outbox(
            db,
            settings=settings,
            resolver=PUBLIC_RESOLVER,
            transport=transport,
            now=now,
            notify=False,
        )
    assert attempted == 2  # both hooks matched (otp + message.received subscriber)

    async with factory() as db:
        deliveries = (await db.execute(select(models.WebhookDelivery))).scalars().all()
        assert len(deliveries) == 2
        assert all(d.status == "retrying" and d.attempts == 1 for d in deliveries)
        assert all(d.next_retry_at is not None for d in deliveries)
        assert all(d.outbox_event_id == event_id for d in deliveries)
        outbox = (await db.execute(select(models.OutboxEvent))).scalar_one()
        assert outbox.status == "published"

    # Payloads: opted-in hook carries the code, plain hook never does.
    bodies = [json.loads(r.content) for r in requests]
    assert sum(1 for b in bodies if b["data"].get("otp", {}).get("code") == "482910") == 1
    assert sum(1 for b in bodies if "otp" not in b["data"]) == 1
    assert all(b["id"] == str(event_id) for b in bodies)
    # Signature verifies against the hook secret with stable webhook-id.
    first = requests[0]
    assert verify_standard_webhook(
        secret=secret,
        webhook_id=first.headers["webhook-id"],
        timestamp=first.headers["webhook-timestamp"],
        body=first.content.decode(),
        signature_header=first.headers["webhook-signature"],
        now_ts=int(first.headers["webhook-timestamp"]),
    )

    # Not yet due: no re-attempt. After backoff: retried and delivered.
    async with factory() as db:
        attempted = await dispatch_pending_outbox(
            db,
            settings=settings,
            resolver=PUBLIC_RESOLVER,
            transport=transport,
            now=now + timedelta(seconds=5),
            notify=False,
        )
    assert attempted == 0
    async with factory() as db:
        attempted = await dispatch_pending_outbox(
            db,
            settings=settings,
            resolver=PUBLIC_RESOLVER,
            transport=transport,
            now=now + timedelta(hours=1),
            notify=False,
        )
    assert attempted == 2
    async with factory() as db:
        deliveries = (await db.execute(select(models.WebhookDelivery))).scalars().all()
        assert all(d.status == "delivered" and d.attempts == 2 for d in deliveries)


async def test_webhook_dead_letter_and_redeliver(env):
    app, client, settings = env
    factory = app.state.session_factory
    user_id, csrf = await _register_and_login(client, factory, email="dead@external.example")
    hook_id, _secret = await _seed_webhook(factory, settings, user_id, events=["message.received"])
    delivery_id = uuid7()
    async with factory() as db:
        db.add(
            models.WebhookDelivery(
                id=delivery_id,
                user_id=user_id,
                webhook_id=hook_id,
                event_type="message.received",
                message_id=uuid7(),
                status="retrying",
                attempts=6,
                next_retry_at=datetime.now(UTC) - timedelta(seconds=1),
            )
        )
        await db.commit()

    transport = httpx.MockTransport(lambda request: httpx.Response(500, json={}))
    async with factory() as db:
        await dispatch_pending_outbox(
            db, settings=settings, resolver=PUBLIC_RESOLVER, transport=transport, notify=False
        )
    async with factory() as db:
        delivery = (await db.execute(select(models.WebhookDelivery))).scalar_one()
        assert delivery.status == "dead_letter"
        assert delivery.attempts == 7

    r = await client.post(
        f"/api/v1/webhooks/{hook_id}/deliveries/{delivery_id}/redeliver",
        headers=_headers(csrf),
    )
    assert r.status_code == 200
    assert r.json()["queued"] is True

    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={}))
    async with factory() as db:
        attempted = await dispatch_pending_outbox(
            db, settings=settings, resolver=PUBLIC_RESOLVER, transport=transport, notify=False
        )
    assert attempted == 1
    async with factory() as db:
        delivery = (await db.execute(select(models.WebhookDelivery))).scalar_one()
        assert delivery.status == "delivered"


def test_taskiq_broker_has_tasks_registered():
    names = {t.task_name for t in broker.get_all_tasks().values()}
    assert "mailforge.dispatch_outbox" in names
    assert "mailforge.periodic_maintenance" in names


# ---------------------------------------------------------------------------
# 3. SSE events
# ---------------------------------------------------------------------------


async def test_sse_stream_pubsub_tenant_isolation_and_heartbeat(env):
    app, client, _settings = env
    factory = app.state.session_factory
    user_id, _csrf = await _register_and_login(client, factory, email="sse@external.example")
    bus = EventBus()
    stream = _sse_event_stream(
        user_id=user_id,
        session_factory=factory,
        event_bus=bus,
        heartbeat_seconds=0.05,
        poll_seconds=0.05,
        max_events=1,
    )
    chunks: list[str] = []

    async def collect():
        async for chunk in stream:
            chunks.append(chunk)

    task = asyncio.create_task(collect())
    await asyncio.sleep(0.12)
    # Another tenant's event must never reach this stream.
    bus.publish(
        uuid7(),
        build_tenant_event(
            event_id=str(uuid7()),
            event_type="message.received",
            message_id=str(uuid7()),
            alias_id=None,
        ),
    )
    bus.publish(
        user_id,
        build_tenant_event(
            event_id=str(uuid7()),
            event_type="otp.detected",
            message_id=str(uuid7()),
            alias_id=None,
        ),
    )
    await asyncio.wait_for(task, timeout=5)
    text_out = "".join(chunks)
    assert "event: connected" in text_out
    assert ": heartbeat" in text_out
    assert "event: otp.detected" in text_out
    assert "event: message.received" not in text_out
    assert bus.subscriber_count(user_id) == 0


async def test_sse_stream_db_poll_fallback(env):
    app, client, _settings = env
    factory = app.state.session_factory
    user_id, _csrf = await _register_and_login(client, factory, email="poll@external.example")
    bus = EventBus()
    stream = _sse_event_stream(
        user_id=user_id,
        session_factory=factory,
        event_bus=bus,
        heartbeat_seconds=5,
        poll_seconds=0.05,
        max_events=1,
    )
    chunks: list[str] = []

    async def collect():
        async for chunk in stream:
            chunks.append(chunk)

    task = asyncio.create_task(collect())
    await asyncio.sleep(0.12)
    # No pub/sub publish: the outbox row alone must be picked up by polling.
    async with factory() as db:
        db.add(
            models.OutboxEvent(
                user_id=user_id,
                event_type="message.received",
                payload_json={"message_id": str(uuid7()), "alias_id": None},
                status="pending",
            )
        )
        await db.commit()
    await asyncio.wait_for(task, timeout=5)
    assert "event: message.received" in "".join(chunks)


async def test_sse_requires_auth(env):
    _app, client, _settings = env
    client.cookies.clear()
    r = await client.get("/api/v1/events?once=true")
    assert r.status_code == 401


# ---------------------------------------------------------------------------
# 4. Web push + Telegram dispatch
# ---------------------------------------------------------------------------


def _ua_keys():
    ua = ec.generate_private_key(ec.SECP256R1())
    ua_pub = ua.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return ua, ua_pub, bytes(range(16))


def _decrypt_push(body: bytes, ua, ua_pub: bytes, auth: bytes) -> bytes:
    salt = body[:16]
    idlen = body[20]
    as_pub_raw = body[21 : 21 + idlen]
    ciphertext = body[21 + idlen :]
    as_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), as_pub_raw)
    shared = ua.exchange(ec.ECDH(), as_pub)
    ikm = HKDF(hashes.SHA256(), 32, auth, b"WebPush: info\x00" + ua_pub + as_pub_raw).derive(shared)
    cek = HKDF(hashes.SHA256(), 16, salt, b"Content-Encoding: aes128gcm\x00").derive(ikm)
    nonce = HKDF(hashes.SHA256(), 12, salt, b"Content-Encoding: nonce\x00").derive(ikm)
    return AESGCM(cek).decrypt(nonce, ciphertext, None)


def test_vapid_jwt_and_payload_encryption_roundtrip():
    public_b64, private_pem = generate_vapid_keypair()
    header = build_vapid_authorization(
        "https://fcm.googleapis.com/fcm/send/abc",
        private_key_value=private_pem,
        subject="mailto:postmaster@mailforge.test",
        now_ts=1_700_000_000,
    )
    jwt = header.split("t=")[1].split(",")[0]
    head, claims, signature = jwt.split(".")
    assert json.loads(_b64url_decode(claims))["aud"] == "https://fcm.googleapis.com"
    pubkey = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), _b64url_decode(public_b64)
    )
    raw_sig = _b64url_decode(signature)
    der = encode_dss_signature(
        int.from_bytes(raw_sig[:32], "big"), int.from_bytes(raw_sig[32:], "big")
    )
    pubkey.verify(der, f"{head}.{claims}".encode(), ec.ECDSA(hashes.SHA256()))

    ua, ua_pub, auth = _ua_keys()
    body = encrypt_web_push_payload(
        b'{"title":"hi"}', p256dh=_b64url(ua_pub), auth_secret=_b64url(auth)
    )
    assert _decrypt_push(body, ua, ua_pub, auth) == b'{"title":"hi"}\x02'


async def test_send_web_push_vapid_requires_subscription_keys():
    _public, private_pem = generate_vapid_keypair()
    result = await send_web_push(
        "https://fcm.googleapis.com/fcm/send/abc",
        message_id="m1",
        alias_label="a@mailforge.test",
        resolver=PUBLIC_RESOLVER,
        vapid_private_key=private_pem,
    )
    assert result.ok is False
    assert result.error_code == "MISSING_SUBSCRIPTION_KEYS"


async def test_push_subscription_encrypted_at_rest_and_dispatch(env):
    app, client, settings = env
    factory = app.state.session_factory
    user_id, csrf = await _register_and_login(client, factory, email="push@external.example")
    ua, ua_pub, auth = _ua_keys()
    r = await client.post(
        "/api/v1/push/subscriptions",
        json={
            "endpoint": "https://fcm.googleapis.com/fcm/send/device-1",
            "p256dh": _b64url(ua_pub),
            "auth_secret": _b64url(auth),
            "include_otp": False,
        },
        headers=_headers(csrf),
    )
    assert r.status_code == 201
    async with factory() as db:
        sub = (await db.execute(select(models.PushSubscription))).scalar_one()
        assert sub.auth_secret == ""
        assert sub.auth_secret_ciphertext is not None
        assert _b64url(auth).encode() not in sub.auth_secret_ciphertext

    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(201)

    async with factory() as db:
        counts = await dispatch_event_notifications(
            db,
            settings=settings,
            user_id=user_id,
            event_type="message.received",
            message_id=uuid7(),
            alias_id=None,
            resolver=PUBLIC_RESOLVER,
            push_transport=httpx.MockTransport(handler),
        )
        await db.commit()
    assert counts["push_sent"] == 1
    request = requests[0]
    assert request.headers["content-encoding"] == "aes128gcm"
    assert request.headers["authorization"].startswith("vapid t=")
    plaintext = _decrypt_push(request.content, ua, ua_pub, auth)
    assert b"New message arrived" in plaintext
    assert b"otp_code" not in plaintext

    # 410 Gone prunes the subscription.
    async with factory() as db:
        counts = await dispatch_event_notifications(
            db,
            settings=settings,
            user_id=user_id,
            event_type="message.received",
            message_id=uuid7(),
            alias_id=None,
            resolver=PUBLIC_RESOLVER,
            push_transport=httpx.MockTransport(lambda req: httpx.Response(410)),
        )
        await db.commit()
    assert counts["push_gone"] == 1
    async with factory() as db:
        remaining = (await db.execute(select(models.PushSubscription))).scalars().all()
        assert remaining == []


async def test_push_legacy_plaintext_secret_migrated_on_dispatch(env):
    app, client, settings = env
    factory = app.state.session_factory
    user_id, _csrf = await _register_and_login(client, factory, email="legacy@external.example")
    _ua, ua_pub, auth = _ua_keys()
    async with factory() as db:
        db.add(
            models.PushSubscription(
                user_id=user_id,
                endpoint="https://fcm.googleapis.com/fcm/send/legacy",
                p256dh=_b64url(ua_pub),
                auth_secret=_b64url(auth),
                include_otp=False,
                enabled=True,
            )
        )
        await db.commit()
    async with factory() as db:
        counts = await dispatch_event_notifications(
            db,
            settings=settings,
            user_id=user_id,
            event_type="message.received",
            message_id=uuid7(),
            alias_id=None,
            resolver=PUBLIC_RESOLVER,
            push_transport=httpx.MockTransport(lambda req: httpx.Response(201)),
        )
        await db.commit()
    assert counts["push_sent"] == 1
    async with factory() as db:
        sub = (await db.execute(select(models.PushSubscription))).scalar_one()
        assert sub.auth_secret == ""
        assert sub.auth_secret_ciphertext is not None


async def test_telegram_subscription_and_dispatch(env):
    app, client, settings = env
    factory = app.state.session_factory
    user_id, csrf = await _register_and_login(client, factory, email="tg@external.example")
    r = await client.post(
        "/api/v1/telegram/subscriptions",
        json={"chat_id": "424242", "include_otp": False},
        headers=_headers(csrf),
    )
    assert r.status_code == 201

    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(403, json={"ok": False})

    async with factory() as db:
        counts = await dispatch_event_notifications(
            db,
            settings=settings,
            user_id=user_id,
            event_type="message.received",
            message_id=uuid7(),
            alias_id=None,
            telegram_transport=httpx.MockTransport(handler),
        )
        await db.commit()
    assert counts["telegram_disabled"] == 1
    assert requests[0].url.host == "api.telegram.org"
    async with factory() as db:
        sub = (await db.execute(select(models.TelegramSubscription))).scalar_one()
        assert sub.enabled is False


# ---------------------------------------------------------------------------
# 5. Domain verification
# ---------------------------------------------------------------------------


async def test_domain_verification_with_fake_async_resolver(env):
    app, client, _settings = env
    factory = app.state.session_factory
    _user_id, csrf = await _register_and_login(client, factory, email="dom@external.example")
    r = await client.post("/api/v1/domains", json={"domain": "example.com"}, headers=_headers(csrf))
    assert r.status_code == 201
    created = r.json()
    expected_txt = created["verification_txt"]
    assert any(
        rec["record_type"] == "MX" and "mail.example.com" in rec["value"]
        for rec in created["dns_records"]
    )

    answers = {
        ("_mailforge.example.com", "TXT"): [expected_txt],
        ("example.com", "MX"): ["10 mail.example.com"],
        ("example.com", "TXT"): ["v=spf1 mx ~all"],
        ("mailforge._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p=abc"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=quarantine"],
    }

    async def fake_resolver(name: str, record_type: str) -> list[str]:
        return answers.get((name, record_type), [])

    app.state.dns_resolver_async = fake_resolver
    r = await client.post(f"/api/v1/domains/{created['id']}/verify", headers=_headers(csrf))
    assert r.status_code == 200
    verification = r.json()["verification"]
    assert verification == {
        "verified": True,
        "txt_verified": True,
        "mx_verified": True,
        "spf_present": True,
        "dkim_present": True,
        "dmarc_present": True,
        "detail": "verified",
    }
    assert r.json()["status"] == "verified"


async def test_default_async_resolver_formats_answers(monkeypatch):
    import dns.asyncresolver

    from mailforge.domains import make_default_async_resolver

    class FakeRdata:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class FakeResolver:
        def __init__(self, configure=True):
            self.nameservers = []
            self.lifetime = None

        async def resolve(self, name, record_type):
            if record_type == "TXT":
                return [FakeRdata(strings=[b"mf-verify=", b"abc"])]
            if record_type == "MX":
                return [FakeRdata(preference=10, exchange="mail.example.com.")]
            raise dns.asyncresolver.dns.exception.DNSException("nope")

    monkeypatch.setattr(dns.asyncresolver, "Resolver", FakeResolver)
    resolver = make_default_async_resolver(nameservers=["1.1.1.1"])
    assert await resolver("_mailforge.example.com", "TXT") == ["mf-verify=abc"]
    assert await resolver("example.com", "MX") == ["10 mail.example.com"]
    assert await resolver("example.com", "AAAA") == []


# ---------------------------------------------------------------------------
# 6. Attachments
# ---------------------------------------------------------------------------


async def test_attachment_stored_encrypted_download_isolation_and_legacy_501(env):
    app, client, _settings = env
    factory = app.state.session_factory
    _user_id, csrf = await _register_and_login(client, factory, email="att@external.example")
    r_inbox = await client.post(
        "/api/v1/temporary-inboxes", json={"ttl_seconds": 3600}, headers=_headers(csrf)
    )
    inbox = r_inbox.json()
    raw, hdrs = _signed_eml(
        recipient=inbox["address"],
        sender="noreply@bank.example",
        subject="Statement",
        body_text="See attached.",
        attachment=("statement.pdf", b"%PDF-fake-content"),
    )
    assert (await client.post("/internal/v1/ingest", content=raw, headers=hdrs)).status_code == 202
    msgs = (await client.get("/api/v1/messages")).json()["items"]
    msg_id = msgs[0]["id"]
    detail = (await client.get(f"/api/v1/messages/{msg_id}")).json()
    att_id = detail["attachments"][0]["id"]

    async with factory() as db:
        att = (await db.execute(select(models.AttachmentMetadata))).scalar_one()
        assert att.content_ciphertext is not None
        assert b"%PDF-fake-content" not in att.content_ciphertext

    r_att = await client.get(f"/api/v1/messages/{msg_id}/attachments/{att_id}")
    assert r_att.status_code == 200
    assert r_att.content == b"%PDF-fake-content"
    assert r_att.headers["content-type"].startswith("application/octet-stream")
    assert 'filename="statement.pdf"' in r_att.headers["content-disposition"]

    # Cross-tenant download is a 404, never the body.
    client.cookies.clear()
    _other_id, _other_csrf = await _register_and_login(
        client, factory, email="other@external.example"
    )
    r_other = await client.get(f"/api/v1/messages/{msg_id}/attachments/{att_id}")
    assert r_other.status_code == 404

    # Legacy row without a stored body: honest 501.
    async with factory() as db:
        await db.execute(
            update(models.AttachmentMetadata).values(content_ciphertext=None, content_nonce=None)
        )
        await db.commit()
    client.cookies.clear()
    await _register_and_login(client, factory, email="att2@external.example")
    # (att2 is a different user; log back in as owner via fresh session)
    client.cookies.clear()
    r_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "att@external.example", "password": "StrongTestPass!2026"},
    )
    assert r_login.status_code == 200
    r_legacy = await client.get(f"/api/v1/messages/{msg_id}/attachments/{att_id}")
    assert r_legacy.status_code == 501


# ---------------------------------------------------------------------------
# 7. DB kill switches + idempotency
# ---------------------------------------------------------------------------


async def test_kill_switches_db_backed_and_enforced(env):
    app, client, _settings = env
    factory = app.state.session_factory
    _admin_id, csrf = await _register_and_login(
        client, factory, email="admin@external.example", is_admin=True
    )
    r = await client.post(
        "/api/v1/admin/kill-switches",
        json={"signups_paused": True, "temp_inboxes_paused": True},
        headers=_headers(csrf),
    )
    assert r.status_code == 200
    async with factory() as db:
        row = (
            await db.execute(
                select(models.SystemSetting).where(models.SystemSetting.key == "kill_switches")
            )
        ).scalar_one()
        assert row.value_json["signups_paused"] is True

    r_temp = await client.post(
        "/api/v1/temporary-inboxes", json={"ttl_seconds": 3600}, headers=_headers(csrf)
    )
    assert r_temp.status_code == 503

    client.cookies.clear()
    r_reg = await client.post(
        "/api/v1/auth/register",
        json={"email": "new@external.example", "password": "StrongTestPass!2026"},
    )
    assert r_reg.status_code == 503

    # A change made by another process (direct DB write) is visible on read.
    async with factory() as db:
        await db.execute(
            update(models.SystemSetting)
            .where(models.SystemSetting.key == "kill_switches")
            .values(
                value_json={
                    "signups_paused": False,
                    "temp_inboxes_paused": False,
                    "paused_domains": ["mailforge.test"],
                }
            )
        )
        await db.commit()
    r_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@external.example", "password": "StrongTestPass!2026"},
    )
    assert r_login.status_code == 200
    csrf = client.cookies.get("mf_csrf")
    r_get = await client.get("/api/v1/admin/kill-switches")
    assert r_get.json()["paused_domains"] == ["mailforge.test"]
    assert r_get.json()["signups_paused"] is False
    assert csrf


async def test_idempotency_db_backed_replay_conflict_and_expiry(env):
    app, client, _settings = env
    factory = app.state.session_factory
    _user_id, csrf = await _register_and_login(client, factory, email="idem@external.example")
    headers = _headers(csrf, {"Idempotency-Key": "alias-key-1"})
    r1 = await client.post("/api/v1/aliases", json={"local_part": "firstbox"}, headers=headers)
    assert r1.status_code == 201
    r2 = await client.post("/api/v1/aliases", json={"local_part": "firstbox"}, headers=headers)
    assert r2.status_code == 201
    assert r2.json()["id"] == r1.json()["id"]

    async with factory() as db:
        rows = (await db.execute(select(models.IdempotencyKey))).scalars().all()
        assert len(rows) == 1
        assert rows[0].response_json["id"] == r1.json()["id"]

    r3 = await client.post("/api/v1/aliases", json={"local_part": "otherbox"}, headers=headers)
    assert r3.status_code == 409

    # Expired entries no longer replay or conflict.
    async with factory() as db:
        await db.execute(
            update(models.IdempotencyKey).values(expires_at=datetime.now(UTC) - timedelta(hours=1))
        )
        await db.commit()
    r4 = await client.post("/api/v1/aliases", json={"local_part": "otherbox"}, headers=headers)
    assert r4.status_code == 201
    assert r4.json()["id"] != r1.json()["id"]
    assert UUID(r4.json()["id"])
