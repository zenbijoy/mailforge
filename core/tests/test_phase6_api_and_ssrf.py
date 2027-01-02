"""Phase 6 backend tests: E2E OTP ingest, OpenAPI isolation sweep, scopes, SSRF, tasks."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage

import httpx
import pytest
from sqlalchemy import select

from mailforge import models
from mailforge.config import Settings
from mailforge.db import Base
from mailforge.ingest import compute_signature
from mailforge.main import create_app
from mailforge.security import generate_api_key, generate_opaque_token
from mailforge.tasks import purge_expired_temp_inboxes, run_retention_cleanup
from mailforge.webhooks import (
    SSRFBlockedError,
    build_webhook_headers,
    build_webhook_payload,
    deliver_webhook,
    validate_webhook_url,
    verify_standard_webhook,
)

HMAC_SECRET = "phase6-test-ingest-hmac-secret-value"


def _build_signed_eml(
    *,
    recipient: str,
    sender: str,
    subject: str,
    body_text: str,
    attachment_name: str | None = None,
) -> tuple[bytes, dict[str, str]]:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Message-ID"] = f"<{generate_opaque_token(8)}@sender.example>"
    msg["Authentication-Results"] = "mx.mailforge.test; spf=pass; dkim=pass; dmarc=pass"
    msg.set_content(body_text, subtype="plain", charset="utf-8")
    if attachment_name:
        msg.add_attachment(
            b"<html><script>alert(1)</script></html>",
            maintype="text",
            subtype="html",
            filename=attachment_name,
        )
    raw = msg.as_bytes()
    ts = str(int(time.time()))
    sig = compute_signature(HMAC_SECRET, ts, recipient, sender, raw)
    headers = {
        "Content-Type": "message/rfc822",
        "X-MF-Recipient": recipient,
        "X-MF-Sender": sender,
        "X-MF-Timestamp": ts,
        "X-MF-Signature": sig,
    }
    return raw, headers


async def _register_and_login(
    client: httpx.AsyncClient,
    factory,
    *,
    email: str,
    password: str = "VeryStrongPass!123",
    is_admin: bool = False,
) -> tuple[str, str]:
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
        await db.commit()

    # Clear cookies before login so httpx doesn't confuse users.
    client.cookies.clear()
    r_login = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r_login.status_code == 200
    sess = client.cookies.get("mf_session")
    csrf = client.cookies.get("mf_csrf")
    assert sess and csrf
    return sess, csrf


def _session_headers(csrf: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    hdrs = {"X-CSRF-Token": csrf}
    if extra:
        hdrs.update(extra)
    return hdrs


@pytest.fixture
async def phase6_env():
    settings = Settings(
        app_env="test",
        database_url="sqlite+aiosqlite:///:memory:",
        managed_domains=["mailforge.test", "temp.mailforge.test"],
        ingest_hmac_secret=HMAC_SECRET,
        trusted_authserv_id="mx.mailforge.test",
        cookie_secure=True,
    )
    app = create_app(settings)
    # Deterministic public-IP resolver: tests must not depend on live DNS
    # (sandbox DNS may return benchmark-range addresses the SSRF guard blocks).
    app.state.webhook_resolver = lambda host, port: ["93.184.216.34"]
    app.state.push_resolver = lambda host, port: ["93.184.216.34"]
    async with app.state.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport, base_url="https://api.mailforge.test"
    ) as client:
        yield app, client, settings

    await app.state.engine.dispose()


async def test_e2e_ingest_bangla_otp_dedupe_attachment_leak_and_rules(phase6_env):
    app, client, _settings = phase6_env
    factory = app.state.session_factory
    sess_a, csrf_a = await _register_and_login(client, factory, email="alice@external.example")

    # Create temporary inbox on temp.<domain>.
    r_inbox = await client.post(
        "/api/v1/temporary-inboxes",
        json={"ttl_seconds": 3600},
        headers=_session_headers(csrf_a, {"Idempotency-Key": "idem-temp-1"}),
    )
    assert r_inbox.status_code == 201
    inbox = r_inbox.json()
    assert inbox["domain"] == "temp.mailforge.test"

    # Idempotency-Key returns same inbox.
    r_inbox_dup = await client.post(
        "/api/v1/temporary-inboxes",
        json={"ttl_seconds": 3600},
        headers=_session_headers(csrf_a, {"Idempotency-Key": "idem-temp-1"}),
    )
    assert r_inbox_dup.status_code == 201
    assert r_inbox_dup.json()["id"] == inbox["id"]

    # Ingest a Bangla OTP email with a hostile HTML attachment.
    raw_eml, ingest_hdrs = _build_signed_eml(
        recipient=inbox["address"],
        sender="noreply@bank.example",
        subject="আপনার ভেরিফিকেশন কোড",
        body_text="আপনার ওটিপি কোড হলো: ৪৮২৯১০। এই কোডটি ৫ মিনিটের জন্য বৈধ।",
        attachment_name="invoice.html",
    )
    r_ing = await client.post("/internal/v1/ingest", content=raw_eml, headers=ingest_hdrs)
    assert r_ing.status_code == 202

    # Duplicate message returns 200.
    r_ing_dup = await client.post("/internal/v1/ingest", content=raw_eml, headers=ingest_hdrs)
    assert r_ing_dup.status_code == 200
    assert r_ing_dup.json()["status"] == "duplicate"

    # wait?for=otp returns confirmed code with untrusted_data flag.
    r_wait = await client.get(f"/api/v1/temporary-inboxes/{inbox['id']}/wait?for=otp&timeout=2")
    assert r_wait.status_code == 200
    otp = r_wait.json()
    assert otp["detected"] is True
    assert otp["code"] == "482910"
    assert otp["status"] == "confirmed"
    assert otp["untrusted_data"] is True

    # Message list & detail show attachment metadata and download-only headers.
    r_msgs = await client.get(f"/api/v1/temporary-inboxes/{inbox['id']}/messages")
    assert r_msgs.status_code == 200
    msg_id = r_msgs.json()["items"][0]["id"]
    r_detail = await client.get(f"/api/v1/messages/{msg_id}")
    assert r_detail.status_code == 200
    detail = r_detail.json()
    assert detail["spf_result"] == "pass"
    assert detail["leak_flagged"] is False
    att_id = detail["attachments"][0]["id"]
    r_att = await client.get(f"/api/v1/messages/{msg_id}/attachments/{att_id}")
    # Attachment bodies are stored encrypted and served as a download:
    # always octet-stream + attachment disposition, never inline HTML.
    assert r_att.status_code == 200
    assert r_att.content == b"<html><script>alert(1)</script></html>"
    assert r_att.headers["content-type"].startswith("application/octet-stream")
    assert r_att.headers["content-disposition"].startswith("attachment;")

    # Leak detector flags second sender domain on same alias.
    raw2, hdrs2 = _build_signed_eml(
        recipient=inbox["address"],
        sender="spammer@other-domain.example",
        subject="Promo",
        body_text="Hello from unexpected domain",
    )
    assert (
        await client.post("/internal/v1/ingest", content=raw2, headers=hdrs2)
    ).status_code == 202
    r_msgs2 = await client.get(f"/api/v1/temporary-inboxes/{inbox['id']}/messages")
    leak_flags = {m["sender_domain"]: m["leak_flagged"] for m in r_msgs2.json()["items"]}
    assert leak_flags["other-domain.example"] is True

    # Sender rule routes matching sender into spam folder.
    r_rule = await client.post(
        f"/api/v1/aliases/{inbox['id']}/rules",
        json={"match_field": "sender_domain", "match_pattern": "blocked.example", "action": "spam"},
        headers=_session_headers(csrf_a),
    )
    assert r_rule.status_code == 201
    raw3, hdrs3 = _build_signed_eml(
        recipient=inbox["address"],
        sender="ads@blocked.example",
        subject="Blocked ad",
        body_text="Buy now",
    )
    assert (
        await client.post("/internal/v1/ingest", content=raw3, headers=hdrs3)
    ).status_code == 202
    r_spam = await client.get("/api/v1/messages?folder=spam")
    assert any(m["sender_domain"] == "blocked.example" for m in r_spam.json()["items"])

    # SSE endpoint works cleanly with once=true.
    r_sse = await client.get("/api/v1/events?once=true")
    assert r_sse.status_code == 200
    assert "event: connected" in r_sse.text

    # GET /api/v1/otps returns decrypted OTPs with untrusted_data flag and status filter.
    r_otps = await client.get("/api/v1/otps?status=confirmed&limit=10")
    assert r_otps.status_code == 200
    otp_items = r_otps.json()["items"]
    assert len(otp_items) == 1
    assert otp_items[0]["code"] == "482910"
    assert otp_items[0]["untrusted_data"] is True

    # GET/DELETE /api/v1/auth/sessions never leaks token_hash or csrf_token.
    r_sessions = await client.get("/api/v1/auth/sessions")
    assert r_sessions.status_code == 200
    sess_items = r_sessions.json()["items"]
    assert len(sess_items) == 1
    assert sess_items[0]["is_current"] is True
    assert "token_hash" not in sess_items[0]
    assert "csrf_token" not in sess_items[0]
    r_rev = await client.delete(
        f"/api/v1/auth/sessions/{sess_items[0]['id']}",
        headers=_session_headers(csrf_a),
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["revoked"] is True
    assert (await client.get("/api/v1/auth/me")).status_code == 401


async def test_openapi_generated_cross_tenant_isolation_sweep(phase6_env):
    app, client, _settings = phase6_env
    factory = app.state.session_factory

    # User A creates one real instance of EVERY resource type.
    sess_a, csrf_a = await _register_and_login(client, factory, email="owner-a@external.example")
    alias = (
        await client.post(
            "/api/v1/aliases",
            json={"local_part": "alphauser", "notes": "A secret"},
            headers=_session_headers(csrf_a),
        )
    ).json()
    rule = (
        await client.post(
            f"/api/v1/aliases/{alias['id']}/rules",
            json={
                "match_field": "sender_domain",
                "match_pattern": "noisy.example",
                "action": "archive",
            },
            headers=_session_headers(csrf_a),
        )
    ).json()
    inbox = (
        await client.post(
            "/api/v1/temporary-inboxes",
            json={"ttl_seconds": 3600},
            headers=_session_headers(csrf_a),
        )
    ).json()
    raw_eml, ingest_hdrs = _build_signed_eml(
        recipient=alias["address"],
        sender="svc@provider.example",
        subject="Login code 123456",
        body_text="Your verification code is 123456",
        attachment_name="doc.txt",
    )
    assert (
        await client.post("/internal/v1/ingest", content=raw_eml, headers=ingest_hdrs)
    ).status_code == 202
    msg_id = (await client.get("/api/v1/messages")).json()["items"][0]["id"]
    att_id = (await client.get(f"/api/v1/messages/{msg_id}")).json()["attachments"][0]["id"]
    api_key = (
        await client.post(
            "/api/v1/api-keys",
            json={"name": "A key", "scopes": ["aliases:read", "messages:read"]},
            headers=_session_headers(csrf_a),
        )
    ).json()

    # Insert a webhook + delivery directly (bypassing DNS for offline test).
    async with factory() as db:
        user_a = (
            await db.execute(
                select(models.User).where(
                    models.User.email_normalized == "owner-a@external.example"
                )
            )
        ).scalar_one()
        hook = models.Webhook(
            user_id=user_a.id,
            url="https://hooks.external.example/callback",
            events_json=["message.received"],
            signing_secret_ciphertext=b"ct",
            signing_secret_nonce=b"123456789012",
        )
        db.add(hook)
        await db.flush()
        delivery = models.WebhookDelivery(
            user_id=user_a.id,
            webhook_id=hook.id,
            event_type="message.received",
            status="dead_letter",
        )
        db.add(delivery)
        await db.commit()
        webhook_id = str(hook.id)
        delivery_id = str(delivery.id)

    user_a_sessions = (await client.get("/api/v1/auth/sessions")).json()["items"]
    session_a_id = user_a_sessions[0]["id"]
    domain_a = (
        await client.post(
            "/api/v1/domains",
            json={"domain": "custom-a.example"},
            headers=_session_headers(csrf_a),
        )
    ).json()
    sub_a = (
        await client.post(
            "/api/v1/push/subscriptions",
            json={
                "endpoint": "https://fcm.googleapis.com/fcm/send/owner-a-test-endpoint",
                "p256dh": "BTestP256dhKeyValueForUserA1234567890",
                "auth_secret": "TestAuthSecretUserA",
                "include_otp": False,
            },
            headers=_session_headers(csrf_a),
        )
    ).json()

    # Register User B (non-admin) and create an API key with all user scopes.
    sess_b, csrf_b = await _register_and_login(client, factory, email="attacker-b@external.example")
    b_key = (
        await client.post(
            "/api/v1/api-keys",
            json={
                "name": "B key",
                "scopes": [
                    "aliases:read",
                    "aliases:write",
                    "messages:read",
                    "messages:write",
                    "otp:read",
                    "inboxes:write",
                    "webhooks:write",
                ],
            },
            headers=_session_headers(csrf_b),
        )
    ).json()["key"]

    param_map = {
        "alias_id": alias["id"],
        "rule_id": rule["id"],
        "inbox_id": inbox["id"],
        "message_id": msg_id,
        "attachment_id": att_id,
        "webhook_id": webhook_id,
        "delivery_id": delivery_id,
        "key_id": api_key["id"],
        "session_id": session_a_id,
        "domain_id": domain_a["id"],
        "subscription_id": sub_a["id"],
    }

    spec = app.openapi()
    checked = 0
    for path, methods in spec["paths"].items():
        if not path.startswith("/api/v1/") or path.startswith("/api/v1/admin/"):
            continue
        if "{" not in path:
            continue
        resolved_path = path
        for pname, pvalue in param_map.items():
            resolved_path = resolved_path.replace(f"{{{pname}}}", pvalue)
        assert "{" not in resolved_path, f"Unmapped OpenAPI path param in {path}"
        for method in methods:
            if method.lower() not in {"get", "post", "patch", "put", "delete"}:
                continue
            valid_bodies = {
                ("post", "/api/v1/aliases/{alias_id}/rules"): {
                    "match_field": "sender_domain",
                    "match_pattern": "evil.example",
                    "action": "spam",
                },
                ("post", "/api/v1/aliases/{alias_id}/burn"): {
                    "tombstone": True,
                    "replace": False,
                },
            }
            body_kw = (
                {"json": valid_bodies.get((method.lower(), path), {})}
                if method.lower() in {"post", "patch", "put"}
                else {}
            )
            # 1. Test with User B cookie session + CSRF.
            client.cookies.clear()
            client.cookies.set("mf_session", sess_b, domain="api.mailforge.test")
            client.cookies.set("mf_csrf", csrf_b, domain="api.mailforge.test")
            r_sess = await client.request(
                method.upper(), resolved_path, headers=_session_headers(csrf_b), **body_kw
            )
            assert r_sess.status_code == 404, (
                f"Session isolation failure {method.upper()} {path} -> {r_sess.status_code}: {r_sess.text}"
            )
            # 2. Test with User B full-scope API key (skip cookie-only /auth/sessions/*).
            if path.startswith("/api/v1/auth/"):
                checked += 1
                continue
            client.cookies.clear()
            r_key = await client.request(
                method.upper(),
                resolved_path,
                headers={"Authorization": f"Bearer {b_key}"},
                **body_kw,
            )
            # Session-only endpoints (api-keys, push) reject API keys with
            # 403 before any resource lookup; that reveals no tenant data.
            assert r_key.status_code in (403, 404), (
                f"API-key isolation failure {method.upper()} {path} -> {r_key.status_code}: {r_key.text}"
            )
            checked += 1

    assert checked >= 15


async def test_scopes_admin_rbac_burn_and_100_alias_limit(phase6_env):
    app, client, _settings = phase6_env
    factory = app.state.session_factory
    _sess_a, csrf_a = await _register_and_login(client, factory, email="scoped@external.example")

    # Create otp:read-only API key -> cannot write aliases or read webhooks.
    otp_key = (
        await client.post(
            "/api/v1/api-keys",
            json={"name": "otp-only", "scopes": ["otp:read"]},
            headers=_session_headers(csrf_a),
        )
    ).json()["key"]

    client.cookies.clear()
    r_denied = await client.post(
        "/api/v1/aliases",
        json={"local_part": "shouldfail"},
        headers={"Authorization": f"Bearer {otp_key}"},
    )
    assert r_denied.status_code == 403
    r_hook_denied = await client.get(
        "/api/v1/webhooks",
        headers={"X-API-Key": otp_key},
    )
    assert r_hook_denied.status_code == 403

    # Non-admin denied admin endpoints.
    assert (
        await client.get("/api/v1/admin/overview", headers={"X-API-Key": otp_key})
    ).status_code == 403

    # Invalid API key denied.
    plaintext_bogus, _, _ = generate_api_key()
    assert (
        await client.get("/api/v1/usage", headers={"Authorization": f"Bearer {plaintext_bogus}"})
    ).status_code == 401

    # Admin can toggle kill switch and view audit logs (never message bodies).
    _sess_adm, csrf_adm = await _register_and_login(
        client, factory, email="admin@external.example", is_admin=True
    )
    r_ks = await client.post(
        "/api/v1/admin/kill-switches",
        json={"temp_inboxes_paused": True},
        headers=_session_headers(csrf_adm),
    )
    assert r_ks.status_code == 200
    assert r_ks.json()["temp_inboxes_paused"] is True
    assert (
        await client.post(
            "/api/v1/temporary-inboxes",
            json={"ttl_seconds": 3600},
            headers=_session_headers(csrf_adm),
        )
    ).status_code == 503
    r_audit = await client.get("/api/v1/admin/audit-logs")
    assert r_audit.status_code == 200
    assert any(a["action"] == "admin.kill_switches.update" for a in r_audit.json()["items"])

    # Admin suspend & reactivate user toggle.
    users_list = (await client.get("/api/v1/admin/users")).json()["items"]
    target_uid = next(u["id"] for u in users_list if u["email"] == "scoped@external.example")
    r_susp = await client.post(
        f"/api/v1/admin/users/{target_uid}/suspend",
        json={"suspended": True},
        headers=_session_headers(csrf_adm),
    )
    assert r_susp.status_code == 200
    assert r_susp.json() == {"id": target_uid, "is_active": False, "suspended": True}
    r_unsusp = await client.post(
        f"/api/v1/admin/users/{target_uid}/suspend",
        json={"suspended": False},
        headers=_session_headers(csrf_adm),
    )
    assert r_unsusp.status_code == 200
    assert r_unsusp.json() == {"id": target_uid, "is_active": True, "suspended": False}

    # Burn alias tombstones it and prevents re-creation; replace creates a fresh one.
    alias = (
        await client.post(
            "/api/v1/aliases",
            json={"local_part": "burnable"},
            headers=_session_headers(csrf_adm),
        )
    ).json()
    r_burn = await client.post(
        f"/api/v1/aliases/{alias['id']}/burn",
        json={"tombstone": True, "replace": True},
        headers=_session_headers(csrf_adm),
    )
    assert r_burn.status_code == 200
    assert r_burn.json()["replacement"]["address"] != alias["address"]
    # Recreating burned address fails with 409.
    assert (
        await client.post(
            "/api/v1/aliases",
            json={"local_part": "burnable"},
            headers=_session_headers(csrf_adm),
        )
    ).status_code == 409

    # 100-alias limit enforcement (bulk-seed 99 active aliases, 100th succeeds, 101st -> 409).
    async with factory() as db:
        admin_user = (
            await db.execute(
                select(models.User).where(models.User.email_normalized == "admin@external.example")
            )
        ).scalar_one()
        mailbox = (
            await db.execute(select(models.Mailbox).where(models.Mailbox.user_id == admin_user.id))
        ).scalar_one()
        # Already has 1 active replacement alias; add 98 more -> 99 total.
        for i in range(98):
            db.add(
                models.EmailAlias(
                    user_id=admin_user.id,
                    mailbox_id=mailbox.id,
                    address_normalized=f"slot{i:03d}@mailforge.test",
                    local_part=f"slot{i:03d}",
                    domain="mailforge.test",
                    kind="permanent",
                    status="active",
                )
            )
        await db.commit()

    assert (
        await client.post(
            "/api/v1/aliases", json={"local_part": "slotfinal"}, headers=_session_headers(csrf_adm)
        )
    ).status_code == 201
    assert (
        await client.post(
            "/api/v1/aliases",
            json={"local_part": "slotoverflow"},
            headers=_session_headers(csrf_adm),
        )
    ).status_code == 409


async def test_webhook_signatures_rotation_and_ssrf_suite():
    # Standard Webhooks signature & rotation overlap.
    old_secret = "whsec_b2xkc2VjcmV0MTIzNDU2Nzg5MDEyMzQ1Ng=="
    new_secret = "whsec_bmV3c2VjcmV0MTIzNDU2Nzg5MDEyMzQ1Ng=="
    body_no_otp = build_webhook_payload(
        event_id="evt_1",
        event_type="message.received",
        message_id="msg_1",
        alias_id="al_1",
        include_otp=False,
        otp_code="482910",
    )
    assert "482910" not in body_no_otp
    body_with_otp = build_webhook_payload(
        event_id="evt_2",
        event_type="otp.detected",
        message_id="msg_1",
        alias_id="al_1",
        include_otp=True,
        otp_code="482910",
        otp_status="confirmed",
        otp_confidence=0.95,
    )
    assert json.loads(body_with_otp)["data"]["otp"]["code"] == "482910"

    headers = build_webhook_headers(
        webhook_id="msg_evt_1",
        body=body_no_otp,
        primary_secret=new_secret,
        previous_secret=old_secret,
        timestamp=1700000000,
    )
    assert verify_standard_webhook(
        secret=new_secret,
        webhook_id="msg_evt_1",
        timestamp="1700000000",
        body=body_no_otp,
        signature_header=headers["webhook-signature"],
        now_ts=1700000010,
    )
    assert verify_standard_webhook(
        secret=old_secret,
        webhook_id="msg_evt_1",
        timestamp="1700000000",
        body=body_no_otp,
        signature_header=headers["webhook-signature"],
        now_ts=1700000010,
    )

    # Strict SSRF guard blocks every private/loopback/link-local/CGNAT/reserved/non-HTTPS/non-443.
    blocked_urls = [
        "http://93.184.216.34/hook",
        "https://93.184.216.34:8443/hook",
        "https://127.0.0.1/hook",
        "https://10.0.0.1/hook",
        "https://172.16.0.1/hook",
        "https://192.168.1.1/hook",
        "https://169.254.169.254/latest/meta-data",
        "https://100.64.0.1/hook",
        "https://[::1]/hook",
        "https://[fc00::1]/hook",
        "https://localhost/hook",
        "https://user:pass@93.184.216.34/hook",
    ]
    for url in blocked_urls:
        with pytest.raises(SSRFBlockedError):
            validate_webhook_url(url)

    # DNS resolving to metadata IP is blocked.
    with pytest.raises(SSRFBlockedError):
        validate_webhook_url(
            "https://evil.example/hook",
            resolver=lambda _h, _p: ["169.254.169.254"],
        )

    # Redirects are NOT followed.
    def _redirect_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://127.0.0.1/secret"})

    res = await deliver_webhook(
        url="https://public.example/hook",
        body=body_no_otp,
        headers=headers,
        resolver=lambda _h, _p: ["93.184.216.34"],
        transport=httpx.MockTransport(_redirect_handler),
    )
    assert res.delivered is False
    assert res.error_code == "redirect_blocked"

    # Valid 200 delivery succeeds.
    def _ok_handler(req: httpx.Request) -> httpx.Response:
        assert req.headers["host"] == "public.example"
        return httpx.Response(200, text="ok")

    res_ok = await deliver_webhook(
        url="https://public.example/hook",
        body=body_no_otp,
        headers=headers,
        resolver=lambda _h, _p: ["93.184.216.34"],
        transport=httpx.MockTransport(_ok_handler),
    )
    assert res_ok.delivered is True
    assert res_ok.http_status == 200


async def test_clock_controlled_temp_inbox_expiry_and_tombstone_preservation(phase6_env):
    app, client, _settings = phase6_env
    factory = app.state.session_factory
    _sess, csrf = await _register_and_login(client, factory, email="expiry@external.example")

    inbox = (
        await client.post(
            "/api/v1/temporary-inboxes",
            json={"ttl_seconds": 300},
            headers=_session_headers(csrf),
        )
    ).json()
    raw_eml, ingest_hdrs = _build_signed_eml(
        recipient=inbox["address"],
        sender="svc@site.example",
        subject="Temp OTP 654321",
        body_text="Your verification code is 654321",
    )
    assert (
        await client.post("/internal/v1/ingest", content=raw_eml, headers=ingest_hdrs)
    ).status_code == 202

    future = datetime.now(UTC) + timedelta(minutes=10)
    async with factory() as db:
        purged = await purge_expired_temp_inboxes(db, now=future)
        assert purged == 1
        await db.commit()

        # Tombstone created & messages purged.
        tomb = (
            await db.execute(
                select(models.AddressTombstone).where(
                    models.AddressTombstone.address_normalized == inbox["address"]
                )
            )
        ).scalar_one()
        assert tomb.reason == "expired"
        msgs = (await db.execute(select(models.EmailMessageMetadata))).scalars().all()
        assert msgs == []

        # Retention cleanup never deletes tombstones.
        await run_retention_cleanup(db, now=future + timedelta(days=365))
        await db.commit()
        assert (
            await db.execute(
                select(models.AddressTombstone).where(
                    models.AddressTombstone.address_normalized == inbox["address"]
                )
            )
        ).scalar_one_or_none() is not None

    # Expired/tombstoned inbox now rejects new mail with 404.
    raw2, hdrs2 = _build_signed_eml(
        recipient=inbox["address"],
        sender="svc@site.example",
        subject="Late mail",
        body_text="Should reject",
    )
    assert (
        await client.post("/internal/v1/ingest", content=raw2, headers=hdrs2)
    ).status_code == 404
