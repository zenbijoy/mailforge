"""Phase 9 MFA/TOTP & WebAuthn + Phase 10 Custom Domains & Stalwart 1.x JMAP tests."""

from __future__ import annotations

import base64
import importlib.util
import json
import pathlib

import httpx
import pytest
from sqlalchemy import select

from mailforge import models
from mailforge.config import Settings
from mailforge.db import Base
from mailforge.domains import (
    DomainPolicyError,
    StalwartJmapAdapter,
    StalwartJmapConfig,
    normalize_custom_domain,
)
from mailforge.errors import ProblemError
from mailforge.main import create_app
from mailforge.mfa import (
    build_otpauth_uri,
    compute_totp,
    create_passkey_registration_options,
    is_admin_mfa_enforced,
    is_webauthn_available,
    require_admin_mfa,
    verify_totp_code,
)

CORE_ROOT = pathlib.Path(__file__).resolve().parent.parent
MIGRATION_0002_PATH = CORE_ROOT / "alembic" / "versions" / "0002_mfa_and_push.py"


def _load_0002_migration():
    spec = importlib.util.spec_from_file_location("m0002_mfa_and_push", MIGRATION_0002_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


async def _register_and_login(
    client: httpx.AsyncClient,
    factory,
    *,
    email: str,
    password: str = "VeryStrongPass!123",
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
        await db.commit()
    client.cookies.clear()
    r_login = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r_login.status_code == 200
    sess = client.cookies.get("mf_session")
    csrf = client.cookies.get("mf_csrf")
    assert sess and csrf
    return sess, csrf


@pytest.fixture
async def mfa_domain_env():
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


def test_rfc6238_official_sha1_vectors_and_replay_protection():
    # RFC 6238 Appendix B ASCII key "12345678901234567890"
    secret_b32 = base64.b32encode(b"12345678901234567890").decode("ascii").rstrip("=")
    # Official 8-digit SHA-1 vectors from RFC 6238 Appendix B (last 6 digits for 6-digit TOTP)
    vectors = [
        (59, "94287082"),
        (1111111109, "07081804"),
        (1111111111, "14050471"),
        (1234567890, "89005924"),
        (2000000000, "69279037"),
        (20000000000, "65353130"),
    ]
    for ts, expected_8 in vectors:
        assert compute_totp(secret_b32, timestamp=ts, digits=8) == expected_8
        assert compute_totp(secret_b32, timestamp=ts, digits=6) == expected_8[-6:]

    # Replay protection: same step rejected on second verification
    code_now = compute_totp(secret_b32, timestamp=1234567890)
    first = verify_totp_code(secret_b32, code_now, last_used_step=None, timestamp=1234567890)
    assert first.valid is True and first.replayed is False and first.accepted_step is not None
    replay = verify_totp_code(
        secret_b32, code_now, last_used_step=first.accepted_step, timestamp=1234567890
    )
    assert replay.valid is False and replay.replayed is True

    # Provisioning URI format
    uri = build_otpauth_uri(secret_b32, "alice@external.example")
    assert uri.startswith("otpauth://totp/MailForge:alice%40external.example")
    assert f"secret={secret_b32}" in uri


def test_admin_mfa_policy_and_webauthn_graceful_handling(monkeypatch):
    monkeypatch.delenv("MF_ENFORCE_ADMIN_MFA", raising=False)
    assert is_admin_mfa_enforced("dev") is False
    assert is_admin_mfa_enforced("test") is False
    assert is_admin_mfa_enforced("prod") is True

    # prod rejects unverified admin session
    with pytest.raises(ProblemError) as exc_info:
        require_admin_mfa(is_admin=True, is_mfa_verified=False, app_env="prod")
    assert exc_info.value.status == 403
    require_admin_mfa(is_admin=True, is_mfa_verified=True, app_env="prod")

    monkeypatch.setenv("MF_ENFORCE_ADMIN_MFA", "true")
    assert is_admin_mfa_enforced("dev") is True

    # If optional webauthn extra is absent, fails cleanly with HTTP 501
    if not is_webauthn_available():
        with pytest.raises(ProblemError) as wa_exc:
            create_passkey_registration_options(
                rp_id="mailforge.test",
                rp_name="MailForge",
                user_id=b"1234",
                user_name="alice@external.example",
            )
        assert wa_exc.value.status == 501


def test_0002_migration_forces_rls_on_new_tables():
    mig = _load_0002_migration()
    sql = "\n".join(mig.build_postgres_rls_statements())
    for table in ("mfa_credentials", "mfa_recovery_codes", "push_subscriptions"):
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;" in sql
        assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;" in sql
        assert f"CREATE POLICY {table}_tenant_isolation ON {table}" in sql


async def test_mfa_api_lifecycle_replay_and_single_use_recovery(mfa_domain_env):
    app, client, _settings = mfa_domain_env
    factory = app.state.session_factory
    _sess, csrf = await _register_and_login(client, factory, email="mfauser@external.example")
    hdrs = {"X-CSRF-Token": csrf}

    st0 = (await client.get("/api/v1/mfa/status")).json()
    assert st0["totp_enabled"] is False
    assert st0["recovery_codes_remaining"] == 0

    # Setup TOTP -> secret returned ONCE
    setup = await client.post("/api/v1/mfa/totp/setup", json={"label": "Phone"}, headers=hdrs)
    assert setup.status_code == 201
    secret = setup.json()["secret"]
    assert setup.json()["otpauth_uri"].startswith("otpauth://totp/")

    # Verify activates TOTP & returns 10 single-use recovery codes
    code = compute_totp(secret)
    ver = await client.post("/api/v1/mfa/totp/verify", json={"code": code}, headers=hdrs)
    assert ver.status_code == 200
    assert ver.json()["totp_enabled"] is True
    recovery_codes = ver.json()["recovery_codes"]
    assert len(recovery_codes) == 10

    # Replaying the exact same TOTP code is rejected
    replay = await client.post("/api/v1/mfa/totp/verify", json={"code": code}, headers=hdrs)
    assert replay.status_code == 400
    assert "already used" in replay.json()["detail"].lower()

    # Status never exposes secret or recovery codes
    st1 = (await client.get("/api/v1/mfa/status")).json()
    assert st1["totp_enabled"] is True
    assert st1["recovery_codes_remaining"] == 10
    assert secret not in json.dumps(st1)

    # Disable requires valid TOTP or unused recovery code
    bad_disable = await client.post("/api/v1/mfa/totp/disable", json={}, headers=hdrs)
    assert bad_disable.status_code == 400
    bad_rc = await client.post(
        "/api/v1/mfa/totp/disable", json={"recovery_code": "WRONG-CODE1"}, headers=hdrs
    )
    assert bad_rc.status_code == 400

    # Valid single-use recovery code disables MFA
    ok_disable = await client.post(
        "/api/v1/mfa/totp/disable", json={"recovery_code": recovery_codes[0]}, headers=hdrs
    )
    assert ok_disable.status_code == 200
    assert ok_disable.json()["totp_enabled"] is False
    st2 = (await client.get("/api/v1/mfa/status")).json()
    assert st2["totp_enabled"] is False
    assert st2["recovery_codes_remaining"] == 0


async def test_custom_domains_dns_verify_and_cross_tenant_isolation(mfa_domain_env):
    app, client, _settings = mfa_domain_env
    factory = app.state.session_factory

    # Policy rejects operator, IP, and reserved domains
    for bad in ("mailforge.test", "sub.mailforge.test", "127.0.0.1", "test.local", "https://a.com"):
        with pytest.raises(DomainPolicyError):
            normalize_custom_domain(bad, operator_domains=["mailforge.test"])

    sess_a, csrf_a = await _register_and_login(client, factory, email="dom-a@external.example")
    hdrs_a = {"X-CSRF-Token": csrf_a}

    # Rejects operator domain via API
    assert (
        await client.post("/api/v1/domains", json={"domain": "mailforge.test"}, headers=hdrs_a)
    ).status_code == 400

    # Create valid custom domain
    r_create = await client.post(
        "/api/v1/domains", json={"domain": "AcmeMail.Example"}, headers=hdrs_a
    )
    assert r_create.status_code == 201
    dom = r_create.json()
    assert dom["domain"] == "acmemail.example"
    assert dom["status"] == "pending"
    assert dom["verification_txt"].startswith("mf-verify=")
    record_types = {r["purpose"] for r in dom["dns_records"]}
    assert {"ownership_verification", "inbound_routing", "spf", "dkim", "dmarc"} == record_types

    # Duplicate domain rejected
    assert (
        await client.post("/api/v1/domains", json={"domain": "acmemail.example"}, headers=hdrs_a)
    ).status_code == 409

    # Offline resolver=None stays pending without crashing
    r_ver_off = await client.post(f"/api/v1/domains/{dom['id']}/verify", headers=hdrs_a)
    assert r_ver_off.status_code == 200
    assert r_ver_off.json()["verification"]["verified"] is False

    # Inject mock DNS resolver returning TXT, MX, SPF, DKIM, DMARC
    txt_val = dom["verification_txt"]

    def _mock_dns(name: str, rtype: str) -> list[str]:
        if rtype == "TXT" and name == "_mailforge.acmemail.example":
            return [txt_val]
        if rtype == "MX" and name == "acmemail.example":
            return ["10 mail.mailforge.example."]
        if rtype == "TXT" and name == "acmemail.example":
            return ["v=spf1 mx ~all"]
        if rtype == "TXT" and name == "mailforge._domainkey.acmemail.example":
            return ["v=DKIM1; k=rsa; p=MIIB..."]
        if rtype == "TXT" and name == "_dmarc.acmemail.example":
            return ["v=DMARC1; p=quarantine"]
        return []

    app.state.dns_resolver = _mock_dns
    r_ver_ok = await client.post(f"/api/v1/domains/{dom['id']}/verify", headers=hdrs_a)
    assert r_ver_ok.status_code == 200
    assert r_ver_ok.json()["status"] == "verified"
    assert r_ver_ok.json()["verification"] == {
        "verified": True,
        "txt_verified": True,
        "mx_verified": True,
        "spf_present": True,
        "dkim_present": True,
        "dmarc_present": True,
        "detail": "verified",
    }

    # Cross-tenant isolation: User B gets 404 on verify and delete
    _sess_b, csrf_b = await _register_and_login(client, factory, email="dom-b@external.example")
    hdrs_b = {"X-CSRF-Token": csrf_b}
    assert (
        await client.post(f"/api/v1/domains/{dom['id']}/verify", headers=hdrs_b)
    ).status_code == 404
    assert (await client.delete(f"/api/v1/domains/{dom['id']}", headers=hdrs_b)).status_code == 404

    # Owner A can delete their own domain
    client.cookies.clear()
    client.cookies.set("mf_session", sess_a, domain="api.mailforge.test")
    client.cookies.set("mf_csrf", csrf_a, domain="api.mailforge.test")
    assert (await client.delete(f"/api/v1/domains/{dom['id']}", headers=hdrs_a)).status_code == 200


async def test_stalwart_1x_jmap_adapter_uses_jmap_only():
    seen_requests: list[tuple[str, str, dict]] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        seen_requests.append((req.method, req.url.path, body))
        # Ensure ZERO obsolete REST /api/* calls
        assert req.url.path == "/jmap"
        assert "/api/" not in req.url.path
        call = body["methodCalls"][0]
        if "create" in call[1]:
            return httpx.Response(
                200,
                json={
                    "methodResponses": [
                        ["Principal/set", {"created": {"c1": {"id": "p-123"}}}, "0"]
                    ]
                },
            )
        if "update" in call[1]:
            return httpx.Response(
                200,
                json={"methodResponses": [["Principal/set", {"updated": {"p-123": {}}}, "0"]]},
            )
        return httpx.Response(
            200,
            json={"methodResponses": [["Principal/set", {"destroyed": ["p-123"]}, "0"]]},
        )

    adapter = StalwartJmapAdapter(
        StalwartJmapConfig(base_url="https://stalwart.mailforge.test", bearer_token="tok-test"),
        transport=httpx.MockTransport(_handler),
    )
    created = await adapter.provision_customer_account(
        account_name="cust_alice",
        primary_email="alice@acmemail.example",
        aliases=["sales@acmemail.example"],
    )
    assert created.principal_id == "p-123"
    assert created.aliases == ("alice@acmemail.example", "sales@acmemail.example")

    upd = await adapter.add_alias(principal_id="p-123", alias_email="billing@acmemail.example")
    assert upd["updated"] is True

    destroyed = await adapter.delete_customer_account(principal_id="p-123")
    assert destroyed is True
    assert len(seen_requests) == 3
    assert all(path == "/jmap" for _m, path, _b in seen_requests)
