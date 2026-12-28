"""Unit tests for MailForge Python SDK using httpx.MockTransport (zero live network)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import httpx
import pytest

from mailforge_sdk import (
    AsyncMailForgeClient,
    MailForgeAPIError,
    MailForgeClient,
    verify_webhook_signature,
)


def _handler(request: httpx.Request) -> httpx.Response:
    assert request.headers["Authorization"] == "Bearer mf_live_testkey"
    path = request.url.path
    if request.method == "POST" and path == "/api/v1/aliases":
        assert request.headers.get("Idempotency-Key") == "idem-1"
        body = json.loads(request.content)
        assert set(body.keys()) <= {"local_part", "domain", "notes"}
        return httpx.Response(
            201,
            json={"id": "al-1", "address": f"{body['local_part']}@example.com"},
        )
    if request.method == "POST" and path == "/api/v1/temporary-inboxes":
        return httpx.Response(201, json={"id": "in-1", "address": "abc@temp.example.com"})
    if request.method == "GET" and path == "/api/v1/temporary-inboxes/in-1/wait":
        assert request.url.params["for"] == "otp"
        return httpx.Response(
            200,
            json={
                "detected": True,
                "code": "482910",
                "confidence": 0.96,
                "status": "confirmed",
                "message_id": "msg-1",
                "untrusted_data": True,
            },
        )
    if request.method == "GET" and path == "/api/v1/messages/msg-1/otp":
        return httpx.Response(
            200,
            json={"detected": True, "code": "482910", "confidence": 0.96, "status": "confirmed"},
        )
    if request.method == "GET" and path == "/api/v1/messages":
        assert request.url.params.get("alias_id") == "in-1"
        assert "inbox_id" not in request.url.params
        return httpx.Response(
            200,
            json={
                "items": [{"id": "msg-1", "subject": "OTP", "sender": "auth@bank.example"}],
                "next_cursor": "cur-2",
            },
        )
    if request.method == "GET" and path == "/api/v1/usage":
        return httpx.Response(200, json={"aliases_used": 3, "aliases_limit": 100})
    if request.method == "POST" and path == "/api/v1/webhooks":
        return httpx.Response(
            201,
            json={"id": "wh-1", "url": "https://hook.example.com", "events": ["message.received"]},
        )
    if request.method == "POST" and path == "/api/v1/api-keys":
        body = json.loads(request.content)
        assert body["name"] == "ci-key"
        assert set(body.keys()) <= {"name", "scopes", "expires_in_days"}
        return httpx.Response(
            201,
            json={
                "id": "k-1",
                "prefix": "mf_live_ab",
                "scopes": ["otp:read"],
                "key": "mf_live_xxx",
            },
        )
    return httpx.Response(
        404,
        json={"title": "Not Found", "detail": "Resource does not exist"},
        headers={"Content-Type": "application/problem+json"},
    )


def test_sync_client_and_error_handling() -> None:
    transport = httpx.MockTransport(_handler)
    with MailForgeClient("https://api.example.com", "mf_live_testkey", transport=transport) as c:
        alias = c.create_alias(local_part="shop", notes="Shopping", idempotency_key="idem-1")
        assert alias.id == "al-1"
        assert alias.address == "shop@example.com"

        inbox = c.create_temporary_inbox(ttl_seconds=3600)
        assert inbox.id == "in-1"

        otp = c.wait_for_otp(inbox.id, timeout=10)
        assert otp.detected is True
        assert otp.code == "482910"
        assert otp.status == "confirmed"
        assert otp.untrusted_data is True

        msgs = c.list_messages(inbox_id=inbox.id)
        assert len(msgs.items) == 1
        assert msgs.next_cursor == "cur-2"

        msg_otp = c.get_message_otp("msg-1")
        assert msg_otp.code == "482910"

        wh = c.create_webhook(url="https://hook.example.com", events=["message.received"])
        assert wh.include_otp is False

        key = c.create_api_key(name="ci-key", scopes=["otp:read"], expires_in_days=30)
        assert key.secret == "mf_live_xxx"

        usage = c.get_usage()
        assert usage.aliases_used == 3

        with pytest.raises(MailForgeAPIError) as exc_info:
            c.get_alias("missing")
        assert exc_info.value.status_code == 404
        assert exc_info.value.detail == "Resource does not exist"


async def test_async_client() -> None:
    transport = httpx.MockTransport(_handler)
    async with AsyncMailForgeClient(
        "https://api.example.com", "mf_live_testkey", transport=transport
    ) as c:
        otp = await c.wait_for_otp("in-1", timeout=5)
        assert otp.code == "482910"
        usage = await c.get_usage()
        assert usage.aliases_limit == 100


def test_standard_webhooks_signature_verification() -> None:
    raw_secret = b"my-webhook-signing-secret-bytes!"
    whsec = "whsec_" + base64.b64encode(raw_secret).decode()
    msg_id = "msg_2abc123"
    ts = "1766830000"
    body = '{"event":"message.received","message_id":"m1"}'
    sig_b64 = base64.b64encode(
        hmac.new(raw_secret, f"{msg_id}.{ts}.{body}".encode(), hashlib.sha256).digest()
    ).decode()
    header = f"v1,badoldsig== v1,{sig_b64}"

    assert (
        verify_webhook_signature(
            secret=whsec,
            payload=body,
            webhook_id=msg_id,
            webhook_timestamp=ts,
            webhook_signature=header,
            now_ts=1766830100,
        )
        is True
    )
    assert (
        verify_webhook_signature(
            secret=whsec,
            payload=body,
            webhook_id=msg_id,
            webhook_timestamp=ts,
            webhook_signature="v1,wrong==",
            now_ts=1766830100,
        )
        is False
    )
    assert (
        verify_webhook_signature(
            secret=whsec,
            payload=body,
            webhook_id=msg_id,
            webhook_timestamp=ts,
            webhook_signature=header,
            now_ts=1766831000,
        )
        is False
    )
