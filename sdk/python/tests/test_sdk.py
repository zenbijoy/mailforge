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
                "items": [{"id": "msg-1", "subject": "OTP", "sender_address": "auth@bank.example"}],
                "next_cursor": "cur-2",
            },
        )
    if request.method == "GET" and path == "/api/v1/usage":
        return httpx.Response(
            200,
            json={
                "aliases_used": 3,
                "aliases_limit": 100,
                "storage_used_bytes": 1234,
                "storage_limit_bytes": 9999,
            },
        )
    if request.method == "POST" and path == "/api/v1/webhooks":
        return httpx.Response(
            201,
            json={
                "id": "wh-1",
                "url": "https://hook.example.com",
                "events": ["message.received"],
                "signing_secret": "whsec_test",
            },
        )
    if request.method == "POST" and path == "/api/v1/api-keys":
        body = json.loads(request.content)
        assert body["name"] == "ci-key"
        assert set(body.keys()) <= {"name", "scopes", "expires_in_days"}
        return httpx.Response(
            201,
            json={
                "id": "k-1",
                "key_prefix": "mf_live_ab",
                "name": "ci-key",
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
        assert msgs.items[0].sender == "auth@bank.example"
        assert msgs.items[0].sender_address == "auth@bank.example"
        assert len(msgs.items) == 1
        assert msgs.next_cursor == "cur-2"

        msg_otp = c.get_message_otp("msg-1")
        assert msg_otp.code == "482910"

        wh = c.create_webhook(url="https://hook.example.com", events=["message.received"])
        assert wh.include_otp is False
        assert wh.secret == "whsec_test"
        assert wh.signing_secret == "whsec_test"

        key = c.create_api_key(name="ci-key", scopes=["otp:read"], expires_in_days=30)
        assert key.secret == "mf_live_xxx"
        assert key.prefix == "mf_live_ab"
        assert key.key_prefix == "mf_live_ab"

        usage = c.get_usage()
        assert usage.aliases_used == 3
        assert usage.storage_bytes_used == 1234
        assert usage.storage_used_bytes == 1234
        assert usage.storage_limit_bytes == 9999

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


def test_core_response_shapes() -> None:
    """Regression: models must parse the exact Core serializer field names."""
    from mailforge_sdk.models import MessageDetail, WebhookDelivery

    detail = MessageDetail.from_dict(
        {
            "id": "m1",
            "subject": "Hi",
            "sender_address": "a@b.example",
            "text_plain": "hello",
            "html_sanitized": "<p>hello</p>",
        }
    )
    assert detail.sender == "a@b.example"
    assert detail.sanitized_html == "<p>hello</p>"
    assert detail.html_sanitized == "<p>hello</p>"

    delivery = WebhookDelivery.from_dict(
        {
            "id": "d1",
            "status": "failed",
            "attempts": 2,
            "http_status": 500,
            "event_type": "message.received",
            "last_error_code": "http_5xx",
        }
    )
    assert delivery.response_status == 500
    assert delivery.http_status == 500
    assert delivery.event_type == "message.received"


def test_webhook_verifier_never_raises_on_malformed_input() -> None:
    # Malformed whsec_ secret: False, not binascii.Error.
    assert (
        verify_webhook_signature(
            secret="whsec_!!!not-base64!!!",
            payload="{}",
            webhook_id="msg_1",
            webhook_timestamp="1766830000",
            webhook_signature="v1,abc",
            now_ts=1766830000,
        )
        is False
    )
    # Non-UTF-8 raw body must verify byte-exactly, not raise UnicodeDecodeError.
    raw = b'\xff\xfe{"event":1}'
    sig = base64.b64encode(
        hmac.new(b"s3cret", b"msg_1.1766830000." + raw, hashlib.sha256).digest()
    ).decode()
    assert (
        verify_webhook_signature(
            secret="s3cret",
            payload=raw,
            webhook_id="msg_1",
            webhook_timestamp="1766830000",
            webhook_signature=f"v1,{sig}",
            now_ts=1766830000,
        )
        is True
    )
    # Negative / garbage timestamps and negative skew fail closed.
    for ts in ("-5", "12x", ""):
        assert (
            verify_webhook_signature(
                secret="s3cret",
                payload="{}",
                webhook_id="msg_1",
                webhook_timestamp=ts,
                webhook_signature="v1,abc",
                now_ts=1766830000,
            )
            is False
        )


def test_client_config_validation_and_path_quoting() -> None:
    with pytest.raises(ValueError):
        MailForgeClient("https://api.example.com", "  ")
    with pytest.raises(ValueError):
        MailForgeClient("", "mf_live_x")

    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.raw_path.decode())
        return httpx.Response(
            200, json={"detected": False, "code": None, "confidence": 0.0, "status": "none"}
        )

    transport = httpx.MockTransport(handler)
    with MailForgeClient("https://api.example.com", "mf_live_x", transport=transport) as c:
        c.wait_for_otp("../../aliases", timeout=5)
    # Traversal segments are quoted, never normalized to another endpoint.
    assert seen == ["/api/v1/temporary-inboxes/..%2F..%2Faliases/wait?for=otp&timeout=5"]


def test_wait_for_otp_http_timeout_outlasts_server_wait() -> None:
    timeouts: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        timeouts.append(request.extensions.get("timeout", {}))
        return httpx.Response(
            200, json={"detected": False, "code": None, "confidence": 0.0, "status": "none"}
        )

    transport = httpx.MockTransport(handler)
    with MailForgeClient(
        "https://api.example.com", "mf_live_x", timeout=5.0, transport=transport
    ) as c:
        c.wait_for_otp("in-1", timeout=60)
    assert timeouts[0]["read"] >= 70.0


def test_additional_endpoint_parity() -> None:
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        path = request.url.path
        if path == "/api/v1/otps":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "detected": True,
                            "code": "111222",
                            "confidence": 0.9,
                            "status": "confirmed",
                            "sender": "a@b.example",
                        }
                    ]
                },
            )
        if path.endswith("/rotate-secret"):
            return httpx.Response(
                200,
                json={"id": "wh-1", "signing_secret": "whsec_new", "rotation_overlap_active": True},
            )
        if path.endswith("/deliveries"):
            return httpx.Response(
                200,
                json={
                    "items": [
                        {"id": "d1", "status": "delivered", "attempts": 1, "http_status": 200}
                    ]
                },
            )
        if path.endswith("/rules") and request.method == "GET":
            return httpx.Response(200, json={"items": [{"id": "r1"}]})
        if path == "/api/v1/aliases/al-1":
            return httpx.Response(
                200, json={"id": "al-1", "address": "a@example.com", "status": "disabled"}
            )
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    with MailForgeClient("https://api.example.com", "mf_live_x", transport=transport) as c:
        assert c.list_otps(status="confirmed")[0].code == "111222"
        assert c.rotate_webhook_secret("wh-1")["signing_secret"] == "whsec_new"
        assert c.list_webhook_deliveries("wh-1")[0].http_status == 200
        assert c.list_sender_rules("al-1")[0]["id"] == "r1"
        assert c.update_alias("al-1", status="disabled").status == "disabled"
        c.update_message("m1", is_read=True)
        c.delete_webhook("wh-1")
        c.delete_api_key("k1")
    assert ("PATCH", "/api/v1/messages/m1") in calls
    assert ("DELETE", "/api/v1/webhooks/wh-1") in calls
    assert ("DELETE", "/api/v1/api-keys/k1") in calls


def test_config_and_model_robustness() -> None:
    for bad_url in (
        "ftp://x.example",
        "https://user:pass@x.example",
        "https://x.example/?q=1",
        "not-a-url",
    ):
        with pytest.raises(ValueError):
            MailForgeClient(bad_url, "mf_live_test")
    with pytest.raises(ValueError):
        MailForgeClient("https://x.example", "key with spaces")
    with pytest.raises(ValueError):
        MailForgeClient("https://x.example", "mf_live_test", timeout=0)
    from mailforge_sdk.models import MessageSummary, OtpResult, PaginatedMessages

    msg = MessageSummary.from_dict({"id": None, "subject": None, "is_read": "false"})
    assert msg.id == "" and msg.subject == "" and msg.is_read is False
    assert OtpResult.from_dict({"confidence": "high"}).confidence == 0.0
    assert PaginatedMessages.from_dict({"items": "nope"}).items == []
    assert MessageSummary.from_dict(None).subject == ""  # type: ignore[arg-type]


def test_webhook_verifier_hostile_timestamp() -> None:
    for ts in ("9" * 5000, "١٢٣٤٥٦٧٨٩٠", "²³"):
        assert (
            verify_webhook_signature(
                secret="whsec_" + base64.b64encode(b"k" * 32).decode(),
                payload=b"{}",
                webhook_id="msg_1",
                webhook_timestamp=ts,
                webhook_signature="v1,AAAA",
                now_ts=1766830000,
            )
            is False
        )


def test_domains_and_attachment_and_non_json() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/v1/domains" and request.method == "POST":
            return httpx.Response(
                201, json={"id": "d-1", "domain": "shop.example", "status": "pending"}
            )
        if path == "/api/v1/domains":
            return httpx.Response(200, json={"items": [{"id": "d-1"}]})
        if path.endswith("/verify"):
            return httpx.Response(200, json={"id": "d-1", "status": "verified"})
        if "/attachments/" in path:
            assert "..%2F" in str(request.url)
            return httpx.Response(200, content=b"\x89PNG")
        if path == "/api/v1/usage":
            return httpx.Response(200, text="<html>proxy error</html>")
        return httpx.Response(204)

    client = MailForgeClient(
        "https://api.example.com", "mf_live_test", transport=httpx.MockTransport(handler)
    )
    assert client.create_domain("shop.example")["status"] == "pending"
    assert client.list_domains() == [{"id": "d-1"}]
    assert client.verify_domain("d-1")["status"] == "verified"
    assert client.download_attachment("m-1", "../../aliases") == b"\x89PNG"
    with pytest.raises(MailForgeAPIError):
        client.get_usage()
