"""Phase 9 unit tests for opt-in Web Push and Telegram notification adapters."""

from __future__ import annotations

import json

import httpx
import pytest

from mailforge.notifications import (
    PushEndpointError,
    build_telegram_message,
    build_web_push_payload,
    escape_telegram_html,
    is_allowed_push_host,
    mask_bot_token,
    send_telegram_alert,
    send_web_push,
    validate_push_endpoint,
)


def _public_resolver(hostname: str, port: int) -> list[str]:
    return ["142.250.190.46"]


def _private_resolver(hostname: str, port: int) -> list[str]:
    return ["127.0.0.1"]


def test_push_endpoint_allowlist_and_ssrf_guard() -> None:
    # Legitimate push hosts allowed
    for host in [
        "fcm.googleapis.com",
        "updates.push.services.mozilla.com",
        "web.push.apple.com",
        "wns2-db5p.notify.windows.com",
    ]:
        assert is_allowed_push_host(host) is True
        target = validate_push_endpoint(f"https://{host}/push/abc", resolver=_public_resolver)
        assert target.port == 443

    # Blocked schemes, private/metadata IPs, arbitrary hosts
    for bad_url in [
        "http://fcm.googleapis.com/push/abc",
        "https://fcm.googleapis.com:8443/push/abc",
        "https://127.0.0.1/push/abc",
        "https://169.254.169.254/latest/meta-data",
        "https://evil.example.com/push/abc",
        "https://fcm.googleapis.com.evil.example/push/abc",
    ]:
        with pytest.raises(PushEndpointError):
            validate_push_endpoint(bad_url, resolver=_public_resolver)

    # DNS resolving to loopback must be blocked even on allowlisted host
    with pytest.raises(PushEndpointError):
        validate_push_endpoint("https://fcm.googleapis.com/push/abc", resolver=_private_resolver)


def test_web_push_payload_privacy_defaults() -> None:
    default_payload = build_web_push_payload(
        message_id="msg-1",
        alias_label="shop\x00\x1b",
        include_otp=False,
        otp_code="482910",
    )
    assert default_payload["title"] == "New message arrived"
    assert "482910" not in json.dumps(default_payload)
    assert "otp_code" not in default_payload
    assert "\x00" not in default_payload["alias_label"]
    assert "\x1b" not in default_payload["alias_label"]

    opt_in = build_web_push_payload(
        message_id="msg-1",
        alias_label="bank",
        include_otp=True,
        otp_code="482910",
    )
    assert opt_in["otp_code"] == "482910"
    assert opt_in["untrusted_data"] is True


async def test_send_web_push_handles_ok_gone_and_rate_limit() -> None:
    def _make_client(status: int, headers: dict[str, str] | None = None) -> httpx.AsyncClient:
        def _handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content)
            assert "otp_code" not in body
            return httpx.Response(status, headers=headers or {})

        return httpx.AsyncClient(transport=httpx.MockTransport(_handler))

    async with _make_client(201) as c:
        ok = await send_web_push(
            "https://fcm.googleapis.com/fcm/send/sub1",
            message_id="m1",
            alias_label="shop",
            otp_code="999888",
            resolver=_public_resolver,
            client=c,
        )
        assert ok.ok is True
        assert ok.status_code == 201

    async with _make_client(410) as c:
        gone = await send_web_push(
            "https://fcm.googleapis.com/fcm/send/sub1",
            message_id="m1",
            alias_label="shop",
            resolver=_public_resolver,
            client=c,
        )
        assert gone.ok is False
        assert gone.gone is True

    async with _make_client(429, {"Retry-After": "42"}) as c:
        rl = await send_web_push(
            "https://fcm.googleapis.com/fcm/send/sub1",
            message_id="m1",
            alias_label="shop",
            resolver=_public_resolver,
            client=c,
        )
        assert rl.ok is False
        assert rl.retry_after == 42

    # Invalid endpoint fails without network call
    bad = await send_web_push(
        "https://evil.example.com/push",
        message_id="m1",
        alias_label="shop",
        resolver=_public_resolver,
    )
    assert bad.ok is False
    assert bad.error_code == "INVALID_ENDPOINT"


def test_telegram_escaping_and_privacy_defaults() -> None:
    assert escape_telegram_html("<b>hack</b>\x00\x07") == "&lt;b&gt;hack&lt;/b&gt;"

    default_msg = build_telegram_message(
        alias_label="bank<script>",
        message_id="m-42",
        include_otp=False,
        otp_code="482910",
    )
    assert "<script>" not in default_msg
    assert "&lt;script&gt;" in default_msg
    assert "482910" not in default_msg
    assert "http://" not in default_msg
    assert "https://" not in default_msg

    otp_msg = build_telegram_message(
        alias_label="bank",
        message_id="m-42",
        include_otp=True,
        otp_code="482910",
    )
    assert "482910" in otp_msg
    assert "untrusted" in otp_msg.lower()


async def test_send_telegram_alert_statuses_and_token_masking() -> None:
    secret_token = "123456789:ABCDEF_SuperSecretBotTokenXYZ"

    # Success -> exact api.telegram.org host & metadata-only payload
    def _ok_handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == f"https://api.telegram.org/bot{secret_token}/sendMessage"
        payload = json.loads(request.content)
        assert payload["parse_mode"] == "HTML"
        assert payload["disable_web_page_preview"] is True
        assert "482910" not in payload["text"]
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_ok_handler)) as c:
        res = await send_telegram_alert(
            secret_token,
            "987654321",
            alias_label="shop",
            message_id="m-1",
            otp_code="482910",
            client=c,
        )
        assert res.ok is True

    # 403 -> disable_chat=True
    def _403_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"ok": False, "description": "bot was blocked by the user"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_403_handler)) as c:
        res403 = await send_telegram_alert(
            secret_token, "987654321", alias_label="shop", message_id="m-1", client=c
        )
        assert res403.ok is False
        assert res403.disable_chat is True

    # 429 -> retry_after extracted from JSON parameters
    def _429_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, json={"ok": False, "parameters": {"retry_after": 17}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_429_handler)) as c:
        res429 = await send_telegram_alert(
            secret_token, "987654321", alias_label="shop", message_id="m-1", client=c
        )
        assert res429.ok is False
        assert res429.retry_after == 17

    # Network error containing bot token -> token MUST be masked!
    def _err_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"Failed calling https://api.telegram.org/bot{secret_token}/send")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_err_handler)) as c:
        res_err = await send_telegram_alert(
            secret_token, "987654321", alias_label="shop", message_id="m-1", client=c
        )
        assert res_err.ok is False
        assert secret_token not in (res_err.error_detail or "")
        assert "***REDACTED***" in (res_err.error_detail or "")

    assert secret_token not in mask_bot_token(f"err {secret_token}", secret_token)
