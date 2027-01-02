"""Unit tests for MailForge CLI."""

from __future__ import annotations

import json

import httpx
import pytest

from mailforge_cli.main import main, parse_ttl


def _mock_handler(request: httpx.Request) -> httpx.Response:
    assert request.headers["Authorization"] == "Bearer mf_live_cli_test"
    path = request.url.path
    if request.method == "POST" and path == "/api/v1/temporary-inboxes":
        body = json.loads(request.content)
        return httpx.Response(
            201,
            json={
                "id": "in-1",
                "address": "a@temp.example.com",
                "ttl_seconds": body["ttl_seconds"],
            },
        )
    if request.method == "GET" and path == "/api/v1/temporary-inboxes":
        return httpx.Response(
            200,
            json={"items": [{"id": "in-1", "address": "a@temp.example.com"}]},
        )
    if request.method == "DELETE" and path == "/api/v1/temporary-inboxes/in-1":
        return httpx.Response(204)
    if request.method == "GET" and path == "/api/v1/temporary-inboxes/in-1/wait":
        return httpx.Response(
            200,
            json={
                "detected": True,
                "code": "482910",
                "status": "confirmed",
                "untrusted_data": True,
            },
        )
    if request.method == "GET" and path == "/api/v1/messages":
        assert request.url.params.get("alias_id") == "in-1"
        assert "inbox_id" not in request.url.params
        return httpx.Response(200, json={"items": [{"id": "m-1", "subject": "Code"}]})
    if request.method == "POST" and path == "/api/v1/aliases":
        body = json.loads(request.content)
        assert body == {"local_part": "shop", "notes": "Shop"}
        return httpx.Response(201, json={"id": "al-1", "address": "shop@example.com"})
    if request.method == "GET" and path == "/api/v1/aliases":
        return httpx.Response(200, json={"items": [{"id": "al-1", "address": "shop@example.com"}]})
    if request.method == "DELETE" and path == "/api/v1/aliases/al-1":
        return httpx.Response(200, json={"deleted": True, "tombstoned": True})
    if request.method == "POST" and path == "/api/v1/aliases/al-1/burn":
        return httpx.Response(200, json={"burned": True, "replaced": True})
    return httpx.Response(404, json={"detail": "Not found"})


def test_parse_ttl() -> None:
    assert parse_ttl("1h") == 3600
    assert parse_ttl("30m") == 1800
    assert parse_ttl("7d") == 604800
    with pytest.raises(ValueError):
        parse_ttl("10s")
    with pytest.raises(ValueError):
        parse_ttl("10d")
    with pytest.raises(ValueError):
        parse_ttl("bogus")


def test_cli_commands(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("MAILFORGE_API_KEY", "mf_live_cli_test")
    monkeypatch.setenv("MAILFORGE_BASE_URL", "https://api.example.com")
    transport = httpx.MockTransport(_mock_handler)

    assert main(["inbox", "create", "--ttl", "1h"], transport=transport) == 0
    assert json.loads(capsys.readouterr().out)["ttl_seconds"] == 3600

    assert main(["inbox", "list"], transport=transport) == 0
    assert json.loads(capsys.readouterr().out)["items"][0]["id"] == "in-1"

    assert main(["wait-otp", "in-1", "--timeout", "10"], transport=transport) == 0
    assert capsys.readouterr().out.strip() == "482910"

    assert main(["wait-otp", "in-1", "--timeout", "10", "--json"], transport=transport) == 0
    assert json.loads(capsys.readouterr().out)["untrusted_data"] is True

    assert main(["messages", "list", "--inbox", "in-1", "--q", "Code"], transport=transport) == 0
    assert json.loads(capsys.readouterr().out)["items"][0]["id"] == "m-1"

    assert main(["alias", "create", "--name", "shop", "--note", "Shop"], transport=transport) == 0
    assert json.loads(capsys.readouterr().out)["address"] == "shop@example.com"

    assert main(["alias", "burn", "al-1", "--replace"], transport=transport) == 0
    assert json.loads(capsys.readouterr().out)["burned"] is True

    assert main(["inbox", "delete", "in-1"], transport=transport) == 0
    assert "Deleted inbox in-1" in capsys.readouterr().out

    assert main(["alias", "list"], transport=transport) == 0
    assert json.loads(capsys.readouterr().out)["items"][0]["id"] == "al-1"

    assert main(["alias", "delete", "al-1"], transport=transport) == 0
    assert "Deleted alias al-1" in capsys.readouterr().out


def test_cli_requires_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MAILFORGE_API_KEY", raising=False)
    assert main(["inbox", "list"]) == 2


def test_cli_argument_validation_exits_2(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MAILFORGE_API_KEY", "mf_live_cli_test")
    # Bad TTL / limit are usage errors (exit 2), validated before any request.
    with pytest.raises(SystemExit) as exc:
        main(["inbox", "create", "--ttl", "bogus"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        main(["inbox", "create", "--ttl", "10s"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        main(["messages", "list", "--limit", "500"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0


def test_cli_malformed_api_responses_return_1_not_traceback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MAILFORGE_API_KEY", "mf_live_cli_test")
    list_body = httpx.MockTransport(lambda r: httpx.Response(200, json=["not", "dict"]))
    assert main(["wait-otp", "in-1"], transport=list_body) == 1
    empty = httpx.MockTransport(lambda r: httpx.Response(204))
    assert main(["wait-otp", "in-1"], transport=empty) == 1
    err_list = httpx.MockTransport(lambda r: httpx.Response(500, json=["oops"]))
    assert main(["inbox", "list"], transport=err_list) == 1
    err_text = httpx.MockTransport(lambda r: httpx.Response(502, text="bad gateway"))
    assert main(["inbox", "list"], transport=err_text) == 1


def test_cli_quotes_path_segments(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MAILFORGE_API_KEY", "mf_live_cli_test")
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.raw_path.decode())
        return httpx.Response(200, json={"detected": False, "code": None})

    assert main(["wait-otp", "../../aliases"], transport=httpx.MockTransport(handler)) == 1
    assert seen[0].startswith("/api/v1/temporary-inboxes/..%2F..%2Faliases/wait")


def test_wait_timeout_is_usage_error_and_config_validated(monkeypatch) -> None:
    monkeypatch.setenv("MAILFORGE_API_KEY", "mf_live_test")
    with pytest.raises(SystemExit) as exc:
        main(["wait-otp", "in-1", "--timeout", "0"])
    assert exc.value.code == 2
    monkeypatch.setenv("MAILFORGE_BASE_URL", "https://user:pass@api.example.com")
    assert main(["inbox", "list"]) == 2


def test_error_detail_terminal_escapes_sanitized(monkeypatch, capsys) -> None:
    monkeypatch.setenv("MAILFORGE_API_KEY", "mf_live_test")
    monkeypatch.delenv("MAILFORGE_BASE_URL", raising=False)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"detail": "bad\x1b[31mred\x07"})

    assert main(["inbox", "list"], transport=httpx.MockTransport(handler)) == 1
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\x07" not in err
