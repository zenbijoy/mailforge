"""MailForge CLI (`mailforge`).

Reads MAILFORGE_API_KEY and MAILFORGE_BASE_URL from environment.
Never logs API keys; only prints OTP values when `wait-otp` succeeds on stdout.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

_TTL_RE = re.compile(r"^(\d+)([smhd]?)$", re.IGNORECASE)
_TTL_MULTIPLIERS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_ttl(raw: str) -> int:
    match = _TTL_RE.match(raw.strip())
    if not match:
        raise ValueError(f"Invalid TTL '{raw}' (expected e.g. 30m, 1h, 24h, 7d, or seconds)")
    seconds = int(match.group(1)) * _TTL_MULTIPLIERS[match.group(2).lower()]
    if seconds < 300 or seconds > 7 * 86400:
        raise ValueError("TTL must be between 5m (300s) and 7d (604800s)")
    return seconds


_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\x80-\x9f]")


def _sanitize_terminal(value: object) -> str:
    """Server-supplied text must not inject terminal escape sequences."""
    return _CONTROL_RE.sub(" ", str(value))[:300]


def _get_config() -> tuple[str, str]:
    api_key = os.environ.get("MAILFORGE_API_KEY", "").strip()
    base_url = os.environ.get("MAILFORGE_BASE_URL", "http://127.0.0.1:8000").strip().rstrip("/")
    if not api_key:
        raise RuntimeError("MAILFORGE_API_KEY environment variable is required")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in api_key):
        raise RuntimeError("MAILFORGE_API_KEY must not contain whitespace or control characters")
    parts = urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise RuntimeError("MAILFORGE_BASE_URL must be an http(s) URL with a host")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise RuntimeError("MAILFORGE_BASE_URL must not contain credentials, query, or fragment")
    return base_url, api_key


def _seg(value: str) -> str:
    """Quote one URL path segment so IDs cannot traverse to other endpoints."""
    return quote(str(value), safe="")


def _ttl_arg(raw: str) -> int:
    try:
        return parse_ttl(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _timeout_arg(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(f"Invalid timeout '{raw}' (expected 1-60)") from None
    if not 1 <= value <= 60:
        raise argparse.ArgumentTypeError("Timeout must be between 1 and 60 seconds")
    return value


def _limit_arg(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(f"Invalid limit '{raw}' (expected 1-100)") from None
    if not 1 <= value <= 100:
        raise argparse.ArgumentTypeError("Limit must be between 1 and 100")
    return value


def _request(
    client: httpx.Client,
    method: str,
    path: str,
    api_key: str,
    *,
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
) -> Any:
    resp = client.request(
        method,
        path,
        params={k: v for k, v in (params or {}).items() if v is not None},
        json=json_body,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
        },
    )
    if not 200 <= resp.status_code < 300:
        detail = f"HTTP {resp.status_code}"
        try:
            body = resp.json()
        except ValueError:
            body = None
        if isinstance(body, dict):
            raw_detail = body.get("detail") or body.get("title")
            if isinstance(raw_detail, str) and raw_detail:
                detail = _sanitize_terminal(raw_detail)
        elif resp.text.strip():
            detail = _sanitize_terminal(resp.text.strip())
        raise RuntimeError(f"API error ({resp.status_code}): {detail}")
    if resp.status_code == 204 or not resp.content:
        return None
    try:
        return resp.json()
    except ValueError:
        raise RuntimeError("API returned a non-JSON response") from None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mailforge",
        description="MailForge CLI — temporary inboxes, aliases, messages, and OTP waiting "
        "(receive-only; MailForge never sends mail for users).",
        epilog=(
            "Environment:\n"
            "  MAILFORGE_API_KEY   API key (mf_live_...), required\n"
            "  MAILFORGE_BASE_URL  API base URL (default: http://127.0.0.1:8000)\n\n"
            "Examples:\n"
            "  mailforge inbox create --ttl 1h\n"
            "  mailforge wait-otp <inbox_id> --timeout 60\n"
            "  mailforge messages list --inbox <inbox_id> --limit 10\n"
            "  mailforge alias create --name shop --note Shopping"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # inbox
    inbox = sub.add_parser("inbox", help="Manage temporary inboxes")
    inbox_sub = inbox.add_subparsers(dest="action", required=True)
    inbox_create = inbox_sub.add_parser("create", help="Create a temporary inbox")
    inbox_create.add_argument(
        "--ttl", type=_ttl_arg, default=86400, help="TTL (e.g. 30m, 1h, 24h, 7d; default 24h)"
    )
    inbox_create.add_argument("--name", help="Requested local part (before the @)")
    inbox_create.add_argument("--note", help="Private note for this inbox")
    inbox_sub.add_parser("list", help="List active temporary inboxes")
    inbox_del = inbox_sub.add_parser("delete", help="Delete a temporary inbox")
    inbox_del.add_argument("inbox_id")

    # wait-otp
    wait = sub.add_parser("wait-otp", help="Wait for an OTP code in a temporary inbox")
    wait.add_argument("inbox_id", help="Temporary inbox ID from `inbox create`")
    wait.add_argument(
        "--timeout", type=_timeout_arg, default=30, help="Seconds to wait, 1-60 (default 30)"
    )
    wait.add_argument("--json", action="store_true", dest="as_json", help="Print full JSON")

    # messages
    msgs = sub.add_parser("messages", help="Inspect messages")
    msgs_sub = msgs.add_subparsers(dest="action", required=True)
    msgs_list = msgs_sub.add_parser("list", help="List messages")
    msgs_list.add_argument("--inbox", dest="inbox_id", help="Only this inbox/alias ID")
    msgs_list.add_argument("--folder", help="Folder filter (inbox, archive, spam, trash)")
    msgs_list.add_argument("--unread", action="store_true", help="Only unread messages")
    msgs_list.add_argument("--q", help="Search text")
    msgs_list.add_argument("--limit", type=_limit_arg, default=20, help="1-100 (default 20)")

    # alias
    alias = sub.add_parser("alias", help="Manage permanent aliases")
    alias_sub = alias.add_subparsers(dest="action", required=True)
    alias_create = alias_sub.add_parser("create", help="Create a permanent alias")
    alias_create.add_argument("--name", help="Requested local part (before the @)")
    alias_create.add_argument("--note", help="Private note for this alias")
    alias_sub.add_parser("list", help="List permanent aliases")
    alias_del = alias_sub.add_parser("delete", help="Delete (tombstone) an alias")
    alias_del.add_argument("alias_id")
    alias_burn = alias_sub.add_parser("burn", help="Burn (disable) an alias")
    alias_burn.add_argument("alias_id")
    alias_burn.add_argument("--replace", action="store_true")

    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        base_url, api_key = _get_config()
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    try:
        with httpx.Client(
            base_url=base_url, timeout=65.0, transport=transport, trust_env=False
        ) as client:
            if args.command == "inbox":
                if args.action == "create":
                    payload: dict[str, Any] = {"ttl_seconds": args.ttl}
                    if args.name:
                        payload["local_part"] = args.name
                    if args.note:
                        payload["notes"] = args.note
                    data = _request(
                        client,
                        "POST",
                        "/api/v1/temporary-inboxes",
                        api_key,
                        json_body=payload,
                    )
                    print(json.dumps(data, ensure_ascii=False))
                elif args.action == "list":
                    data = _request(client, "GET", "/api/v1/temporary-inboxes", api_key)
                    print(json.dumps(data, ensure_ascii=False))
                elif args.action == "delete":
                    _request(
                        client,
                        "DELETE",
                        f"/api/v1/temporary-inboxes/{_seg(args.inbox_id)}",
                        api_key,
                    )
                    print(f"Deleted inbox {args.inbox_id}")
            elif args.command == "wait-otp":
                timeout = args.timeout
                data = _request(
                    client,
                    "GET",
                    f"/api/v1/temporary-inboxes/{_seg(args.inbox_id)}/wait",
                    api_key,
                    params={"for": "otp", "timeout": timeout},
                )
                if not isinstance(data, dict):
                    print("Unexpected API response while waiting for OTP", file=sys.stderr)
                    return 1
                if args.as_json:
                    print(json.dumps(data, ensure_ascii=False))
                elif data.get("detected") and data.get("code"):
                    print(data["code"])
                else:
                    print("No OTP code received before timeout", file=sys.stderr)
                    return 1
            elif args.command == "messages" and args.action == "list":
                data = _request(
                    client,
                    "GET",
                    "/api/v1/messages",
                    api_key,
                    params={
                        "alias_id": args.inbox_id,
                        "folder": args.folder,
                        "unread": True if args.unread else None,
                        "q": args.q,
                        "limit": args.limit,
                    },
                )
                print(json.dumps(data, ensure_ascii=False))
            elif args.command == "alias":
                if args.action == "create":
                    payload: dict[str, Any] = {}
                    if args.name:
                        payload["local_part"] = args.name
                    if args.note:
                        payload["notes"] = args.note
                    data = _request(client, "POST", "/api/v1/aliases", api_key, json_body=payload)
                    print(json.dumps(data, ensure_ascii=False))
                elif args.action == "list":
                    data = _request(client, "GET", "/api/v1/aliases", api_key)
                    print(json.dumps(data, ensure_ascii=False))
                elif args.action == "delete":
                    _request(client, "DELETE", f"/api/v1/aliases/{_seg(args.alias_id)}", api_key)
                    print(f"Deleted alias {args.alias_id}")
                elif args.action == "burn":
                    data = _request(
                        client,
                        "POST",
                        f"/api/v1/aliases/{_seg(args.alias_id)}/burn",
                        api_key,
                        json_body={"replace": bool(args.replace)},
                    )
                    print(json.dumps(data, ensure_ascii=False))
    except (ValueError, RuntimeError, httpx.HTTPError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
