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


def _get_config() -> tuple[str, str]:
    api_key = os.environ.get("MAILFORGE_API_KEY", "").strip()
    base_url = os.environ.get("MAILFORGE_BASE_URL", "http://127.0.0.1:8000").strip().rstrip("/")
    if not api_key:
        raise RuntimeError("MAILFORGE_API_KEY environment variable is required")
    return base_url, api_key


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
    if resp.status_code >= 400:
        try:
            body = resp.json()
            detail = body.get("detail") or body.get("title") or f"HTTP {resp.status_code}"
        except ValueError:
            detail = f"HTTP {resp.status_code}"
        raise RuntimeError(f"API error ({resp.status_code}): {detail}")
    if resp.status_code == 204 or not resp.content:
        return None
    return resp.json()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mailforge", description="MailForge CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    # inbox
    inbox = sub.add_parser("inbox", help="Manage temporary inboxes")
    inbox_sub = inbox.add_subparsers(dest="action", required=True)
    inbox_create = inbox_sub.add_parser("create", help="Create a temporary inbox")
    inbox_create.add_argument("--ttl", default="24h", help="TTL (e.g. 1h, 24h, 7d)")
    inbox_sub.add_parser("list", help="List active temporary inboxes")
    inbox_del = inbox_sub.add_parser("delete", help="Delete a temporary inbox")
    inbox_del.add_argument("inbox_id")

    # wait-otp
    wait = sub.add_parser("wait-otp", help="Wait for an OTP code in a temporary inbox")
    wait.add_argument("inbox_id")
    wait.add_argument("--timeout", type=int, default=30)
    wait.add_argument("--json", action="store_true", dest="as_json")

    # messages
    msgs = sub.add_parser("messages", help="Inspect messages")
    msgs_sub = msgs.add_subparsers(dest="action", required=True)
    msgs_list = msgs_sub.add_parser("list", help="List messages")
    msgs_list.add_argument("--inbox", dest="inbox_id")
    msgs_list.add_argument("--q")
    msgs_list.add_argument("--limit", type=int, default=20)

    # alias
    alias = sub.add_parser("alias", help="Manage permanent aliases")
    alias_sub = alias.add_subparsers(dest="action", required=True)
    alias_create = alias_sub.add_parser("create", help="Create a permanent alias")
    alias_create.add_argument("--name")
    alias_create.add_argument("--note")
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
        with httpx.Client(base_url=base_url, timeout=65.0, transport=transport) as client:
            if args.command == "inbox":
                if args.action == "create":
                    ttl_seconds = parse_ttl(args.ttl)
                    data = _request(
                        client,
                        "POST",
                        "/api/v1/temporary-inboxes",
                        api_key,
                        json_body={"ttl_seconds": ttl_seconds},
                    )
                    print(json.dumps(data, ensure_ascii=False))
                elif args.action == "list":
                    data = _request(client, "GET", "/api/v1/temporary-inboxes", api_key)
                    print(json.dumps(data, ensure_ascii=False))
                elif args.action == "delete":
                    _request(
                        client,
                        "DELETE",
                        f"/api/v1/temporary-inboxes/{args.inbox_id}",
                        api_key,
                    )
                    print(f"Deleted inbox {args.inbox_id}")
            elif args.command == "wait-otp":
                timeout = max(1, min(args.timeout, 60))
                data = _request(
                    client,
                    "GET",
                    f"/api/v1/temporary-inboxes/{args.inbox_id}/wait",
                    api_key,
                    params={"for": "otp", "timeout": timeout},
                )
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
                elif args.action == "burn":
                    data = _request(
                        client,
                        "POST",
                        f"/api/v1/aliases/{args.alias_id}/burn",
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
