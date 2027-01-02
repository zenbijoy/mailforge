"""Stalwart 1.x Pro Mailbox adapter using JMAP (``/jmap``) ONLY.

Design constraints (ADR-008 & Phase 10):
- Runs unmodified Stalwart 1.x as an external AGPL-3.0 service (zero AGPL code copied).
- Talks exclusively to ``POST <base_url>/jmap`` (JSON-RPC) — NEVER calls removed
  REST management endpoints and NEVER generates obsolete TOML configs.
- MailForge owns tenancy: creates one Stalwart account/principal per customer
  plus aliases; never relies on Enterprise multi-tenancy or Stalwart DB access,
  and never duplicates mail bodies into MailForge Core.

Operational CLI alternative (manual runbook reference):
``stalwart-cli --url https://mail.example.com principal create <user>``
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

JMAP_CORE_CAPABILITY = "urn:ietf:params:jmap:core"
JMAP_MAIL_CAPABILITY = "urn:ietf:params:jmap:mail"
JMAP_ADMIN_ACCOUNT_CAPABILITY = "urn:stalwart:jmap:principals"
STALWART_JMAP_PATH = "/jmap"


class JmapError(RuntimeError):
    """Raised when Stalwart ``/jmap`` returns an error response."""


@dataclass(frozen=True, slots=True)
class StalwartJmapConfig:
    base_url: str
    bearer_token: str
    timeout_seconds: float = 10.0

    @property
    def jmap_url(self) -> str:
        base = self.base_url.rstrip("/")
        # The bearer token must never travel over plaintext HTTP except to
        # a loopback Stalwart instance.
        if not (
            base.startswith("https://")
            or base.startswith("http://localhost")
            or base.startswith("http://127.0.0.1")
            or base.startswith("http://[::1]")
        ):
            raise JmapError("Stalwart base_url must use HTTPS (or loopback HTTP)")
        return f"{base}{STALWART_JMAP_PATH}"


@dataclass(frozen=True, slots=True)
class StalwartAccountResult:
    principal_id: str
    account_name: str
    aliases: tuple[str, ...]
    created: bool


class StalwartJmapAdapter:
    """Thin async JMAP client for Stalwart 1.x customer account & alias provisioning."""

    def __init__(
        self,
        config: StalwartJmapConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._transport = transport

    async def call_jmap(
        self,
        method_calls: list[list[Any]],
        *,
        using: list[str] | None = None,
    ) -> dict[str, Any]:
        """Execute a JMAP request strictly against ``POST /jmap``."""
        payload = {
            "using": using
            or [JMAP_CORE_CAPABILITY, JMAP_MAIL_CAPABILITY, JMAP_ADMIN_ACCOUNT_CAPABILITY],
            "methodCalls": method_calls,
        }
        headers = {
            "Authorization": f"Bearer {self._config.bearer_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(self._config.timeout_seconds),
            "trust_env": False,
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport

        async with httpx.AsyncClient(**kwargs) as client:
            resp = await client.post(self._config.jmap_url, json=payload, headers=headers)
        if resp.status_code >= 400:
            raise JmapError(f"Stalwart JMAP HTTP {resp.status_code}")
        try:
            data = resp.json()
        except ValueError as exc:
            raise JmapError("Stalwart JMAP returned non-JSON response") from exc
        if not isinstance(data, dict) or "methodResponses" not in data:
            raise JmapError("Invalid JMAP response envelope")
        return data

    async def provision_customer_account(
        self,
        *,
        account_name: str,
        primary_email: str,
        aliases: list[str] | None = None,
        quota_bytes: int = 500 * 1024 * 1024,
    ) -> StalwartAccountResult:
        """Create one Stalwart 1.x customer principal + aliases via ``Principal/set``."""
        all_emails = [primary_email.strip().lower()]
        for alias in aliases or ():
            norm = alias.strip().lower()
            if norm and norm not in all_emails:
                all_emails.append(norm)

        data = await self.call_jmap(
            [
                [
                    "Principal/set",
                    {
                        "create": {
                            "c1": {
                                "type": "individual",
                                "name": account_name,
                                "emails": all_emails,
                                "quota": quota_bytes,
                            }
                        }
                    },
                    "0",
                ]
            ]
        )
        responses = data.get("methodResponses", [])
        if not responses:
            raise JmapError("Empty JMAP methodResponses")
        method_name, body, _call_id = responses[0]
        if method_name == "error":
            raise JmapError(f"JMAP error: {body.get('type', 'unknown')}")
        not_created = body.get("notCreated") or {}
        if "c1" in not_created:
            err_type = not_created["c1"].get("type", "create_failed")
            raise JmapError(f"Stalwart principal creation failed: {err_type}")
        created = (body.get("created") or {}).get("c1") or {}
        principal_id = str(created.get("id", ""))
        if not principal_id:
            raise JmapError("Missing principal id in JMAP response")
        return StalwartAccountResult(
            principal_id=principal_id,
            account_name=account_name,
            aliases=tuple(all_emails),
            created=True,
        )

    async def add_alias(self, *, principal_id: str, alias_email: str) -> dict[str, Any]:
        """Attach an alias email to an existing customer Stalwart principal."""
        norm = alias_email.strip().lower()
        data = await self.call_jmap(
            [
                [
                    "Principal/set",
                    {
                        "update": {
                            principal_id: {
                                "emails/add": [norm],
                            }
                        }
                    },
                    "0",
                ]
            ]
        )
        responses = data.get("methodResponses", [])
        if not responses or responses[0][0] == "error":
            raise JmapError("Failed to update Stalwart principal aliases")
        body = responses[0][1] if len(responses[0]) > 1 else {}
        if isinstance(body, dict) and body.get("notUpdated"):
            raise JmapError("Failed to update Stalwart principal aliases")
        return {"principal_id": principal_id, "alias": norm, "updated": True}

    async def delete_customer_account(self, *, principal_id: str) -> bool:
        """Remove a customer Stalwart principal via ``Principal/set`` destroy."""
        data = await self.call_jmap(
            [
                [
                    "Principal/set",
                    {"destroy": [principal_id]},
                    "0",
                ]
            ]
        )
        responses = data.get("methodResponses", [])
        if not responses or responses[0][0] == "error":
            raise JmapError("Failed to destroy Stalwart principal")
        destroyed = responses[0][1].get("destroyed") or []
        return principal_id in destroyed
