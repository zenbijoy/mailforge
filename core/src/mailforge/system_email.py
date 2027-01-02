"""System email (verification / password reset) — ADR-006.

Receive-first rule: this is the ONLY outbound mail Core sends, and only
for account verification, password reset, and operator alerts. There is
no user-initiated sending path here and none may be added.

Transports (``MF_SYSTEM_EMAIL_PROVIDER``):
- ``brevo`` (default): Brevo HTTP API ``POST https://api.brevo.com/v3/smtp/email``
  with the ``api-key`` header (``MF_BREVO_API_KEY``) and sender
  ``MF_SYSTEM_EMAIL_FROM`` / ``MF_SYSTEM_EMAIL_FROM_NAME``
  (aliases ``MF_SYSTEM_FROM_EMAIL`` / ``MF_SYSTEM_FROM_NAME``).
- ``log``: explicit dev-only opt-in. Writes the full message (including
  the token link) to the log so a local developer can click it. Refused
  in staging/prod: there it degrades to the fail-closed transport.
- ``none`` / unconfigured: fail-closed. Sends nothing, logs a redacted
  error (kind + recipient domain only, never the token/link/address),
  and reports failure to the caller. Auth endpoints still answer with
  their uniform anti-enumeration response, so a misconfigured deploy
  cannot be probed through register/forgot responses — but onboarding
  will not work until the operator configures a real transport, which
  the error log states plainly.

Sending is scheduled as a background task by the auth router so that
register/forgot response timing does not reveal whether an account
exists (a Brevo round-trip only happens for real accounts).
"""

from __future__ import annotations

import asyncio
import html
import logging
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import quote

import httpx
from fastapi import Request

from mailforge.config import Settings

logger = logging.getLogger("mailforge.system_email")

BREVO_SEND_URL = "https://api.brevo.com/v3/smtp/email"
_SEND_TIMEOUT_SECONDS = 10.0


@dataclass(frozen=True, slots=True)
class SystemEmail:
    to: str
    subject: str
    text: str
    html: str
    kind: str  # "verify_email" | "password_reset" (for redacted logging)


class SystemEmailTransport(Protocol):
    async def send(self, message: SystemEmail) -> bool:
        """Return True when the provider accepted the message."""
        ...


def _recipient_domain(address: str) -> str:
    return address.rsplit("@", 1)[-1] if "@" in address else "unknown"


class UnconfiguredTransport:
    """Fail-closed transport: sends nothing, logs redacted, returns False."""

    def __init__(self, reason: str) -> None:
        self._reason = reason

    async def send(self, message: SystemEmail) -> bool:
        logger.error(
            "system_email_not_sent kind=%s recipient_domain=%s reason=%s",
            message.kind,
            _recipient_domain(message.to),
            self._reason,
        )
        return False


class LogTransport:
    """Dev-only transport that logs the full message incl. the token link.

    Only constructed when the operator explicitly sets
    ``MF_SYSTEM_EMAIL_PROVIDER=log`` AND the environment is dev/test.
    """

    async def send(self, message: SystemEmail) -> bool:
        logger.warning(
            "system_email_dev_log kind=%s to=%s subject=%r\n%s",
            message.kind,
            message.to,
            message.subject,
            message.text,
        )
        return True


class BrevoTransport:
    """Brevo transactional email over HTTPS (no SDK dependency)."""

    def __init__(
        self,
        *,
        api_key: str,
        from_email: str,
        from_name: str,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._api_key = api_key
        self._from_email = from_email
        self._from_name = from_name
        self._client = client  # injectable for tests (httpx.MockTransport)

    async def send(self, message: SystemEmail) -> bool:
        payload = {
            "sender": {"name": self._from_name, "email": self._from_email},
            "to": [{"email": message.to}],
            "subject": message.subject,
            "textContent": message.text,
            "htmlContent": message.html,
        }
        headers = {
            "api-key": self._api_key,
            "accept": "application/json",
            "content-type": "application/json",
        }
        try:
            if self._client is not None:
                response = await self._client.post(BREVO_SEND_URL, json=payload, headers=headers)
            else:
                # trust_env=False: an ambient HTTP(S)_PROXY must not reroute
                # mail (and the API key) through an unvetted proxy.
                async with httpx.AsyncClient(
                    timeout=_SEND_TIMEOUT_SECONDS, trust_env=False
                ) as client:
                    response = await client.post(BREVO_SEND_URL, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            # Type only: exception text/URLs must never carry the key or link.
            logger.error(
                "system_email_send_failed kind=%s recipient_domain=%s error=%s",
                message.kind,
                _recipient_domain(message.to),
                type(exc).__name__,
            )
            return False
        if response.status_code not in (200, 201):
            # Status only; provider error bodies can echo the recipient.
            logger.error(
                "system_email_send_failed kind=%s recipient_domain=%s http_status=%s",
                message.kind,
                _recipient_domain(message.to),
                response.status_code,
            )
            return False
        logger.info(
            "system_email_sent kind=%s recipient_domain=%s",
            message.kind,
            _recipient_domain(message.to),
        )
        return True


def build_transport(settings: Settings) -> SystemEmailTransport:
    provider = (settings.system_email_provider or "brevo").strip().lower()
    if provider == "log":
        if settings.app_env in {"staging", "prod"}:
            return UnconfiguredTransport(
                "log transport is dev-only and refused in staging/prod; "
                "configure MF_BREVO_API_KEY and MF_SYSTEM_EMAIL_FROM"
            )
        return LogTransport()
    if provider == "brevo":
        if not settings.brevo_api_key:
            return UnconfiguredTransport(
                "MF_BREVO_API_KEY is not set; verification/reset mail cannot be sent"
            )
        if not settings.system_email_from:
            return UnconfiguredTransport(
                "MF_SYSTEM_EMAIL_FROM is not set; verification/reset mail cannot be sent"
            )
        return BrevoTransport(
            api_key=settings.brevo_api_key,
            from_email=settings.system_email_from,
            from_name=settings.system_email_from_name or "MailForge",
        )
    return UnconfiguredTransport(
        f"unknown MF_SYSTEM_EMAIL_PROVIDER={provider!r}; expected 'brevo' or 'log'"
    )


def get_transport(request: Request, settings: Settings) -> SystemEmailTransport:
    """App-state transport (tests inject a capturing/mock one here)."""
    transport = getattr(request.app.state, "system_email_transport", None)
    if transport is None:
        transport = build_transport(settings)
        request.app.state.system_email_transport = transport
    return transport


def schedule_system_email(
    request: Request, settings: Settings, message: SystemEmail
) -> asyncio.Task[bool]:
    """Fire-and-forget send; tracked on app state so tests/shutdown can drain."""
    transport = get_transport(request, settings)

    async def _send() -> bool:
        try:
            return await transport.send(message)
        except Exception as exc:  # never let mail failure break auth flow
            logger.error(
                "system_email_send_failed kind=%s recipient_domain=%s error=%s",
                message.kind,
                _recipient_domain(message.to),
                type(exc).__name__,
            )
            return False

    task = asyncio.create_task(_send())
    tasks: set[asyncio.Task[bool]] = getattr(request.app.state, "system_email_tasks", None) or set()
    tasks.add(task)
    request.app.state.system_email_tasks = tasks
    task.add_done_callback(tasks.discard)
    return task


def _base_url(settings: Settings) -> str:
    if settings.public_base_url:
        return settings.public_base_url.rstrip("/")
    if settings.allowed_origins:
        return settings.allowed_origins[0].rstrip("/")
    return ""


def _render(*, heading: str, intro: str, link: str, expiry: str) -> tuple[str, str]:
    text = (
        f"{heading}\n\n{intro}\n\n{link}\n\n"
        f"This link expires {expiry} and can be used once. "
        "If you did not request this, you can ignore this email.\n"
    )
    safe_link = html.escape(link, quote=True)
    html_body = (
        f"<p>{html.escape(intro)}</p>"
        f'<p><a href="{safe_link}">{html.escape(heading)}</a></p>'
        f"<p>Or open this link: {safe_link}</p>"
        f"<p>This link expires {html.escape(expiry)} and can be used once. "
        "If you did not request this, you can ignore this email.</p>"
    )
    return text, html_body


def build_verification_email(settings: Settings, *, to: str, token: str) -> SystemEmail:
    """Link format matches dashboard AuthPage: ``?verify_token=`` prefill."""
    link = f"{_base_url(settings)}/?verify_token={quote(token, safe='')}"
    text, html_body = _render(
        heading="Verify your MailForge email",
        intro="Confirm this address to finish creating your MailForge account:",
        link=link,
        expiry="in 24 hours",
    )
    return SystemEmail(
        to=to,
        subject="Verify your MailForge email",
        text=text,
        html=html_body,
        kind="verify_email",
    )


def build_password_reset_email(settings: Settings, *, to: str, token: str) -> SystemEmail:
    """Link format matches dashboard AuthPage: ``?reset_token=`` prefill."""
    link = f"{_base_url(settings)}/?reset_token={quote(token, safe='')}"
    text, html_body = _render(
        heading="Reset your MailForge password",
        intro="Use this link to choose a new MailForge password:",
        link=link,
        expiry="in 30 minutes",
    )
    return SystemEmail(
        to=to,
        subject="Reset your MailForge password",
        text=text,
        html=html_body,
        kind="password_reset",
    )
