"""Application configuration via pydantic-settings (no hardcoded prod secrets)."""

from __future__ import annotations

import base64
import json
import secrets
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="MF_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    app_name: str = "MailForge Core"
    app_env: Literal["dev", "test", "staging", "prod"] = "dev"
    debug: bool = False

    # Database & cache
    database_url: str = "sqlite+aiosqlite:///:memory:"
    redis_url: str | None = None

    # Domains managed by MailForge (external recovery emails must NOT use these)
    managed_domains: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["mailforge.local"]
    )

    # Master KEK (32-byte base64). Required explicitly in staging/prod.
    master_kek_base64: str | None = None
    master_kek_version: int = 1

    # Inbound HMAC secret for /internal/v1/ingest
    ingest_hmac_secret: str | None = None

    # Authentication-Results is sender-forgeable unless it was stamped by
    # our own receiving hop. Only trust it when this authserv-id matches
    # the header's first token; unset means SPF/DKIM/DMARC stay "none".
    trusted_authserv_id: str | None = None

    # Only trust CF-Connecting-IP when actually behind Cloudflare.
    trust_proxy_headers: bool = False

    # Session cookies (ADR-007: HttpOnly, Secure, SameSite=Lax, no JWT refresh)
    session_cookie_name: str = "mf_session"
    csrf_cookie_name: str = "mf_csrf"
    csrf_header_name: str = "X-CSRF-Token"
    session_ttl_seconds: int = Field(default=60 * 60 * 24 * 7, ge=300, le=60 * 60 * 24 * 90)
    cookie_secure: bool = True
    cookie_domain: str | None = None

    # CORS / security metadata
    allowed_origins: Annotated[list[str], NoDecode] = Field(default_factory=list)
    security_txt_contact: str = "mailto:security@mailforge.example"
    security_txt_expires: str = "2027-12-31T00:00:00.000Z"

    # Web Push (VAPID, RFC 8292). Dispatch is disabled unless both keys
    # are set; the public key is also what the dashboard subscribes with.
    vapid_public_key: str | None = None
    vapid_private_key: str | None = None
    vapid_subject: str = "mailto:postmaster@mailforge.example"

    # Telegram receive-only alerts (bot token from BotFather; per-user
    # chat subscriptions live in telegram_subscriptions).
    telegram_bot_token: str | None = None

    # Custom-domain verification: expected MX host for inbound routing and
    # optional explicit DNS nameservers (empty = system resolver config).
    domain_mx_host: str | None = None
    domain_dkim_selector: str = "mailforge"
    dns_nameservers: Annotated[list[str], NoDecode] = Field(default_factory=list)

    # Attachment bodies are stored encrypted up to this per-file cap;
    # larger bodies keep metadata only and download stays an honest 501.
    attachment_max_bytes: int = Field(default=5 * 1024 * 1024, ge=1024, le=64 * 1024 * 1024)

    # SSE /events: heartbeat cadence and DB-poll fallback interval
    # (in-process pub/sub is instant; polling covers other processes).
    sse_heartbeat_seconds: float = Field(default=15.0, gt=0, le=120)
    sse_poll_seconds: float = Field(default=2.0, gt=0, le=60)

    # Rate / quota defaults
    max_aliases_per_user: int = Field(default=100, ge=1, le=100_000)
    max_storage_bytes_per_user: int = Field(default=100 * 1024 * 1024, ge=1)

    # System email (ADR-006): verification / password reset ONLY.
    # provider "brevo" needs brevo_api_key + system_email_from, otherwise
    # sending fails closed with a redacted error log. provider "log" is an
    # explicit dev/test-only opt-in (refused in staging/prod).
    system_email_provider: str = "brevo"
    brevo_api_key: str | None = None
    system_email_from: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MF_SYSTEM_EMAIL_FROM", "MF_SYSTEM_FROM_EMAIL"),
    )
    system_email_from_name: str = Field(
        default="MailForge",
        validation_alias=AliasChoices("MF_SYSTEM_EMAIL_FROM_NAME", "MF_SYSTEM_FROM_NAME"),
    )
    # Public dashboard origin used to build verify/reset links
    # (falls back to the first MF_ALLOWED_ORIGINS entry).
    public_base_url: str | None = None

    # Invite-only signup (alpha/closed beta): when true, registration
    # requires a valid, unexpired, unrevoked invite code with uses left;
    # redemption is atomic with account creation.
    invite_only: bool = False

    @field_validator("managed_domains", mode="before")
    @classmethod
    def _parse_domains(cls, value: object) -> list[str]:
        domains = [d.lower().rstrip(".") for d in _parse_str_list(value)]
        if not domains:
            raise ValueError("MF_MANAGED_DOMAINS must contain at least one domain")
        return domains

    @field_validator("dns_nameservers", mode="before")
    @classmethod
    def _parse_nameservers(cls, value: object) -> list[str]:
        return _parse_str_list(value)

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def _parse_origins(cls, value: object) -> list[str]:
        origins = _parse_str_list(value)
        # Credentialed CORS with a wildcard origin would reflect any site.
        if "*" in origins:
            raise ValueError("MF_ALLOWED_ORIGINS must not contain '*' (credentialed CORS)")
        return origins

    def get_master_kek(self) -> bytes:
        """Return 32-byte master KEK; fail closed in staging/prod if unset."""
        if self.master_kek_base64:
            raw = base64.b64decode(self.master_kek_base64, validate=True)
            if len(raw) != 32:
                raise ValueError("MF_MASTER_KEK_BASE64 must decode to exactly 32 bytes")
            return raw
        if self.app_env in {"staging", "prod"}:
            raise RuntimeError("MF_MASTER_KEK_BASE64 must be set in staging/prod")
        # Ephemeral per-process key for local dev/tests only.
        return _ephemeral_dev_kek()

    @property
    def is_postgres(self) -> bool:
        return self.database_url.startswith("postgresql")


@lru_cache(maxsize=1)
def _ephemeral_dev_kek() -> bytes:
    return secrets.token_bytes(32)


def _parse_str_list(value: object) -> list[str]:
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return []
        if raw.startswith("["):
            parsed = json.loads(raw)
            return [str(d).strip() for d in parsed if str(d).strip()]
        return [d.strip() for d in raw.split(",") if d.strip()]
    if isinstance(value, list):
        return [str(d).strip() for d in value if str(d).strip()]
    return []


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
