"""Application configuration via pydantic-settings (no hardcoded prod secrets)."""

from __future__ import annotations

import base64
import json
import secrets
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="MF_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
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

    # Rate / quota defaults
    max_aliases_per_user: int = Field(default=100, ge=1, le=100_000)
    max_storage_bytes_per_user: int = Field(default=100 * 1024 * 1024, ge=1)

    @field_validator("managed_domains", mode="before")
    @classmethod
    def _parse_domains(cls, value: object) -> list[str]:
        domains = [d.lower().rstrip(".") for d in _parse_str_list(value)]
        if not domains:
            raise ValueError("MF_MANAGED_DOMAINS must contain at least one domain")
        return domains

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
