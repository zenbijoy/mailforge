"""Pydantic v2 request/response schemas for MailForge Core auth & health APIs."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=5, max_length=254)
    password: str = Field(..., min_length=12, max_length=128)
    display_name: str | None = Field(default=None, max_length=120)
    invite_code: str | None = Field(default=None, max_length=128)


class VerifyEmailRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(..., min_length=16, max_length=256)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=5, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)


class ForgotPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=5, max_length=254)


class ResetPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(..., min_length=16, max_length=256)
    new_password: str = Field(..., min_length=12, max_length=128)


class ResendVerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=5, max_length=254)


class MfaLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    challenge_token: str = Field(..., min_length=16, max_length=512)
    code: str | None = Field(default=None, min_length=6, max_length=16)
    recovery_code: str | None = Field(default=None, min_length=6, max_length=32)


class UserMeResponse(BaseModel):
    id: UUID
    email: str
    is_verified: bool
    is_admin: bool
    display_name: str | None = None
    locale: str = "en"
    created_at: datetime


class LoginResponse(BaseModel):
    """Login result.

    Without MFA: ``mfa_required=false`` plus the user fields (same shape
    as ``UserMeResponse`` plus the flag) and session cookies are set.
    With a verified TOTP credential: ``mfa_required=true`` plus a
    short-lived ``mfa_challenge_token``; NO session cookie is set until
    ``POST /auth/login/mfa`` succeeds with a TOTP or recovery code.
    """

    mfa_required: bool = False
    mfa_challenge_token: str | None = None
    mfa_challenge_expires_in: int | None = None
    id: UUID | None = None
    email: str | None = None
    is_verified: bool | None = None
    is_admin: bool | None = None
    display_name: str | None = None
    locale: str = "en"
    created_at: datetime | None = None


class GenericMessageResponse(BaseModel):
    message: str


class HealthResponse(BaseModel):
    status: str
