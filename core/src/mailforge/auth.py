"""Server-side cookie session authentication router (ADR-007).

Security properties:
- Argon2id password hashing.
- Server-side sessions stored in DB (+ optional Redis index); NO JWT refresh tokens,
  NO ``/auth/refresh`` endpoint.
- HttpOnly, Secure, SameSite=Lax session cookie + CSRF token bound to session
  (only its SHA-256 hash is stored).
- Session ID rotates on login and privilege changes (old session revoked).
- Uniform responses on register, login, password/forgot, and password/reset
  (no enumeration). Verification/reset mail is sent in the background so
  response timing does not reveal whether an account exists.
- External recovery email only (MailForge-managed domains rejected).
- Verified TOTP credential => login returns an MFA challenge and NO session
  until ``POST /auth/login/mfa`` succeeds (TOTP or single-use recovery code).
- Invite-only mode (``MF_INVITE_ONLY``) requires a valid invite code,
  redeemed atomically with account creation.
- Auth endpoints are rate limited in-process (see ``rate_limit.py`` for the
  honest multi-worker caveat).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from mailforge.audit import record_audit_log
from mailforge.config import Settings
from mailforge.deps import (
    AuthenticatedSession,
    SessionCache,
    get_app_settings,
    get_current_session,
    get_db_session,
    get_session_cache,
)
from mailforge.errors import ProblemError, not_found_error
from mailforge.mfa_service import (
    consume_recovery_code,
    get_verified_totp_credential,
    verify_totp_for_credential,
)
from mailforge.models import (
    ApiKey,
    InviteCode,
    Mailbox,
    Subscription,
    SystemSetting,
    User,
    UserProfile,
    UserSession,
)
from mailforge.rate_limit import enforce_rate_limit
from mailforge.schemas import (
    ForgotPasswordRequest,
    GenericMessageResponse,
    LoginRequest,
    LoginResponse,
    MfaLoginRequest,
    RegisterRequest,
    ResendVerificationRequest,
    ResetPasswordRequest,
    UserMeResponse,
    VerifyEmailRequest,
)
from mailforge.security import (
    generate_dek,
    generate_opaque_token,
    hash_password,
    needs_password_rehash,
    normalize_email_address,
    sha256_hex,
    validate_external_recovery_email,
    verify_password,
    wrap_dek,
)
from mailforge.system_email import (
    build_password_reset_email,
    build_verification_email,
    schedule_system_email,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

# Precomputed dummy Argon2id hash to equalize timing when email does not exist.
_DUMMY_PASSWORD_HASH = hash_password("mailforge-timing-equalization-dummy-value")

_UNIFORM_FORGOT_MESSAGE = "If an account matches that address, reset instructions have been sent."
_UNIFORM_REGISTER_MESSAGE = "If this email is eligible, a verification link has been sent."
_UNIFORM_RESEND_MESSAGE = (
    "If an unverified account matches that address, a verification link has been sent."
)
_UNIFORM_RESET_ERROR = "Invalid or expired reset token."
_UNIFORM_VERIFY_ERROR = "Invalid or expired verification token."
_UNIFORM_LOGIN_ERROR = "Invalid email or password."
_UNIFORM_MFA_ERROR = "Invalid or expired MFA challenge."
MFA_CHALLENGE_TTL_SECONDS = 300


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _client_ip(request: Request, settings: Settings | None = None) -> str | None:
    # CF-Connecting-IP is only trustworthy behind Cloudflare; otherwise any
    # client can spoof audit/session IPs by sending the header directly.
    if settings is not None and settings.trust_proxy_headers:
        cf_ip = request.headers.get("cf-connecting-ip")
        if cf_ip:
            return cf_ip.strip()[:64]
    return request.client.host[:64] if request.client else None


def _rate_key_ip(request: Request, settings: Settings, action: str) -> str:
    return f"auth:{action}:ip:{_client_ip(request, settings) or 'unknown'}"


def _set_session_cookies(
    response: Response,
    *,
    settings: Settings,
    raw_session_token: str,
    csrf_token: str,
) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_session_token,
        max_age=settings.session_ttl_seconds,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        domain=settings.cookie_domain,
        path="/",
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        max_age=settings.session_ttl_seconds,
        httponly=False,
        secure=settings.cookie_secure,
        samesite="lax",
        domain=settings.cookie_domain,
        path="/",
    )


def _clear_session_cookies(response: Response, *, settings: Settings) -> None:
    response.delete_cookie(settings.session_cookie_name, domain=settings.cookie_domain, path="/")
    response.delete_cookie(settings.csrf_cookie_name, domain=settings.cookie_domain, path="/")


async def issue_rotated_session(
    db: AsyncSession,
    cache: SessionCache,
    *,
    user: User,
    settings: Settings,
    request: Request,
    response: Response,
    revoke_session: UserSession | None = None,
    is_admin_verified: bool = False,
) -> UserSession:
    """Create a fresh session ID, optionally revoking the previous session."""
    now = datetime.now(UTC)
    if revoke_session is not None:
        revoke_session.revoked_at = now
        await cache.delete(revoke_session.token_hash)

    # Also revoke any existing session cookie presented during login (session fixation defense).
    existing_raw = request.cookies.get(settings.session_cookie_name)
    if existing_raw:
        existing_hash = sha256_hex(existing_raw)
        existing = (
            await db.execute(select(UserSession).where(UserSession.token_hash == existing_hash))
        ).scalar_one_or_none()
        if existing is not None and existing.revoked_at is None:
            existing.revoked_at = now
            await cache.delete(existing.token_hash)

    raw_token = generate_opaque_token(32)
    token_hash = sha256_hex(raw_token)
    csrf_token = generate_opaque_token(24)

    new_session = UserSession(
        user_id=user.id,
        token_hash=token_hash,
        # Only the hash is stored: a DB leak must not yield usable CSRF tokens.
        csrf_token=sha256_hex(csrf_token),
        expires_at=now + timedelta(seconds=settings.session_ttl_seconds),
        is_admin_verified=is_admin_verified,
        ip_address=_client_ip(request, settings),
        user_agent=(request.headers.get("user-agent") or "")[:512] or None,
    )
    db.add(new_session)
    await db.flush()
    await cache.set(token_hash, str(new_session.id), settings.session_ttl_seconds)

    _set_session_cookies(
        response,
        settings=settings,
        raw_session_token=raw_token,
        csrf_token=csrf_token,
    )
    return new_session


async def _login_response(db: AsyncSession, user: User) -> LoginResponse:
    profile = (
        await db.execute(select(UserProfile).where(UserProfile.user_id == user.id))
    ).scalar_one_or_none()
    return LoginResponse(
        mfa_required=False,
        id=user.id,
        email=user.email_normalized,
        is_verified=user.is_verified,
        is_admin=user.is_admin,
        display_name=profile.display_name if profile else None,
        locale=profile.locale if profile else "en",
        created_at=user.created_at,
    )


# ---------------------------------------------------------------------------
# Invite codes (MF_INVITE_ONLY)
# ---------------------------------------------------------------------------


def _invite_error() -> ProblemError:
    return ProblemError(
        status=403,
        title="Invite Required",
        detail="A valid invite code is required to register.",
        error_type="https://mailforge.dev/problems/invite-required",
    )


async def _usable_invite(db: AsyncSession, raw_code: str) -> InviteCode | None:
    """Read-only usability check (code stored as SHA-256 hex of the raw code)."""
    invite = (
        await db.execute(select(InviteCode).where(InviteCode.code_hash == sha256_hex(raw_code)))
    ).scalar_one_or_none()
    if invite is None or invite.revoked_at is not None:
        return None
    expires = _ensure_utc(invite.expires_at)
    if expires is not None and expires <= datetime.now(UTC):
        return None
    if invite.uses_count >= invite.max_uses:
        return None
    return invite


async def _redeem_invite(db: AsyncSession, invite: InviteCode) -> bool:
    """Atomically claim one use; False if a concurrent registration took it."""
    claimed = await db.execute(
        update(InviteCode)
        .where(
            InviteCode.id == invite.id,
            InviteCode.revoked_at.is_(None),
            InviteCode.uses_count < InviteCode.max_uses,
            (InviteCode.expires_at.is_(None)) | (InviteCode.expires_at > datetime.now(UTC)),
        )
        .values(uses_count=InviteCode.uses_count + 1)
    )
    return bool(claimed.rowcount)


@router.post("/register", status_code=201, response_model=GenericMessageResponse)
async def register(
    payload: RegisterRequest,
    request: Request,
    settings: Settings = Depends(get_app_settings),
    db: AsyncSession = Depends(get_db_session),
) -> GenericMessageResponse:
    enforce_rate_limit(
        request, _rate_key_ip(request, settings, "register"), limit=20, window_seconds=3600
    )
    # DB is source of truth (shared across processes); mirror is fallback only.
    switches = getattr(request.app.state, "kill_switches", None) or {}
    row = (
        await db.execute(select(SystemSetting).where(SystemSetting.key == "kill_switches"))
    ).scalar_one_or_none()
    if row is not None and isinstance(row.value_json, dict):
        switches = {**switches, **row.value_json}
        request.app.state.kill_switches = dict(switches)
    if switches.get("signups_paused"):
        raise ProblemError(
            status=503,
            title="Signups Paused",
            detail="New account registration is currently paused.",
            error_type="https://mailforge.dev/problems/signups-paused",
        )
    try:
        email = validate_external_recovery_email(payload.email, settings.managed_domains)
    except ValueError as exc:
        raise ProblemError(
            status=400,
            title="Invalid Recovery Email",
            detail=str(exc),
            error_type="https://mailforge.dev/problems/invalid-recovery-email",
        ) from exc

    invite: InviteCode | None = None
    if settings.invite_only:
        # Checked before account existence so the response cannot be used
        # to enumerate registered emails; the use is only consumed when a
        # new account is actually created below.
        raw_code = (payload.invite_code or "").strip()
        invite = await _usable_invite(db, raw_code) if raw_code else None
        if invite is None:
            raise _invite_error()

    existing = (
        await db.execute(select(User.id).where(User.email_normalized == email))
    ).scalar_one_or_none()
    if existing is not None:
        # Uniform response + Argon2 work to avoid revealing (by body or
        # timing) whether an account already exists.
        hash_password(payload.password)
        return GenericMessageResponse(message=_UNIFORM_REGISTER_MESSAGE)

    master_kek = settings.get_master_kek()
    verify_token = generate_opaque_token(32)
    user = User(
        email_normalized=email,
        password_hash=hash_password(payload.password),
        is_active=True,
        is_verified=False,
        is_admin=False,
        verification_token_hash=sha256_hex(verify_token),
        verification_expires_at=datetime.now(UTC) + timedelta(hours=24),
    )
    db.add(user)
    try:
        await db.flush()
    except IntegrityError:
        # Concurrent registration of the same email: uniform response.
        await db.rollback()
        return GenericMessageResponse(message=_UNIFORM_REGISTER_MESSAGE)

    if invite is not None and not await _redeem_invite(db, invite):
        # Lost the race for the last use: roll back the half-created
        # account with it (same transaction).
        await db.rollback()
        raise _invite_error()

    profile_dek = generate_dek()
    profile_ct, profile_nonce = wrap_dek(
        profile_dek, master_kek, aad=f"profile:{user.id}".encode("ascii")
    )
    db.add(
        UserProfile(
            user_id=user.id,
            display_name=payload.display_name,
            wrapped_dek=profile_ct,
            dek_nonce=profile_nonce,
            kek_version=settings.master_kek_version,
        )
    )

    mailbox_dek = generate_dek()
    mailbox_ct, mailbox_nonce = wrap_dek(
        mailbox_dek, master_kek, aad=f"mailbox:{user.id}".encode("ascii")
    )
    db.add(
        Mailbox(
            user_id=user.id,
            name="Primary",
            is_default=True,
            wrapped_dek=mailbox_ct,
            dek_nonce=mailbox_nonce,
            kek_version=settings.master_kek_version,
        )
    )

    db.add(
        Subscription(
            user_id=user.id,
            plan="free",
            status="active",
            alias_limit=settings.max_aliases_per_user,
            storage_limit_bytes=settings.max_storage_bytes_per_user,
        )
    )

    await record_audit_log(
        db,
        user_id=user.id,
        action="auth.register",
        target_type="user",
        target_id=str(user.id),
        ip_address=_client_ip(request, settings),
        user_agent=request.headers.get("user-agent"),
    )
    await db.commit()
    schedule_system_email(
        request,
        settings,
        build_verification_email(settings, to=email, token=verify_token),
    )
    return GenericMessageResponse(message=_UNIFORM_REGISTER_MESSAGE)


@router.post("/verify-email", response_model=GenericMessageResponse)
async def verify_email(
    payload: VerifyEmailRequest,
    request: Request,
    settings: Settings = Depends(get_app_settings),
    db: AsyncSession = Depends(get_db_session),
) -> GenericMessageResponse:
    enforce_rate_limit(
        request, _rate_key_ip(request, settings, "verify"), limit=30, window_seconds=900
    )
    token_hash = sha256_hex(payload.token)
    user = (
        await db.execute(select(User).where(User.verification_token_hash == token_hash))
    ).scalar_one_or_none()
    now = datetime.now(UTC)
    exp = _ensure_utc(user.verification_expires_at) if user else None
    if user is None or exp is None or exp <= now:
        raise ProblemError(
            status=400,
            title="Verification Failed",
            detail=_UNIFORM_VERIFY_ERROR,
            error_type="https://mailforge.dev/problems/invalid-token",
        )

    user.is_verified = True
    user.verification_token_hash = None
    user.verification_expires_at = None
    await record_audit_log(
        db,
        user_id=user.id,
        action="auth.verify_email",
        target_type="user",
        target_id=str(user.id),
        ip_address=_client_ip(request, settings),
    )
    await db.commit()
    return GenericMessageResponse(message="Email verified.")


@router.post("/verify-email/resend", response_model=GenericMessageResponse)
async def resend_verification_email(
    payload: ResendVerificationRequest,
    request: Request,
    settings: Settings = Depends(get_app_settings),
    db: AsyncSession = Depends(get_db_session),
) -> GenericMessageResponse:
    """Uniform response; rotates + resends only for an unverified account."""
    enforce_rate_limit(
        request, _rate_key_ip(request, settings, "resend"), limit=10, window_seconds=3600
    )
    try:
        email = normalize_email_address(payload.email, strip_plus_tag=False)
    except ValueError:
        return GenericMessageResponse(message=_UNIFORM_RESEND_MESSAGE)
    enforce_rate_limit(request, f"auth:resend:email:{email}", limit=5, window_seconds=3600)
    user = (
        await db.execute(select(User).where(User.email_normalized == email))
    ).scalar_one_or_none()
    if user is not None and user.is_active and not user.is_verified:
        verify_token = generate_opaque_token(32)
        user.verification_token_hash = sha256_hex(verify_token)
        user.verification_expires_at = datetime.now(UTC) + timedelta(hours=24)
        await record_audit_log(
            db,
            user_id=user.id,
            action="auth.verify_email_resend",
            target_type="user",
            target_id=str(user.id),
            ip_address=_client_ip(request, settings),
        )
        await db.commit()
        schedule_system_email(
            request,
            settings,
            build_verification_email(settings, to=email, token=verify_token),
        )
    return GenericMessageResponse(message=_UNIFORM_RESEND_MESSAGE)


# ---------------------------------------------------------------------------
# MFA login challenge (stateless, HMAC-signed, short-lived)
# ---------------------------------------------------------------------------


def _challenge_key(settings: Settings) -> bytes:
    return hmac.new(settings.get_master_kek(), b"mf-mfa-challenge-v1", hashlib.sha256).digest()


def _password_fingerprint(user: User) -> str:
    # Binds the challenge to the current password: a password reset/change
    # during the 5-minute window invalidates outstanding challenges.
    return sha256_hex(user.password_hash)[:16]


def _create_mfa_challenge(settings: Settings, user: User) -> str:
    payload = {
        "uid": str(user.id),
        "exp": int(time.time()) + MFA_CHALLENGE_TTL_SECONDS,
        "pw": _password_fingerprint(user),
        "n": generate_opaque_token(12),
    }
    body = (
        base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode())
        .decode()
        .rstrip("=")
    )
    sig = hmac.new(_challenge_key(settings), body.encode(), hashlib.sha256).digest()
    return f"{body}.{base64.urlsafe_b64encode(sig).decode().rstrip('=')}"


def _parse_mfa_challenge(settings: Settings, token: str) -> dict[str, object] | None:
    try:
        body, sig_b64 = token.split(".", 1)
        expected = hmac.new(_challenge_key(settings), body.encode(), hashlib.sha256).digest()
        provided = base64.urlsafe_b64decode(sig_b64 + "=" * (-len(sig_b64) % 4))
        if not hmac.compare_digest(expected, provided):
            return None
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp <= int(time.time()):
        return None
    return payload


@router.post("/login", response_model=LoginResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(get_app_settings),
    db: AsyncSession = Depends(get_db_session),
    cache: SessionCache = Depends(get_session_cache),
) -> LoginResponse:
    enforce_rate_limit(
        request, _rate_key_ip(request, settings, "login"), limit=30, window_seconds=300
    )
    try:
        email = normalize_email_address(payload.email, strip_plus_tag=False)
    except ValueError:
        verify_password(_DUMMY_PASSWORD_HASH, payload.password)
        raise ProblemError(
            status=401,
            title="Unauthorized",
            detail=_UNIFORM_LOGIN_ERROR,
            error_type="https://mailforge.dev/problems/invalid-credentials",
        ) from None
    # Keyed by the submitted address, so 429s reveal nothing about existence.
    enforce_rate_limit(request, f"auth:login:email:{email}", limit=15, window_seconds=300)

    user = (
        await db.execute(select(User).where(User.email_normalized == email))
    ).scalar_one_or_none()

    if user is None:
        verify_password(_DUMMY_PASSWORD_HASH, payload.password)
        raise ProblemError(
            status=401,
            title="Unauthorized",
            detail=_UNIFORM_LOGIN_ERROR,
            error_type="https://mailforge.dev/problems/invalid-credentials",
        )

    if not verify_password(user.password_hash, payload.password) or not user.is_active:
        raise ProblemError(
            status=401,
            title="Unauthorized",
            detail=_UNIFORM_LOGIN_ERROR,
            error_type="https://mailforge.dev/problems/invalid-credentials",
        )

    if not user.is_verified:
        raise ProblemError(
            status=403,
            title="Email Not Verified",
            detail="Verify your email address before signing in.",
            error_type="https://mailforge.dev/problems/email-not-verified",
        )

    if needs_password_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)

    # MFA gate: a verified TOTP credential means password alone must NOT
    # yield a session. The challenge is short-lived and bound to the
    # current password hash; TOTP step / recovery claims stay single-use.
    if await get_verified_totp_credential(db, user.id) is not None:
        await db.commit()  # persist any password rehash
        return LoginResponse(
            mfa_required=True,
            mfa_challenge_token=_create_mfa_challenge(settings, user),
            mfa_challenge_expires_in=MFA_CHALLENGE_TTL_SECONDS,
        )

    await issue_rotated_session(
        db,
        cache,
        user=user,
        settings=settings,
        request=request,
        response=response,
        is_admin_verified=False,
    )
    await record_audit_log(
        db,
        user_id=user.id,
        action="auth.login",
        target_type="user",
        target_id=str(user.id),
        ip_address=_client_ip(request, settings),
        user_agent=request.headers.get("user-agent"),
    )
    await db.commit()
    return await _login_response(db, user)


@router.post("/login/mfa", response_model=LoginResponse)
async def login_mfa(
    payload: MfaLoginRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(get_app_settings),
    db: AsyncSession = Depends(get_db_session),
    cache: SessionCache = Depends(get_session_cache),
) -> LoginResponse:
    enforce_rate_limit(
        request, _rate_key_ip(request, settings, "login_mfa"), limit=30, window_seconds=300
    )
    challenge = _parse_mfa_challenge(settings, payload.challenge_token)
    user: User | None = None
    if challenge is not None:
        try:
            uid = UUID(str(challenge.get("uid")))
        except ValueError:
            uid = None
        if uid is not None:
            user = (await db.execute(select(User).where(User.id == uid))).scalar_one_or_none()
    if (
        challenge is None
        or user is None
        or not user.is_active
        or not user.is_verified
        or challenge.get("pw") != _password_fingerprint(user)
    ):
        raise ProblemError(
            status=401,
            title="Unauthorized",
            detail=_UNIFORM_MFA_ERROR,
            error_type="https://mailforge.dev/problems/mfa-challenge-invalid",
        )
    enforce_rate_limit(request, f"auth:login_mfa:user:{user.id}", limit=10, window_seconds=300)
    if not payload.code and not payload.recovery_code:
        raise ProblemError(
            status=400,
            title="MFA Code Required",
            detail="Provide a TOTP code or a recovery code.",
            error_type="https://mailforge.dev/problems/mfa-code-required",
        )

    cred = await get_verified_totp_credential(db, user.id)
    authorized = False
    if payload.code and cred is not None:
        authorized = await verify_totp_for_credential(db, settings, cred, payload.code)
    if not authorized and payload.recovery_code:
        authorized = await consume_recovery_code(db, user.id, payload.recovery_code)
    if not authorized:
        await db.rollback()
        raise ProblemError(
            status=401,
            title="Unauthorized",
            detail="Invalid MFA code.",
            error_type="https://mailforge.dev/problems/mfa-code-invalid",
        )

    # TOTP/recovery at login satisfies admin-MFA for this session too.
    await issue_rotated_session(
        db,
        cache,
        user=user,
        settings=settings,
        request=request,
        response=response,
        is_admin_verified=True,
    )
    await record_audit_log(
        db,
        user_id=user.id,
        action="auth.login_mfa",
        target_type="user",
        target_id=str(user.id),
        ip_address=_client_ip(request, settings),
        user_agent=request.headers.get("user-agent"),
    )
    await db.commit()
    return await _login_response(db, user)


@router.post("/logout", response_model=GenericMessageResponse)
async def logout(
    request: Request,
    response: Response,
    auth: AuthenticatedSession = Depends(get_current_session),
    settings: Settings = Depends(get_app_settings),
    db: AsyncSession = Depends(get_db_session),
    cache: SessionCache = Depends(get_session_cache),
) -> GenericMessageResponse:
    auth.session.revoked_at = datetime.now(UTC)
    await cache.delete(auth.session.token_hash)
    await record_audit_log(
        db,
        user_id=auth.user.id,
        action="auth.logout",
        target_type="session",
        target_id=str(auth.session.id),
        ip_address=_client_ip(request, settings),
    )
    await db.commit()
    _clear_session_cookies(response, settings=settings)
    return GenericMessageResponse(message="Signed out.")


@router.get("/me", response_model=UserMeResponse)
async def get_me(
    auth: AuthenticatedSession = Depends(get_current_session),
    db: AsyncSession = Depends(get_db_session),
) -> UserMeResponse:
    profile = (
        await db.execute(select(UserProfile).where(UserProfile.user_id == auth.user.id))
    ).scalar_one_or_none()
    return UserMeResponse(
        id=auth.user.id,
        email=auth.user.email_normalized,
        is_verified=auth.user.is_verified,
        is_admin=auth.user.is_admin,
        display_name=profile.display_name if profile else None,
        locale=profile.locale if profile else "en",
        created_at=auth.user.created_at,
    )


def _mask_ip_prefix(ip: str | None) -> str | None:
    if not ip:
        return None
    if "." in ip and ":" not in ip:
        octets = ip.split(".")
        if len(octets) == 4:
            return f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"
    if ":" in ip:
        groups = ip.split(":")
        return ":".join(groups[:3]) + "::/48"
    return None


@router.get("/sessions")
async def list_sessions(
    auth: AuthenticatedSession = Depends(get_current_session),
    db: AsyncSession = Depends(get_db_session),
) -> dict[str, list[dict[str, object]]]:
    """List current user's active sessions (never exposes token_hash or csrf_token)."""
    now = datetime.now(UTC)
    rows = (
        (
            await db.execute(
                select(UserSession)
                .where(
                    UserSession.user_id == auth.user.id,
                    UserSession.revoked_at.is_(None),
                )
                .order_by(UserSession.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    items = [
        {
            "id": str(s.id),
            "user_agent": s.user_agent,
            "ip_prefix": _mask_ip_prefix(s.ip_address),
            "created_at": s.created_at.isoformat(),
            "expires_at": s.expires_at.isoformat(),
            "is_current": (s.id == auth.session.id),
        }
        for s in rows
        if (exp := _ensure_utc(s.expires_at)) is not None and exp > now
    ]
    return {"items": items}


@router.delete("/sessions/{session_id}")
async def revoke_session(
    session_id: str,
    request: Request,
    auth: AuthenticatedSession = Depends(get_current_session),
    settings: Settings = Depends(get_app_settings),
    db: AsyncSession = Depends(get_db_session),
    cache: SessionCache = Depends(get_session_cache),
) -> dict[str, bool]:
    """Revoke one of the current user's sessions; returns 404 for cross-tenant IDs."""
    try:
        sid = UUID(session_id)
    except ValueError as exc:
        raise not_found_error("Session not found.") from exc
    target = (
        await db.execute(
            select(UserSession).where(
                UserSession.id == sid,
                UserSession.user_id == auth.user.id,
                UserSession.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if target is None:
        raise not_found_error("Session not found.")
    target.revoked_at = datetime.now(UTC)
    await cache.delete(target.token_hash)
    await record_audit_log(
        db,
        user_id=auth.user.id,
        action="auth.session_revoke",
        target_type="session",
        target_id=str(target.id),
        ip_address=_client_ip(request, settings),
    )
    await db.commit()
    return {"revoked": True}


@router.post("/password/forgot", response_model=GenericMessageResponse)
async def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    settings: Settings = Depends(get_app_settings),
    db: AsyncSession = Depends(get_db_session),
) -> GenericMessageResponse:
    enforce_rate_limit(
        request, _rate_key_ip(request, settings, "forgot"), limit=10, window_seconds=3600
    )
    try:
        email = normalize_email_address(payload.email, strip_plus_tag=False)
    except ValueError:
        return GenericMessageResponse(message=_UNIFORM_FORGOT_MESSAGE)
    enforce_rate_limit(request, f"auth:forgot:email:{email}", limit=5, window_seconds=3600)

    user = (
        await db.execute(select(User).where(User.email_normalized == email))
    ).scalar_one_or_none()
    if user is not None and user.is_active:
        reset_token = generate_opaque_token(32)
        user.reset_token_hash = sha256_hex(reset_token)
        user.reset_expires_at = datetime.now(UTC) + timedelta(minutes=30)
        await record_audit_log(
            db,
            user_id=user.id,
            action="auth.password_forgot",
            target_type="user",
            target_id=str(user.id),
            ip_address=_client_ip(request, settings),
        )
        await db.commit()
        schedule_system_email(
            request,
            settings,
            build_password_reset_email(settings, to=email, token=reset_token),
        )
    return GenericMessageResponse(message=_UNIFORM_FORGOT_MESSAGE)


@router.post("/password/reset", response_model=GenericMessageResponse)
async def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(get_app_settings),
    db: AsyncSession = Depends(get_db_session),
    cache: SessionCache = Depends(get_session_cache),
) -> GenericMessageResponse:
    enforce_rate_limit(
        request, _rate_key_ip(request, settings, "reset"), limit=30, window_seconds=900
    )
    token_hash = sha256_hex(payload.token)
    user = (
        await db.execute(select(User).where(User.reset_token_hash == token_hash))
    ).scalar_one_or_none()
    now = datetime.now(UTC)
    exp = _ensure_utc(user.reset_expires_at) if user else None
    if user is None or exp is None or exp <= now:
        raise ProblemError(
            status=400,
            title="Reset Failed",
            detail=_UNIFORM_RESET_ERROR,
            error_type="https://mailforge.dev/problems/invalid-token",
        )

    user.password_hash = hash_password(payload.new_password)
    user.reset_token_hash = None
    user.reset_expires_at = None

    # Revoke all active sessions AND API keys on password reset: a reset
    # after compromise must not leave scoped keys usable.
    sessions = (
        (
            await db.execute(
                select(UserSession).where(
                    UserSession.user_id == user.id,
                    UserSession.revoked_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )
    for sess in sessions:
        sess.revoked_at = now
        await cache.delete(sess.token_hash)
    await db.execute(
        update(ApiKey)
        .where(ApiKey.user_id == user.id, ApiKey.revoked_at.is_(None))
        .values(revoked_at=now)
    )

    await record_audit_log(
        db,
        user_id=user.id,
        action="auth.password_reset",
        target_type="user",
        target_id=str(user.id),
        ip_address=_client_ip(request, settings),
    )
    await db.commit()
    _clear_session_cookies(response, settings=settings)
    return GenericMessageResponse(message="Password updated.")
