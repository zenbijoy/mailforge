"""Server-side cookie session authentication router (ADR-007).

Security properties:
- Argon2id password hashing.
- Server-side sessions stored in DB (+ optional Redis index); NO JWT refresh tokens,
  NO ``/auth/refresh`` endpoint.
- HttpOnly, Secure, SameSite=Lax session cookie + CSRF token bound to session.
- Session ID rotates on login and privilege changes (old session revoked).
- Uniform responses on login, password/forgot, and password/reset (no enumeration).
- External recovery email only (MailForge-managed domains rejected).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select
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
from mailforge.models import Mailbox, Subscription, User, UserProfile, UserSession
from mailforge.schemas import (
    ForgotPasswordRequest,
    GenericMessageResponse,
    LoginRequest,
    RegisterRequest,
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

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

# Precomputed dummy Argon2id hash to equalize timing when email does not exist.
_DUMMY_PASSWORD_HASH = hash_password("mailforge-timing-equalization-dummy-value")

_UNIFORM_FORGOT_MESSAGE = "If an account matches that address, reset instructions have been sent."
_UNIFORM_RESET_ERROR = "Invalid or expired reset token."
_UNIFORM_VERIFY_ERROR = "Invalid or expired verification token."
_UNIFORM_LOGIN_ERROR = "Invalid email or password."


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
        csrf_token=csrf_token,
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


@router.post("/register", status_code=201, response_model=GenericMessageResponse)
async def register(
    payload: RegisterRequest,
    request: Request,
    settings: Settings = Depends(get_app_settings),
    db: AsyncSession = Depends(get_db_session),
) -> GenericMessageResponse:
    switches = getattr(request.app.state, "kill_switches", None) or {}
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

    existing = (
        await db.execute(select(User.id).where(User.email_normalized == email))
    ).scalar_one_or_none()
    if existing is not None:
        # Uniform response + Argon2 work to avoid revealing (by body or
        # timing) whether an account already exists.
        hash_password(payload.password)
        return GenericMessageResponse(
            message="If this email is eligible, a verification link has been sent."
        )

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
        return GenericMessageResponse(
            message="If this email is eligible, a verification link has been sent."
        )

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
    return GenericMessageResponse(
        message="If this email is eligible, a verification link has been sent."
    )


@router.post("/verify-email", response_model=GenericMessageResponse)
async def verify_email(
    payload: VerifyEmailRequest,
    request: Request,
    settings: Settings = Depends(get_app_settings),
    db: AsyncSession = Depends(get_db_session),
) -> GenericMessageResponse:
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


@router.post("/login", response_model=UserMeResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(get_app_settings),
    db: AsyncSession = Depends(get_db_session),
    cache: SessionCache = Depends(get_session_cache),
) -> UserMeResponse:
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

    await issue_rotated_session(
        db,
        cache,
        user=user,
        settings=settings,
        request=request,
        response=response,
        is_admin_verified=False,
    )
    profile = (
        await db.execute(select(UserProfile).where(UserProfile.user_id == user.id))
    ).scalar_one_or_none()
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
    return UserMeResponse(
        id=user.id,
        email=user.email_normalized,
        is_verified=user.is_verified,
        is_admin=user.is_admin,
        display_name=profile.display_name if profile else None,
        locale=profile.locale if profile else "en",
        created_at=user.created_at,
    )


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
    try:
        email = normalize_email_address(payload.email, strip_plus_tag=False)
    except ValueError:
        return GenericMessageResponse(message=_UNIFORM_FORGOT_MESSAGE)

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

    # Revoke all active sessions on password reset.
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
