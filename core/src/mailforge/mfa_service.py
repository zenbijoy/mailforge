"""DB-backed MFA verification shared by login challenge and MFA management.

All claims are atomic conditional UPDATEs so a TOTP step or recovery
code can be consumed exactly once even under concurrent requests.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from mailforge.config import Settings
from mailforge.mfa import decrypt_totp_secret, verify_recovery_code_hash, verify_totp_code
from mailforge.models import Mailbox, MfaCredential, MfaRecoveryCode
from mailforge.security import unwrap_dek


async def get_verified_totp_credential(db: AsyncSession, user_id: UUID) -> MfaCredential | None:
    return (
        await db.execute(
            select(MfaCredential).where(
                MfaCredential.user_id == user_id,
                MfaCredential.kind == "totp",
                MfaCredential.is_verified.is_(True),
            )
        )
    ).scalar_one_or_none()


async def claim_totp_step(db: AsyncSession, cred: MfaCredential, accepted_step: int) -> bool:
    """Atomically advance last_used_step; False means the code was replayed."""
    claimed = await db.execute(
        update(MfaCredential)
        .where(
            MfaCredential.id == cred.id,
            (MfaCredential.last_used_step.is_(None))
            | (MfaCredential.last_used_step < accepted_step),
        )
        .values(last_used_step=accepted_step)
    )
    if claimed.rowcount:
        cred.last_used_step = accepted_step
        return True
    return False


async def consume_recovery_code(db: AsyncSession, user_id: UUID, raw_code: str) -> bool:
    """Atomically claim one unused recovery code; single-use guaranteed."""
    rows = (
        (
            await db.execute(
                select(MfaRecoveryCode).where(
                    MfaRecoveryCode.user_id == user_id,
                    MfaRecoveryCode.used_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )
    for row in rows:
        if verify_recovery_code_hash(row.code_hash, raw_code):
            claimed = await db.execute(
                update(MfaRecoveryCode)
                .where(MfaRecoveryCode.id == row.id, MfaRecoveryCode.used_at.is_(None))
                .values(used_at=datetime.now(UTC))
            )
            return bool(claimed.rowcount)
    return False


async def _default_mailbox_dek(db: AsyncSession, user_id: UUID, settings: Settings) -> bytes | None:
    mailbox = (
        await db.execute(
            select(Mailbox).where(Mailbox.user_id == user_id, Mailbox.is_default.is_(True))
        )
    ).scalar_one_or_none()
    if mailbox is None:
        return None
    return unwrap_dek(
        mailbox.wrapped_dek,
        mailbox.dek_nonce,
        settings.get_master_kek(),
        aad=f"mailbox:{mailbox.user_id}".encode("ascii"),
    )


async def verify_totp_for_credential(
    db: AsyncSession,
    settings: Settings,
    cred: MfaCredential,
    code: str,
) -> bool:
    """Check a TOTP code against ``cred`` and atomically claim its step."""
    if cred.secret_ciphertext is None or cred.secret_nonce is None:
        return False
    dek = await _default_mailbox_dek(db, cred.user_id, settings)
    if dek is None:
        return False
    secret_b32 = decrypt_totp_secret(
        dek,
        cred.secret_ciphertext,
        cred.secret_nonce,
        user_id=str(cred.user_id),
        credential_id=str(cred.id),
        key_version=cred.key_version,
    )
    check = verify_totp_code(secret_b32, code, last_used_step=cred.last_used_step)
    if not check.valid or check.accepted_step is None:
        return False
    return await claim_totp_step(db, cred, check.accepted_step)
