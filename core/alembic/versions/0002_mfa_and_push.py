"""Add MFA credentials, recovery codes, and Web Push subscriptions + FORCE RLS.

Revision ID: 0002_mfa_and_push
Revises: 0001_initial_rls
Create Date: 2026-12-28
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_mfa_and_push"
down_revision: str | None = "0001_initial_rls"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "mailforge_app"
TENANT_EXPR = "user_id = NULLIF(current_setting('app.user_id', true), '')::uuid"
NEW_RLS_TABLES: tuple[str, ...] = (
    "mfa_credentials",
    "mfa_recovery_codes",
    "push_subscriptions",
)


def build_postgres_rls_statements() -> list[str]:
    stmts: list[str] = []
    for table in NEW_RLS_TABLES:
        stmts.append(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table} TO {APP_ROLE};")
        stmts.append(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
        stmts.append(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")
        stmts.append(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON {table};")
        stmts.append(
            f"CREATE POLICY {table}_tenant_isolation ON {table} "
            f"FOR ALL TO {APP_ROLE} "
            f"USING ({TENANT_EXPR}) "
            f"WITH CHECK ({TENANT_EXPR});"
        )
    return stmts


def upgrade() -> None:
    bind = op.get_bind()
    existing_tables = set(sa.inspect(bind).get_table_names())

    if "mfa_credentials" not in existing_tables:
        op.create_table(
            "mfa_credentials",
            sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
            sa.Column(
                "user_id",
                sa.Uuid(as_uuid=True),
                sa.ForeignKey("users.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("kind", sa.String(24), nullable=False, server_default="totp"),
            sa.Column("label", sa.String(120), nullable=False, server_default="Authenticator"),
            sa.Column("secret_ciphertext", sa.LargeBinary(), nullable=True),
            sa.Column("secret_nonce", sa.LargeBinary(12), nullable=True),
            sa.Column("key_version", sa.Integer(), nullable=False, server_default="1"),
            sa.Column("is_verified", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("last_used_step", sa.BigInteger(), nullable=True),
            sa.Column("webauthn_credential_id", sa.String(512), nullable=True, unique=True),
            sa.Column("webauthn_public_key", sa.LargeBinary(), nullable=True),
            sa.Column("webauthn_sign_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint(
                "kind IN ('totp', 'webauthn')", name="ck_mfa_credentials_mfa_credential_kind"
            ),
        )
        op.create_index("ix_mfa_credentials_user_id", "mfa_credentials", ["user_id"])
        op.create_index("ix_mfa_credentials_user_kind", "mfa_credentials", ["user_id", "kind"])

    if "mfa_recovery_codes" not in existing_tables:
        op.create_table(
            "mfa_recovery_codes",
            sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
            sa.Column(
                "user_id",
                sa.Uuid(as_uuid=True),
                sa.ForeignKey("users.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("code_hash", sa.String(64), nullable=False),
            sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint(
                "user_id", "code_hash", name="uq_mfa_recovery_codes_mfa_recovery_user_hash"
            ),
        )
        op.create_index("ix_mfa_recovery_codes_user_id", "mfa_recovery_codes", ["user_id"])
        op.create_index("ix_mfa_recovery_codes_code_hash", "mfa_recovery_codes", ["code_hash"])

    if "push_subscriptions" not in existing_tables:
        op.create_table(
            "push_subscriptions",
            sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
            sa.Column(
                "user_id",
                sa.Uuid(as_uuid=True),
                sa.ForeignKey("users.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("endpoint", sa.String(1024), nullable=False, unique=True),
            sa.Column("p256dh", sa.String(255), nullable=False),
            sa.Column("auth_secret", sa.String(255), nullable=False),
            sa.Column("include_otp", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("last_error_status", sa.Integer(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_push_subscriptions_user_id", "push_subscriptions", ["user_id"])
        op.create_index(
            "ix_push_subscriptions_user_enabled", "push_subscriptions", ["user_id", "enabled"]
        )

    if bind.dialect.name == "postgresql":
        for stmt in build_postgres_rls_statements():
            op.execute(stmt)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in reversed(NEW_RLS_TABLES):
            op.execute(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON {table};")
            op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY;")
            op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")

    op.drop_table("push_subscriptions")
    op.drop_table("mfa_recovery_codes")
    op.drop_table("mfa_credentials")
