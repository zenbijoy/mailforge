"""RLS role model fix + real storage for stubs (ADR-013).

Revision ID: 0003_rls_roles_and_stubs
Revises: 0002_mfa_and_push
Create Date: 2027-01-02

Root cause fixed here: 0001/0002 created tenant policies ``TO
mailforge_app`` (NOLOGIN) but nothing ever assumed that role, auth lookups
queried RLS tables (``user_sessions``, ``api_keys``) before any tenant
context existed, and admin cross-tenant queries ran under the admin's own
tenant context. Connecting as ``mailforge_app`` therefore default-denied
auth, and connecting as owner/superuser made RLS decorative.

New model (see ADR-013):
- ``mailforge_login``: the only LOGIN role for the runtime (created
  NOLOGIN; the operator sets LOGIN + password at deploy time). NOINHERIT,
  member of both roles below, no direct table grants: with no
  ``SET LOCAL ROLE`` it can read nothing (fail closed).
- ``mailforge_app``: tenant role; existing ``*_tenant_isolation`` policies.
- ``mailforge_system``: narrow bootstrap/admin/worker role with permissive
  ``*_system_access`` policies, assumed transaction-locally only on paths
  that cannot run under one tenant (auth lookup, register/login, ingest
  recipient lookup, admin aggregates, background tasks).

Also adds storage the round-1 stubs lacked: encrypted attachment bodies,
webhook-delivery payload rebuild keys, encrypted push auth secrets,
DB-backed kill switches (``system_settings``) and idempotency keys, and
Telegram subscriptions. All DDL is inspect-guarded because 0001 builds
fresh databases from current metadata.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from mailforge.models import TENANT_RLS_TABLES

revision: str = "0003_rls_roles_and_stubs"
down_revision: str | None = "0002_mfa_and_push"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "mailforge_app"
SYSTEM_ROLE = "mailforge_system"
LOGIN_ROLE = "mailforge_login"
TENANT_EXPR = "user_id = NULLIF(current_setting('app.user_id', true), '')::uuid"


def _create_role_stmt(role: str) -> str:
    # Role names are module constants, never user input.
    return (
        "DO $$ BEGIN "  # noqa: S608
        f"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN "
        f"CREATE ROLE {role} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; "
        "END IF; "
        "END $$;"
    )


def build_postgres_rls_statements() -> list[str]:
    """Ordered PostgreSQL DDL for the login/app/system role model + policies."""
    stmts: list[str] = [
        _create_role_stmt(APP_ROLE),
        _create_role_stmt(SYSTEM_ROLE),
        _create_role_stmt(LOGIN_ROLE),
        # Defence in depth: none of the runtime roles may bypass RLS, and
        # the tenant role must never be able to assume the system role.
        f"ALTER ROLE {APP_ROLE} NOSUPERUSER NOBYPASSRLS;",
        f"ALTER ROLE {SYSTEM_ROLE} NOSUPERUSER NOBYPASSRLS;",
        f"ALTER ROLE {LOGIN_ROLE} NOSUPERUSER NOBYPASSRLS NOINHERIT;",
        (
            "DO $$ BEGIN "  # noqa: S608
            "IF EXISTS (SELECT 1 FROM pg_auth_members m "
            "JOIN pg_roles r ON r.oid = m.roleid "
            "JOIN pg_roles u ON u.oid = m.member "
            f"WHERE r.rolname = '{SYSTEM_ROLE}' AND u.rolname = '{APP_ROLE}') THEN "
            f"REVOKE {SYSTEM_ROLE} FROM {APP_ROLE}; "
            "END IF; "
            "END $$;"
        ),
        f"GRANT {APP_ROLE}, {SYSTEM_ROLE} TO {LOGIN_ROLE};",
        f"GRANT USAGE ON SCHEMA public TO {APP_ROLE}, {SYSTEM_ROLE};",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {APP_ROLE};",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {SYSTEM_ROLE};",
        (
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {APP_ROLE}, {SYSTEM_ROLE};"
        ),
        # Webhook deliveries gain a 'delivering' claim state (worker lease).
        (
            "DO $$ BEGIN "
            "IF EXISTS (SELECT 1 FROM pg_constraint "
            "WHERE conname = 'ck_webhook_deliveries_webhook_delivery_status') THEN "
            "ALTER TABLE webhook_deliveries "
            "DROP CONSTRAINT ck_webhook_deliveries_webhook_delivery_status; "
            "END IF; "
            "IF NOT EXISTS (SELECT 1 FROM pg_constraint "
            "WHERE conname = 'ck_webhook_deliveries_webhook_delivery_status') THEN "
            "ALTER TABLE webhook_deliveries ADD CONSTRAINT "
            "ck_webhook_deliveries_webhook_delivery_status CHECK "
            "(status IN ('pending', 'delivering', 'delivered', 'retrying', 'dead_letter')); "
            "END IF; "
            "END $$;"
        ),
    ]
    for table in TENANT_RLS_TABLES:
        stmts.append(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
        stmts.append(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")
        stmts.append(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON {table};")
        if table == "domains":
            stmts.append(f"DROP POLICY IF EXISTS {table}_system_read ON {table};")
            stmts.append(
                f"CREATE POLICY {table}_system_read ON {table} "
                f"FOR SELECT TO {APP_ROLE} "
                "USING (kind = 'system' AND user_id IS NULL);"
            )
        stmts.append(
            f"CREATE POLICY {table}_tenant_isolation ON {table} "
            f"FOR ALL TO {APP_ROLE} "
            f"USING ({TENANT_EXPR}) "
            f"WITH CHECK ({TENANT_EXPR});"
        )
        stmts.append(f"DROP POLICY IF EXISTS {table}_system_access ON {table};")
        stmts.append(
            f"CREATE POLICY {table}_system_access ON {table} "
            f"FOR ALL TO {SYSTEM_ROLE} "
            "USING (true) WITH CHECK (true);"
        )
    return stmts


def _add_column_if_missing(table: str, column: sa.Column, existing: dict[str, set[str]]) -> None:
    if column.name not in existing.get(table, set()):
        op.add_column(table, column)


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())
    existing_columns = {
        table: {col["name"] for col in inspector.get_columns(table)} for table in existing_tables
    }

    # Encrypted attachment bodies (NULL = legacy row or over-cap body).
    _add_column_if_missing(
        "attachment_metadata",
        sa.Column("content_ciphertext", sa.LargeBinary(), nullable=True),
        existing_columns,
    )
    _add_column_if_missing(
        "attachment_metadata",
        sa.Column("content_nonce", sa.LargeBinary(12), nullable=True),
        existing_columns,
    )
    _add_column_if_missing(
        "attachment_metadata",
        sa.Column("content_key_version", sa.Integer(), nullable=False, server_default="1"),
        existing_columns,
    )

    # Webhook delivery payload-rebuild keys (never an OTP code).
    for name in ("outbox_event_id", "message_id", "alias_id"):
        _add_column_if_missing(
            "webhook_deliveries",
            sa.Column(name, sa.Uuid(as_uuid=True), nullable=True),
            existing_columns,
        )

    # Encrypted push auth secret (legacy plaintext column kept for old rows).
    _add_column_if_missing(
        "push_subscriptions",
        sa.Column("auth_secret_ciphertext", sa.LargeBinary(), nullable=True),
        existing_columns,
    )
    _add_column_if_missing(
        "push_subscriptions",
        sa.Column("auth_secret_nonce", sa.LargeBinary(12), nullable=True),
        existing_columns,
    )
    _add_column_if_missing(
        "push_subscriptions",
        sa.Column("auth_secret_key_version", sa.Integer(), nullable=False, server_default="1"),
        existing_columns,
    )

    if "system_settings" not in existing_tables:
        op.create_table(
            "system_settings",
            sa.Column("key", sa.String(96), primary_key=True, nullable=False),
            sa.Column("value_json", sa.JSON(), nullable=False, server_default="{}"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )

    if "idempotency_keys" not in existing_tables:
        op.create_table(
            "idempotency_keys",
            sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
            sa.Column(
                "user_id",
                sa.Uuid(as_uuid=True),
                sa.ForeignKey("users.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("route", sa.String(128), nullable=False),
            sa.Column("idempotency_key", sa.String(255), nullable=False),
            sa.Column("payload_fingerprint", sa.String(64), nullable=False),
            sa.Column("response_json", sa.JSON(), nullable=False, server_default="{}"),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint(
                "user_id", "route", "idempotency_key", name="idempotency_user_route_key"
            ),
        )
        op.create_index("ix_idempotency_keys_user_id", "idempotency_keys", ["user_id"])
        op.create_index("ix_idempotency_keys_expires_at", "idempotency_keys", ["expires_at"])

    if "telegram_subscriptions" not in existing_tables:
        op.create_table(
            "telegram_subscriptions",
            sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
            sa.Column(
                "user_id",
                sa.Uuid(as_uuid=True),
                sa.ForeignKey("users.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("chat_id", sa.String(64), nullable=False),
            sa.Column("include_otp", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("last_error_status", sa.Integer(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("user_id", "chat_id", name="telegram_user_chat"),
        )
        op.create_index("ix_telegram_subscriptions_user_id", "telegram_subscriptions", ["user_id"])
        op.create_index(
            "ix_telegram_subscriptions_user_enabled",
            "telegram_subscriptions",
            ["user_id", "enabled"],
        )

    if bind.dialect.name == "postgresql":
        for stmt in build_postgres_rls_statements():
            op.execute(stmt)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in reversed(TENANT_RLS_TABLES):
            op.execute(f"DROP POLICY IF EXISTS {table}_system_access ON {table};")
        # Roles are intentionally left in place: dropping them can fail on
        # operator-managed memberships/passwords and is not needed to roll
        # back application behaviour. Remove manually if desired.
    op.drop_table("telegram_subscriptions")
    op.drop_table("idempotency_keys")
    op.drop_table("system_settings")
    op.drop_column("push_subscriptions", "auth_secret_key_version")
    op.drop_column("push_subscriptions", "auth_secret_nonce")
    op.drop_column("push_subscriptions", "auth_secret_ciphertext")
    op.drop_column("webhook_deliveries", "alias_id")
    op.drop_column("webhook_deliveries", "message_id")
    op.drop_column("webhook_deliveries", "outbox_event_id")
    op.drop_column("attachment_metadata", "content_key_version")
    op.drop_column("attachment_metadata", "content_nonce")
    op.drop_column("attachment_metadata", "content_ciphertext")
