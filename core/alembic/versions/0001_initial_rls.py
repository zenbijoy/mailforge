"""Initial schema (23 entities) + PostgreSQL FORCE ROW LEVEL SECURITY.

Revision ID: 0001_initial_rls
Revises: None
Create Date: 2026-12-27

PostgreSQL note:
- Creates non-owner application role ``mailforge_app`` (NOBYPASSRLS, NOSUPERUSER).
- Enables and forces Row-Level Security (``ENABLE`` + ``FORCE ROW LEVEL SECURITY``)
  on every tenant-scoped table using ``NULLIF(current_setting('app.user_id', true), '')::uuid``.
- Transactions must run ``SET LOCAL app.user_id = ...`` (via ``set_config(..., true)``)
  so pooled connections can never leak tenant data across requests.

SQLite note:
- Used strictly for fast local unit tests (``aiosqlite``); RLS DDL is guarded to
  PostgreSQL only.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

from mailforge import models as _models  # noqa: F401
from mailforge.db import Base
from mailforge.models import TENANT_RLS_TABLES

revision: str = "0001_initial_rls"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "mailforge_app"
TENANT_EXPR = "user_id = NULLIF(current_setting('app.user_id', true), '')::uuid"


def build_postgres_rls_statements() -> list[str]:
    """Return ordered PostgreSQL DDL statements for non-owner role & FORCE RLS."""
    stmts: list[str] = [
        (
            "DO $$ BEGIN "  # noqa: S608
            f"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_ROLE}') THEN "
            f"CREATE ROLE {APP_ROLE} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; "
            "END IF; "
            "END $$;"
        ),
        f"GRANT USAGE ON SCHEMA public TO {APP_ROLE};",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {APP_ROLE};",
        f"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {APP_ROLE};",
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
        else:
            stmts.append(
                f"CREATE POLICY {table}_tenant_isolation ON {table} "
                f"FOR ALL TO {APP_ROLE} "
                f"USING ({TENANT_EXPR}) "
                f"WITH CHECK ({TENANT_EXPR});"
            )
    return stmts


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)

    if bind.dialect.name == "postgresql":
        for stmt in build_postgres_rls_statements():
            op.execute(stmt)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in reversed(TENANT_RLS_TABLES):
            op.execute(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON {table};")
            if table == "domains":
                op.execute(f"DROP POLICY IF EXISTS {table}_system_read ON {table};")
            op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY;")
            op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")

    Base.metadata.drop_all(bind=bind)
