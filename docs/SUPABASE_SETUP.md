# Supabase PostgreSQL Setup Guide (`SUPABASE_SETUP.md`)

MailForge / **InboxKite** Core is **100% PostgreSQL + `FORCE ROW LEVEL SECURITY`**, so it works natively with **Supabase PostgreSQL**.

> **Verified Free Tier Limits (2026-12-28):**
> - **Database:** **500 MB** PostgreSQL (~10,000 messages at 50 KB avg — keep retention short like Lite!)
> - **Active projects:** up to **2** per org
> - **MAU (Supabase Auth):** 50,000 (optional; MailForge Core already ships hardened Argon2id + HttpOnly cookie/CSRF sessions)
> - **Storage:** **1 GB** (max 50 MB/file)
> - **Egress:** **5 GB/mo** (+ 5 GB cached)
> - **Inactivity pause:** Free projects **pause after 7 days with zero traffic** (the 30-min mail canary keeps it active while running, or unpause from dashboard)
> - **Backups:** **None on Free tier** — keep nightly encrypted `restic` + `pg_dump` (`ops/backup.sh`)!
> - **Pro plan (if outgrown):** starts at **\$25/mo** (no auto-pause, 8 GB DB, daily backups).

---

## Important Pooler Rule (`SET LOCAL` + Alembic)

MailForge relies on `SELECT set_config('app.user_id', :uid, true)` inside every DB transaction (`FORCE ROW LEVEL SECURITY`).
- **For Alembic migrations:** ALWAYS use the **Direct Connection** (port `5432`) or **Session Pooler** (`aws-0-<region>.pooler.supabase.com:5432`).
- **For runtime FastAPI:** prefer **Session Pooler (`:5432`)** with `postgresql+asyncpg://...`. Avoid Transaction Pooler (`:6543`) unless you explicitly configure `connect_args={"statement_cache_size": 0}`.

---

## Step-by-Step Setup (Click-by-Click)

1. **Sign in to Supabase** using the plugin card in chat (or create a project manually at `https://supabase.com/dashboard`).
2. **Create a new Free project** (`$0/mo`, choose the closest region, e.g., **Singapore `ap-southeast-1`** for lowest latency from Bangladesh). Save your database password offline (never paste it in chat!).
3. Go to **Project Settings → Connect → Session Pooler** and copy the URI. Replace `postgresql://` with `postgresql+asyncpg://`:
   ```env
   MF_DATABASE_URL=postgresql+asyncpg://postgres.<project-ref>:<PASSWORD>@aws-0-ap-southeast-1.pooler.supabase.com:5432/postgres?ssl=require
   ```
4. **Run Alembic migrations (`0001_initial_rls` → `0003_rls_roles_and_stubs`):**
   ```powershell
   cd C:\dev\mailforge\core
   .\.venv\Scripts\alembic.exe -c alembic.ini upgrade head
   ```
   This creates all **29 tables**, creates the `mailforge_login`/`mailforge_app`/`mailforge_system` roles (ADR-012), and enables **`FORCE ROW LEVEL SECURITY`** on all tenant tables.
5. **Set password for `mailforge_login` (inside Supabase SQL Editor — never run app as `postgres` superuser!):**
   ```sql
   ALTER ROLE mailforge_login WITH LOGIN PASSWORD 'CHANGE_TO_LONG_RANDOM_PASSWORD';
   ```
   Then switch runtime `MF_DATABASE_URL` to use `mailforge_login.<project-ref>` (or `mailforge_login`) instead of `postgres` so RLS is enforced strictly! Note: Supabase pooler usernames append the project ref; verify `SET LOCAL ROLE` works through the Session Pooler before relying on it.
6. **Verify live PostgreSQL RLS isolation test:**
   ```powershell
   $env:MF_TEST_POSTGRES_URL="postgresql+asyncpg://mailforge_app:...@...:5432/postgres?ssl=require"
   .\.venv\Scripts\pytest.exe -m postgres_rls -v
   ```
7. **Keep backups outside Supabase:** run `ops/backup.sh` nightly (`pg_dump` + `restic`), keeping `MF_MASTER_KEK_BASE64` and `RESTIC_PASSWORD` offline.

---

## Hybrid Zero-Cost Stack (Recommended for `$0`)

- **Database:** Supabase Free PostgreSQL (**500 MB**, no card)
- **Inbound mail edge:** Cloudflare Email Routing + Email Worker (**free**, no card)
- **Dashboard SPA:** Cloudflare Pages static deploy (**free**, no card)
- **System emails (signup/reset/canary):** Brevo Free (**300/day**, no card)
- **Note:** FastAPI Core still needs a host (local PC for dev, Oracle Always Free A1 or Render/Koyeb/Fly free tier for 24/7 — verify card/sleep limits before picking).
