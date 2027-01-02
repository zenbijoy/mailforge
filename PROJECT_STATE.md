# MailForge — Project State

**Last updated:** 2027-01-02 (round-2 bug-fix integration on `improve/bug-hunt-2026-12-29`, PR #1)  
**Overall status:** Local engineering complete across **Phases 0–10** (**59 OpenAPI paths**, **29 DB entities**, **`114 passed, 2 skipped`** Core pytest on SQLite — skips are live-PG tests, which passed **102/102** against embedded PostgreSQL 18.6 in round 2; CI PostgreSQL 16 run still pending — **`36/36`** Dashboard Vitest, **`11/11`** MV3 extension, edge `15/15`, lite worker `28/28`, lite frontend `227/227`). Round 1+2 fixed ~86 + ~50 further confirmed issues: system email (Brevo, env-gated), MFA at login, invite-only, RLS role model (ADR-013, migration 0003), real webhook/SSE/push/Telegram dispatch, DNS verification, encrypted attachment storage. Live deployments, owner DNS/Cloudflare setup, real Brevo key/sender, backup restore drill, 7-day canary, and Stalwart TCP 25 server remain pending owner infrastructure actions.

## Phase summary

| Phase | Scope | Local status | Verified evidence / notes |
|---|---|---|---|
| **0** | Audit & decisions | **Complete** | Docs, ADRs (`ADR-001`–`010`), verified `COSTS.md`, `THIRD_PARTY_COMPONENTS.md`, `RISKS.md`. |
| **1** | Lite (`cloudflare_temp_email` MIT fork) | **Local hardened & verified** | Worker `18/18` tests, ESLint, dry-run bundle; Frontend `225/225` Vitest, `vue-tsc`, Vite build; D1 `address_tombstone` schema; `187/187` reserved names; 0 outbound routes/chunks/secrets. **Pending:** owner domain + Cloudflare deploy + live exit test (`docs/LITE_DEPLOY.md`). |
| **2** | Core foundation | **Complete locally** | **26** SQLAlchemy entities w/ UUIDv7, idempotent Alembic `0001_initial_rls.py` + `0002_mfa_and_push.py` (`FORCE RLS`, non-owner `mailforge_app` role), Argon2id, cookie sessions + CSRF (no `/auth/refresh`), `problem+json`, redacted JSON logs. **Pending:** live PG 16 RLS run (`MF_TEST_POSTGRES_URL` / CI). |
| **3** | Edge Worker & Ingest | **Complete locally** | Thin zero-MIME `edge-worker/` + D1 `pending_inbound` buffer (`6/6` Node tests); `ingest/` HMAC-SHA256 (exact cross-language vector), AES-256-GCM DEK/KEK, strict MIME parser, `nh3` sanitizer (`6/6` pytest). **Pending:** live subdomain catch-all + backend-off buffer drill. |
| **4** | Aliases, temp mail, OTP engine | **Complete & verified locally** | `policy/` (187 reserved names, 40-bit CSPRNG, `+tag`, temp TTL 5 m–7 d) + `otp/` pure-Python engine (EN + BN + Bangla digits, hidden-HTML stripper, trap penalties): **240-message corpus, `100.00%` confirmed precision (`TP=105, FP=0, TN=130, FN=5`), `95.45%` recall**. |
| **5** | Dashboard & Admin SPA | **Complete & verified locally** | Static Vite + React 19 + Tailwind v4 SPA (`mailforge/dashboard/`), **13 pages**, dark/light, EN/BN i18n, DOMPurify + `<iframe sandbox="">` (0 `allow-scripts`), SSE hook, opt-in `public/sw.js` + `src/lib/push.ts`, **`15/15` Vitest**, `tsc --noEmit`, Vite build clean. |
| **6** | Developer platform | **Complete & verified locally** | Full `/api/v1` + `/internal/v1/ingest` (**`55` OpenAPI paths**, `openapi.json`, incl. `/auth/sessions*`, `/otps`, `/mfa/*`, `/domains*`), Standard Webhooks + strict SSRF guard, TaskIQ helpers, OpenAPI cross-tenant **404** isolation sweep (**`51 passed, 1 skipped`** Core pytest + `ruff` clean + `alembic upgrade head` clean); Python & TS SDKs, `mailforge` CLI, FastMCP (strictly 3 safe tools w/ untrusted-data notices). |
| **7–8** | Ops, CI, legal, runbooks, load test | **Configs & docs complete locally** | `.env.example`, `docker-compose.yml`, ARM64/AMD64 Dockerfiles, `ops/` (Caddyfile, `restic` backup/restore, logrotate, 6 Uptime Kuma monitors), `loadtest/locustfile.py`, `.github/workflows/ci.yml` (live PG 16 RLS, MIT `gitleaks` CLI, `trivy`), `DEPLOY.md`, `RUNBOOK.md`, `LEGAL_*.md` (honest encryption-at-rest disclosure), `RETENTION_POLICY.md`. **Pending:** live restore drill, 7-day canary, external delivery tests. |
| **9** | Advanced features & opt-in add-ons | **Complete locally** | Core logic + UI behind `MF_FF_*` flags (`21/21` Phase 4/9 pytest); **MFA** (`mfa.py` RFC 6238 TOTP w/ replay protection, AES-256-GCM secret, 10 single-use recovery codes, optional `py-webauthn` graceful `501`, `0002_mfa_and_push.py` RLS); **Notifications** (`web_push.py` + `telegram.py`, **`5/5` pytest**); **Dashboard** `sw.js` + `push.ts`; **MV3 Extension** (`mailforge/extension/`, **`6/6` Node tests**, `tsc`, Vite build, minimal permissions). **Pending:** live prod deploy / VAPID & bot token setup. |
| **10** | Pro Mailbox (Stalwart 1.x) | **Local adapter & docs complete** | `docs/PHASE10_PRO_MAILBOX.md` + `/api/v1/domains*` + DNS TXT/MX/SPF/DKIM/DMARC verifier + `StalwartJmapAdapter` (`/jmap` JSON-RPC ONLY, zero `/api/*`, zero TOML, MailForge tenancy; cross-tenant 404). **Pending:** TCP-25-capable host + live Stalwart deploy & open-relay refusal test. |

## Local toolchain audit (verified 2026-12-27)

| Tool | Status | Notes |
|---|---|---|
| `git` | Installed | `C:\Program Files\Git\cmd\git.exe` (repo init pending owner path confirmation) |
| `node` / `npm` / `pnpm` | Installed | Node `v24.16.0`, npm `11.13.0`, `pnpm@10.10.0` |
| `python` / `uv` | Installed | Python `3.13.14` / `3.14.6` via `uv` (`mailforge/core/.venv` live) |
| `wrangler` | Local devDependency | `^4.171.0` in `mailforge/lite/worker/` (`pnpm exec wrangler ...`) |
| `docker` | **Missing** | Needed for local Docker Compose parity |
| `postgresql` | Service present | `postgresql-x64-18` running locally, but no credentials/`MF_TEST_POSTGRES_URL` configured yet |

## Remaining owner actions (live deployment & exit tests)

1. **Workspace hygiene (optional, recommended):** Move `mailforge/` out of OneDrive (e.g., `C:\dev\mailforge`, Risk `R-13`) and run `git init`.
2. **Phase 1 live deploy:** Domain (Student Pack / registrar, auto-renew OFF) → Cloudflare Free + 2FA → Email Routing (`postmaster@`/`abuse@`) → Turnstile → D1 `mailforge-lite` → `wrangler secret put` → exit test & confirm `$0.00` billing (`docs/LITE_DEPLOY.md`).
3. **Core / CI live checks:** Push to GitHub to run `.github/workflows/ci.yml` against real PostgreSQL 16 (live `FORCE RLS` test); provision Oracle A1 VM (if card approved) for Core deploy (`docs/DEPLOY.md`), monthly `restic` restore drill, and 7-day canary via Brevo.
4. **Offline key storage:** Keep `MF_MASTER_KEK_BASE64` and `RESTIC_PASSWORD` offline in two safe locations outside the server/DB/backups (Risk `R-10`).
