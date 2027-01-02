# MailForge — Phased TODO

## Phase 0 — Audit and decide
- [x] Inspect workspace directory, Git status, and installed tools
- [x] Re-verify Section 2 free-tier limits, card requirements, and quotas
- [x] Re-verify Section 5 repository shortlist licenses and key facts
- [x] Write `ARCHITECTURE.md`, `ARCHITECTURE_DECISIONS.md`, `COSTS.md`, `THIRD_PARTY_COMPONENTS.md`, `RISKS.md`, `AGENTS.md`, `PROJECT_STATE.md`, `TODO.md`
- [ ] Owner confirms repository location (`mailforge/` vs `C:\dev\mailforge`) and initializes Git

## Phase 1 — Launch Lite (local hardening verified; deploy + live exit test pending owner actions)
- [x] Clone `dreamhunter2333/cloudflare_temp_email` (MIT, commit `af48795f78eaf728cdec54c0444deb17ce7f1698` / `v1.16.0`, copyright notice preserved)
- [x] Write `docs/LITE_HARDENING_SPEC.md` and `docs/LITE_DEPLOY.md`
- [x] Disable outbound sending (Rule 2) and public/shared inbox behavior (Rule 8; fail-closed + 1.5 MB cap)
- [x] Enforce reserved names (Rule 5 — 187/187 verified); `postmaster@` / `abuse@` operator routing documented
- [x] Ensure deleted/expired addresses are atomically tombstoned in `address_tombstone` and cannot be re-claimed (Rule 4)
- [x] Configure private-alpha lock (`ENABLE_USER_CREATE_EMAIL=false`, `PASSWORDS`, Turnstile fail-closed) and D1 cleanup defaults (`ENABLE_ADDRESS_EXPIRY=true`, `CLEANUP_BATCH_SIZE=500`, cron enabled)
- [x] Implement & verify visible-tab exponential backoff polling (`30→60→120→240 s`, ±10% jitter, 30-min idle pause)
- [x] Independent local verification passed (Worker 18/18 tests, ESLint, dry-run bundle; Frontend 225/225 Vitest, `vue-tsc`, Vite build; D1 schema; 0 outbound routes/chunks/secrets)
- [ ] Owner deploys Lite via `docs/LITE_DEPLOY.md` (domain, Cloudflare 2FA, Email Routing, `postmaster@`/`abuse@`, Turnstile, D1 `mailforge-lite`, `wrangler secret put`)
- [ ] Live exit test: real Gmail message + OTP arrives; unknown address rejected; sending and re-creating a deleted address both fail; `$0.00` billing confirmed

## Phase 2 — Core foundation (complete locally; live PG RLS test pending Docker/PG creds or CI)
- [x] `mailforge/core/pyproject.toml` + `uv` `.venv` with FastAPI, SQLAlchemy async, Alembic, Argon2id, cryptography, `nh3`, TaskIQ, FastMCP
- [x] **26** UUIDv7 entities, constraints, and list-query indexes (`models.py`: 23 base + `MfaCredential`, `MfaRecoveryCode`, `PushSubscription`)
- [x] Idempotent Alembic migrations `0001_initial_rls.py` + `0002_mfa_and_push.py` (non-owner `mailforge_app` role, `FORCE ROW LEVEL SECURITY` on all tenant tables, `SET LOCAL app.user_id`; `alembic upgrade head` verified clean)
- [x] Server-side cookie auth + CSRF (no JWT refresh / no `/auth/refresh`), uniform responses, external recovery email, redacted JSON logger, `problem+json`, `/.well-known/security.txt`
- [x] `.github/workflows/ci.yml` configured (lint, format, live PG 16 RLS pytest, `gitleaks` CLI, `trivy`)
- [ ] Run live PostgreSQL 16 `FORCE ROW LEVEL SECURITY` test in CI or with `MF_TEST_POSTGRES_URL`

## Phase 3 — Walking skeleton (complete locally; live deploy pending server/domain)
- [x] Thin Core-mode `edge-worker/` (zero MIME parsing, HMAC-SHA256 signer, 1.5 MB D1 `pending_inbound` buffer, 1-min sweeper, `/health` — `6/6` Node tests)
- [x] `core/src/mailforge/ingest/` (HMAC verify, AES-256-GCM DEK/KEK, strict MIME parser, `nh3` sanitizer, source-agnostic `handle_ingest` — `6/6` pytest)
- [x] `POST /internal/v1/ingest` mounted in `core/src/mailforge/main.py`
- [ ] Verify Cloudflare Email Routing catch-all behavior on live `temp.<domain>` subdomain
- [ ] First deploy (Oracle A1 + Caddy + Cloudflare-IP firewall or Tunnel) + live backend-off buffer test

## Phase 4 — Aliases, temporary mail, OTP (complete & verified locally)
- [x] `policy/`: ASCII-only normalization, `+tag` routing, 40-bit CSPRNG random names, 187/187 reserved names synced w/ Lite, temp TTL bounds (default 24 h, max 7 d)
- [x] Atomic 100-alias limit, permanent `AddressTombstone`, temp-inbox expiry + purge tasks (`tasks.py`)
- [x] Pure-Python OTP engine (`otp/`): EN + BN keywords/digits, hidden-HTML stripping, trap penalties, no network/logging
- [x] Exit gate met: 240-message labeled corpus, **`100.00%` precision** (`TP=105, FP=0, TN=130, FN=5`), **`95.45%` recall**

## Phase 5 — Dashboard and admin (complete & verified locally)
- [x] Static Vite + React 19 + Tailwind v4 SPA (`mailforge/dashboard/`), 13 pages, dark/light, EN/BN i18n, responsive drawer, SSE hook
- [x] DOMPurify + `<iframe sandbox="">` (0 `allow-scripts`, strict CSP), remote images blocked by default, download-only attachment origin
- [x] Admin UI (70%/85% gauges, kill switches, suspension, abuse reports, audit logs, zero default body access)
- [x] **`15/15`** Vitest (`11` core + `4` `push.test.ts`), `tsc --noEmit`, Vite static build clean (incl. `public/sw.js` & `src/lib/push.ts`)

## Phase 6 — Developer platform (complete & verified locally)
- [x] Scoped `mf_live_` API keys (7 scopes), cursor pagination, `problem+json`, `Idempotency-Key`, `X-RateLimit-*`
- [x] Full `/api/v1` (**`55` OpenAPI paths**, `core/openapi.json`, incl. `/auth/sessions*`, `/otps`, `/mfa/*`, `/domains*`) + `wait?for=otp&timeout=...` + SSE `/events`
- [x] Standard Webhooks HMAC-SHA256 + outbox + retries + rotation + strict SSRF guard (HTTPS:443, private/link-local/CGNAT/IPv6/redirect blocked)
- [x] OpenAPI-generated cross-tenant **404** isolation sweep passed (`core`: **`51 passed, 1 skipped`**, `ruff` clean; skip = `@pytest.mark.postgres_rls`)
- [x] Python & TypeScript SDKs, `mailforge` CLI, FastMCP server (strictly 3 safe read/temp-inbox tools w/ untrusted-data notices) — verified aligned w/ `core/openapi.json`

## Phase 7 — Harden and cut over (configs & docs complete locally; live drills pending server/domain)
- [x] `docker-compose.yml`, ARM64/AMD64 Dockerfiles, `.env.example`, `ops/Caddyfile`, `ops/backup.sh`, `ops/restore.sh`, `ops/logrotate.conf`, `ops/uptime-kuma-monitors.json`
- [x] `loadtest/locustfile.py`, `docs/DEPLOY.md`, `docs/RUNBOOK.md` (incl. Lite→Core address + tombstone migration steps)
- [ ] Run clean-machine `restic` restore drill + verify offline KEK decryption
- [ ] Run 7 days of 30-min real mail canary (48/day via Brevo) and execute Lite→Core cutover

## Phase 8 — Beta (docs complete locally; live launch pending)
- [x] `docs/LEGAL_TERMS.md`, `docs/LEGAL_AUP.md`, `docs/LEGAL_PRIVACY.md` (encryption-at-rest disclosure), `docs/RETENTION_POLICY.md`, `/.well-known/security.txt`
- [ ] Review legal drafts & open beta after Phase 7 exit test

## Phase 9 — Advanced features & opt-in add-ons (complete locally)
- [x] Leak detector, burn button, zero-regex sender rules, privacy shield, trust signals (SPF/DKIM/DMARC + homoglyphs), alias notes, Bangla/English UI, `MF_FF_*` flags, export/delete UI & API
- [x] Spec written: `docs/PHASE9_ADDONS.md`
- [x] TOTP (RFC 6238 w/ replay protection, encrypted secret, 10 single-use recovery codes, `MF_ENFORCE_ADMIN_MFA`) + optional `py-webauthn` graceful `501` (`mfa.py`, `0002_mfa_and_push.py` RLS)
- [x] Opt-in notification adapters: `web_push.py` + `telegram.py` (**`5/5`** pytest, metadata-only default, SSRF/allowlist, token masking)
- [x] Dashboard `public/sw.js` (origin-only, zero external fetches/OTP logs) & `src/lib/push.ts` (`4/4` Vitest)
- [x] MV3 browser extension (`mailforge/extension/`: **`6/6`** Node tests, `tsc`, Vite build; strictly `storage`, `activeTab`, `clipboardWrite`)
- [ ] Live VAPID / Telegram bot setup & production opt-in test (requires live deploy)

## Phase 10 — Pro Mailbox (local adapter & docs complete; live deploy pending server + TCP 25)
- [x] `docs/PHASE10_PRO_MAILBOX.md` (unmodified ARM64 Stalwart 1.x, JMAP/`stalwart-cli` only, MailForge-owned tenancy, MX/SPF/DKIM/DMARC/PTR/TLS, open-relay refusal exit test)
- [x] `/api/v1/domains*` + DNS TXT/MX/SPF/DKIM/DMARC verifier + `StalwartJmapAdapter` (`/jmap` JSON-RPC only, zero `/api/*` or TOML; cross-tenant `404` tested)
- [ ] Deploy Stalwart 1.x on TCP-25-capable host & pass external + open-relay refusal tests

## Round 2 bug-fix integration (2027-01-02, branch improve/bug-hunt-2026-12-29, PR #1)
- [x] System email (Brevo transport, env-gated, fail-closed) for verify/reset + resend endpoint
- [x] MFA TOTP/recovery challenge at login; invite-only enforcement; DELETE /account password re-auth; real auth rate limiting
- [x] RLS role model fix (ADR-013, migration 0003); live-PG verified on embedded PostgreSQL 18.6 (102/102); CI PG16 run still pending merge
- [x] Real webhook outbox dispatch/retries/include_otp, SSE events, web-push + Telegram dispatch, DNS domain verification, encrypted attachment storage/download
- [x] DB-backed kill switches + idempotency; dashboard MFA/invite/delete/SSE/attachment client flows; lite frontend verified 227/227
- [x] Root MIT LICENSE added (owner may change); edge/lite/SDK/CLI/MCP fresh-sweep fixes
- [ ] Owner: merge PR #1, domain + Cloudflare, server, real Brevo key + authenticated sender, VAPID/Telegram tokens, ALTER ROLE mailforge_login password + MF_DATABASE_URL, live exit tests
