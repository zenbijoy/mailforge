# MailForge — Architecture Decision Records (`ARCHITECTURE_DECISIONS.md`)

Keep each record short: context, decision, consequence.

## ADR-001: Isolate MailForge in `mailforge/` subdirectory
- **Date:** 2026-12-27 | **Status:** Accepted
- **Context:** The open workspace folder contains unrelated projects (`HM-Muse-Account-Creator`) and is not a Git repository.
- **Decision:** Place all MailForge files under `mailforge/` without modifying existing files. Recommend owner move `mailforge/` to its own standalone repo folder outside OneDrive before `npm`/`uv`/Docker usage.
- **Consequence:** Clean separation, zero risk to unrelated files, full compliance with Rule 13 (no association with bulk account creation).

## ADR-002: Three-stage modular monolith (Lite → Core → Pro Mailbox)
- **Date:** 2026-12-27 | **Status:** Accepted
- **Context:** Beginner owner with \$0 budget needs fast validation without microservice complexity or self-hosted SMTP risk.
- **Decision:** Phase 1 deploys `cloudflare_temp_email` (Lite, MIT) as a locked-down private alpha; Phases 2–9 build MailForge Core (FastAPI + Postgres + Redis + TaskIQ); Phase 10 adds Stalwart 1.x only for customer domains/IMAP.
- **Consequence:** Live in days for \$0; Core stays simple and testable via `POST /internal/v1/ingest`.

## ADR-003: Single source-agnostic ingest API with no Worker MIME parsing
- **Date:** 2026-12-27 | **Status:** Accepted
- **Context:** Workers Free allows only 10 ms CPU/invocation, and Phase 10 swaps in Stalwart alongside Cloudflare.
- **Decision:** Core Email Worker validates size, signs `message/rfc822` with HMAC-SHA256, posts to `POST /internal/v1/ingest`, and buffers on outage. All parsing happens in TaskIQ.
- **Consequence:** Fits free CPU limit, easy `.eml` testing, zero mail loss during Core restarts.

## ADR-004: D1 pending buffer fallback until R2 card is approved
- **Date:** 2026-12-27 | **Status:** Accepted
- **Context:** Cloudflare R2 offers 10 GB-month free but **requires a credit card/billing profile** at activation (verified 2026-12-27).
- **Decision:** Default to a D1 pending buffer (with a smaller message-size cap matching D1 row limits) whenever R2 is unavailable; switch buffer/attachments/backups to R2 only if the owner explicitly enables it.
- **Consequence:** Preserves strict \$0 / no-card startup while preventing mail loss.

## ADR-005: Caddy + Cloudflare-IP firewall fallback until Tunnel card is approved
- **Date:** 2026-12-27 | **Status:** Accepted
- **Context:** Cloudflare Zero Trust / Tunnel Free (up to 50 users) **requires a payment method** during onboarding (verified 2026-12-27).
- **Decision:** Prefer Cloudflare Tunnel if owner enables Zero Trust; otherwise expose Caddy HTTPS on Oracle A1 with firewall rules allowing traffic **only** from published Cloudflare IP ranges.
- **Consequence:** Keeps web ingress protected without violating Rule 1.

## ADR-006: System email provider selection (Brevo primary, Resend backup)
- **Date:** 2026-12-27 | **Status:** Accepted
- **Context:** Cloudflare Email Sending Free reaches verified addresses only; a 30-min canary sends 48 emails/day (1,440/mo), which breaks SMTP2GO's 1,000/mo free cap.
- **Decision:** Use **Brevo** (300/day, no card) as primary system email sender, with **Resend** (100/day, 3,000/mo, no card) as backup. Never rely on Cloudflare Email Sending Free for signup verification.
- **Consequence:** Canary consumes only 16% of Brevo's daily limit, leaving ~252/day for signups/resets.

## ADR-007: Server-side sessions + PostgreSQL RLS + global tombstones
- **Date:** 2026-12-27 | **Status:** Accepted
- **Context:** Stateless JWTs complicate revocation; app bugs alone must not leak tenant data or reuse deleted addresses.
- **Decision:** Adopt `benavlabs/FastAPI-boilerplate` (MIT) for cookie sessions + CSRF (no `/auth/refresh`), verify/enforce Argon2id hashing, enforce `FORCE ROW LEVEL SECURITY` with non-owner role and `SET LOCAL`, and keep permanent `AddressTombstone` rows.
- **Consequence:** Strong database-enforced tenant isolation and safe revocation.

## ADR-008: Strict AGPL-3.0 isolation
- **Date:** 2026-12-27 | **Status:** Accepted
- **Context:** `simple-login`, `anonaddy`, `blip`, and `stalwart` are AGPL-3.0.
- **Decision:** Never copy AGPL code into MailForge Core. In Phase 10, run Stalwart unmodified as an external service controlled via JMAP/`stalwart-cli`.
- **Consequence:** MailForge Core remains cleanly permissively licensed.

## ADR-009: Temporary inboxes on dedicated subdomain (`temp.<domain>`)
- **Date:** 2026-12-27 | **Status:** Accepted
- **Context:** Third-party signup forms frequently block disposable-email domains.
- **Decision:** Host temporary inboxes on a dedicated subdomain (e.g., `temp.<domain>`) separate from permanent aliases; verify catch-all routing on subdomains in Phase 3.
- **Consequence:** Better isolation (though some blocklists still block apex domains — never promise third-party acceptance).

## ADR-010: Dashboard static export (Next.js fallback to Vite + React)
- **Date:** 2026-12-27 | **Status:** Accepted
- **Context:** Hosting SSR Next.js eats Worker CPU/runtime budget and adds complexity.
- **Decision:** Start from `Kiranism/next-shadcn-dashboard-starter` (MIT) exported as static files to Cloudflare Pages / Workers Static Assets; switch to Vite + React if static export blocks required features (SSE/dynamic routes).
- **Consequence:** Zero server-side frontend cost and clean API separation.

## ADR-011: Optional Supabase PostgreSQL backend
- **Date:** 2026-12-28 | **Status:** Accepted
- **Context:** Owner wants to use Supabase Free (500 MB PostgreSQL, no card, pauses after 7 days idle, no backups).
- **Decision:** Keep MailForge Core's native PostgreSQL + `FORCE ROW LEVEL SECURITY` schema (`0001_initial_rls` + `0002_mfa_and_push`) and connect Supabase via Session Pooler (`:5432`) using the non-owner `mailforge_app` role (`docs/SUPABASE_SETUP.md`). Retain MailForge's existing tested Core + Lite (`cloudflare_temp_email`) without wasting tokens rebuilding from scratch. Public brand name stays **MailForge** (codename) until owner finalizes a conflict-free name.
- **Consequence:** Zero-card managed PostgreSQL ready; owner must keep nightly off-site `restic` backups and avoid Transaction Pooler (`:6543`) for migrations / `SET LOCAL` unless `statement_cache_size=0`.
