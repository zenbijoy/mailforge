# MailForge Lite — Phase 1 Hardening Specification (`LITE_HARDENING_SPEC.md`)

**Status:** Draft specification for Phase 1 Lite (private alpha)
**Applies to:** `mailforge/lite/` (hardened fork of `dreamhunter2333/cloudflare_temp_email`, MIT, pinned commit `af48795f78eaf728cdec54c0444deb17ce7f1698` / `v1.16.0`)
**Last updated:** 2026-12-27
**Approved spend:** **$0.00 / month** (Rule 1 — no payment method, no R2, no Zero Trust Tunnel, no Workers Paid)

> **Upstream audit baseline:** File paths, env var names, D1 table names, and caveats below are mapped to `dreamhunter2333/cloudflare_temp_email` commit `af48795f78eaf728cdec54c0444deb17ce7f1698` (MIT, `mailforge/lite/LICENSE`). Local toolchain uses **`pnpm@10.10.0`** with **`wrangler` (`^4.171.0`) as a local devDependency** under `mailforge/lite/worker/` (invoke via `pnpm exec wrangler ...`).

---

## 0. Verification Key

Each requirement has a unique ID (e.g., `L2-01`) with:
- **Check:** Exact inspection, unit/integration test, or live command to run.
- **Pass criterion:** Unambiguous pass/fail threshold.
- **Evidence:** Artifact required for sign-off (never include secrets, passwords, OTP values, session IDs, or real email bodies — Rule 7).

Cross-references: [AGENTS.md](../AGENTS.md) · [COSTS.md](../COSTS.md) · [ARCHITECTURE_DECISIONS.md](../ARCHITECTURE_DECISIONS.md) · [LITE_DEPLOY.md](./LITE_DEPLOY.md)

---

## 1. Rule 2 — No Outbound Sending or Forwarding in Lite

Users **cannot** send, reply, or forward email in MailForge Lite. Only Cloudflare Email Routing *dashboard* custom-address rules may forward `postmaster@` and `abuse@` directly to the operator's verified external email (Section 3).

| ID | Requirement | Check | Pass Criterion | Evidence |
|---|---|---|---|---|
| `L2-01` | Server-side send routes disabled | Issue authenticated and unauthenticated HTTP requests to every outbound route: `worker/src/mails_api/send_mail_api.ts` (`/api/send_mail`, `/external/api/send_mail`, `/api/request_send_mail_access`, `/api/send_balance`, `/api/sendbox`, `/api/sendbox/:id`), `worker/src/user_api/user_send_mail_api.ts` (`/user_api/address/:address_id/{settings,request_send_mail_access,send_mail}`, `/user_api/sendbox`, `/user_api/sendbox/:mail_id`), `worker/src/admin_api/{send_mail,sendbox_api}.ts` (`/admin/send_mail`, `/admin/send_mail_by_binding`, `/admin/sendbox`, `/admin/sendbox/:id`), and `worker/src/mails_api/auto_reply.ts` (`GET/POST /api/auto_reply`). Also verify `worker/src/user_api/user.ts` `verifyCode` cannot call `sendMail(..., { isAdmin: true })`. | Every outbound route either does not exist (`404`) or fails closed (`403`/`405` with explicit disabled message). `/open_api/settings` (`worker/src/commom_api.ts`) reports `enableSendMail: false` and `enableAutoReply: false`. Zero outbound messages queued or dispatched. | HTTP status log (no secrets/tokens). |
| `L2-02` | Outbound bindings & provider keys omitted | Inspect `worker/wrangler.toml.template` (and deployment `wrangler.toml`), `.dev.vars`, and `pnpm exec wrangler secret list`. | No `SEND_MAIL` (`SendEmail`) binding, no `SEND_MAIL_DOMAINS`, `SEND_MAIL_FALLBACK_PROVIDERS`, `RESEND_TOKEN` / `RESEND_TOKEN_<DOMAIN>`, `SMTP_CONFIG` (`worker-mailer`), `ENABLE_AUTO_REPLY`, `FORWARD_ADDRESS_LIST`, or `SUBDOMAIN_FORWARD_ADDRESS_LIST`. | Redacted config diff + `wrangler secret list` output. |
| `L2-03` | Outbound UI hidden & unreachable | Inspect production frontend build and load inbox/user/admin UIs: `frontend/src/views/Admin.vue` (`sendBox`/`sendMail` tabs were **previously always shown, ungated**), `Index.vue` (`sendbox`/`sendmail`/`auto_reply`, `:showReply`), `User.vue` (`user_sendbox`/`user_send_mail`), `components/MailBox.vue`, `components/MailContentRenderer.vue`, `utils/mail-actions.ts`, `views/Redeem.vue`, `views/admin/RedeemCodes.vue`, `views/admin/AccountSettings.vue`. | No Send, Compose, Reply, Forward, Auto-Reply, `send_balance`, or send-limit controls appear in any UI. Direct navigation to any send route shows disabled/not-found state. | UI screenshot or DOM assertion output. |
| `L2-04` | No user-configurable forwarding rules | Inspect API routes and UI settings. | Users cannot configure forwarding destinations or trigger forwarding inside the Lite app. | API route list + settings screen check. |
| `L2-05` | Static grep guard | Search `mailforge/lite/worker/src/` for active calls to `SEND_MAIL.send`, `WorkerMailer`, `send_mail_workflow`, `resend`, `forwardEmail(`, `auto_reply(`, `message.forward(`, and `message.reply(` (`email/index.ts`, `email/forward.ts`, `email/auto_reply.ts`). | Zero active outbound-send, reply, or forward code paths reachable from `email()` or HTTP routes. | Command output showing match audit. |

---

## 2. Rule 4 — Permanent Tombstones & No Address Reuse

Deleted, expired, or banned addresses **must never** be recreated or re-claimed by the same user, another user, or an admin UI action.

### 2.1 Required D1 Schema (`address_tombstone`)

Defined in `db/schema.sql`, standalone idempotent migration `db/2026-12-27-mailforge-tombstones.sql`, and mirrored in `worker/src/admin_api/db_api.ts` (`DB_INIT_QUERIES`). Existing upstream tables include `raw_mails`, `raw_mail_chunks`, `address` (`name TEXT UNIQUE`), `mailbox_settings`, `auto_reply_mails`, `address_sender`, `sendbox`, `settings`, `users`, `users_address`, `user_roles`, `user_passkeys`, and `redeem_codes`.

> **Upstream gap fixed:** `normalizeAddressDomain()` (`worker/src/utils.ts:166`) previously lowercased the **domain only** and preserved local-part case. All creation, deletion, and inbound lookup paths must apply full local-part + domain normalization below.

```sql
CREATE TABLE IF NOT EXISTS address_tombstone (
  address_normalized TEXT PRIMARY KEY,
  local_part         TEXT NOT NULL,
  domain             TEXT NOT NULL,
  source_address_id  TEXT,
  reason             TEXT NOT NULL CHECK (reason IN ('deleted', 'expired', 'banned', 'reserved_migration')),
  deleted_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_address_tombstone_domain_local
  ON address_tombstone (domain, local_part);
```

### 2.2 Normalization Specification

Before **every** lookup, uniqueness check, reserved-name check, tombstone insert, or inbound recipient match, normalize the address:
1. Trim leading and trailing whitespace.
2. Convert to ASCII lowercase.
3. Reject non-ASCII characters in the local part (prevents Unicode homograph/spoofing bypasses).
4. Split on the single `@` into `local_part` and `domain`; reject if missing `@`, multiple `@`, empty local part, or disallowed characters outside `[a-z0-9._+-]`.
5. Compute `base_local_part`: strip `+tag` suffix (everything from the first `+` to `@`, e.g., `alice+shop` → `alice`).
6. Validate domain against the configured Lite allow-list (exact lowercase match).
7. Canonical stored key: `address_normalized = "${base_local_part}@${domain}"` (for alias/tombstone ownership checks) so deleting `alice@example.com` also prevents re-claiming `alice+new@example.com`.

### 2.3 Testable Acceptance Criteria

| ID | Requirement | Check | Pass Criterion | Evidence |
|---|---|---|---|---|
| `L4-01` | Tombstone table exists | Run `PRAGMA table_info(address_tombstone);` against local and remote D1. | Table exists with `address_normalized` as `PRIMARY KEY` (unique, non-null), `local_part`, `domain`, `reason` CHECK constraint, and `deleted_at`. | Schema query output. |
| `L4-02` | Atomic tombstone on delete/expire | Delete an active address via API (`worker/src/common.ts` `batchDeleteAddressWithData` / `deleteAddressWithData`, `worker/src/admin_api/address_api.ts` `deleteAddress`), trigger `redeem_api/redeem_code.ts` claim-failure rollback, and run expiry cleanup (`worker/src/scheduled.ts`); inspect D1 tables. | Normalized address is inserted into `address_tombstone` (`INSERT OR IGNORE ...`) **in the same `env.DB.batch([...])` transaction** as deletion from `address`. If tombstone insert fails, active row is not silently orphaned. | Before/after SQL row counts & `address_tombstone` row. |
| `L4-03` | Tombstone permanence (no purge) | Inspect all API routes, admin routes, and cron cleanup SQL. | Zero `DELETE FROM address_tombstone` or `DROP TABLE address_tombstone` statements anywhere in worker/cron code. Cleanup jobs never remove tombstones. | Code search output + cron dry-run result. |
| `L4-04` | Unique check spans active + tombstones | Attempt to create/claim: (a) an active address, (b) a deleted address, (c) uppercase variant (`Deleted@`), (d) `+tag` variant (`deleted+1@`). | All four fail with HTTP `409 Conflict` (or clear "address unavailable" error) without leaking who previously owned it. | Request/response status log. |
| `L4-05` | Random generator skips tombstones | Force/simulate collision with an existing row in `address_tombstone` during random address generation. | Generator retries and never returns a tombstoned address; fails cleanly if retry limit is exceeded. | Unit test output. |
| `L4-06` | Concurrency safety | Send 5 simultaneous creation requests for the same unused, non-reserved address. | Exactly **1** succeeds (`200`/`201`); the other **4** fail (`409`). Only 1 row exists in active `address`. | Parallel test output + D1 count. |
| `L4-07` | Phase 7 export readiness | Verify a documented D1 export query retrieves all active `address` rows and all `address_tombstone` rows (without secrets or bodies). | Query returns complete union with status (`active` vs `tombstoned`) for later import into Core (`TODO.md` Phase 7). | Export query + row count check (values redacted if needed). |

---

## 3. Rule 5 — Reserved Names & Operator Routing

Reserved local parts **must** be blocked on every user and random address-creation path, after normalization (Section 2.2: lowercase, trim, strip `+tag`). For added impersonation protection, also check a **folded form** (`base_local_part` with `.`, `-`, and `_` removed) against the core role/product/brand reserved list when checking exact matches (e.g., blocks `p.o.s.t.m.a.s.t.e.r`, `no_reply`, `mail-forge`).

> **False-positive note:** Match against exact normalized `base_local_part` and exact folded form (not loose substring matching), so legitimate random names are not unexpectedly broken.

### 3.1 Complete Normalized Reserved-Name List

#### A. Mandatory Role, System & RFC Names (`AGENTS.md` Rule 5 + standards)
```text
abuse, account, accounts, admin, administrator, alert, alerts, api, app,
assets, auth, auto, automated, billing, bounce, bounces, careers, catchall,
cdn, cert, compliance, console, contact, daemon, dashboard, demo, dev, devops,
dkim, dmarc, dns, do-not-reply, donotreply, example, feedback, finance, ftp,
graphql, health, help, hostmaster, hr, imap, info, internal, invoice, invoices,
it, jobs, legal, localhost, login, logout, mail, mailer-daemon, media, mx,
news, newsletter, noc, no-reply, nobody, noreply, notification, notifications,
ns, ns1, ns2, null, official, operator, ops, owner, password, payments,
phishing, pop, pop3, portal, postmaster, press, privacy, prod, public,
refunds, report, reports, reset, rest, root, safety, sales, security, service,
services, shared, signin, signup, smtp, soc, spam, spf, ssl, staff, staging,
static, status, support, sysadmin, system, team, temp, terms, test, tls,
trash, trust, updates, verification, verify, webhook, webhooks, webmaster,
wildcard, www
```

#### B. Product Names
```text
mailforge, mail-forge, mailforgesupport, mailforgeadmin, cloudflare-temp-email
```

#### C. Well-Known Brands (Anti-Impersonation / Anti-Phishing)
```text
amazon, android, anthropic, apple, aws, azure, binance, bkash, bracbank,
brevo, chatgpt, chrome, claude, cloudflare, coinbase, discord, dutchbangla,
facebook, gemini, github, gitlab, gmail, google, hotmail, icloud, instagram,
linkedin, mastercard, meta, microsoft, nagad, netflix, office, office365,
openai, oracle, outlook, paypal, reddit, resend, revolut, rocket, slack,
snapchat, spotify, stripe, telegram, threads, tiktok, twitter, upay, visa,
whatsapp, wise, x, youtube, zoom
```

### 3.2 Required Operator Routing

- `postmaster@<domain>` → Cloudflare Email Routing **Custom address** rule → owner's verified external recovery email.
- `abuse@<domain>` → Cloudflare Email Routing **Custom address** rule → owner's verified external recovery email.
- Custom-address rules **must** take priority over the catch-all Email Worker route, so compliance/abuse reports continue arriving even if the Lite Worker is down or paused.
- Neither `postmaster@` nor `abuse@` may exist as a claimable address or public inbox inside the Lite app.

### 3.3 Testable Acceptance Criteria

| ID | Requirement | Check | Pass Criterion | Evidence |
|---|---|---|---|---|
| `L5-01` | Core reserved list enforced | Attempt to create every name in Section 3.1A via `worker/src/mails_api/new_address.ts`, `worker/src/utils/address_creation.ts`, `worker/src/admin_api/address_api.ts:createNewAddress` (previously bypassed checks via `enableCheckNameRegex: false`), `worker/src/telegram_api/common.ts`, and `worker/src/redeem_api/redeem_code.ts` using shared `worker/src/utils/reserved_names.ts`. | 100% rejected (`400`/`403`/`409`) with a clear error; zero rows inserted in `address`. Note: upstream `BLACK_LIST` (`worker/src/email/black_list.ts`) filters **senders** only, not recipients, and `address_block_list` was empty substring matching by default. | Automated test summary showing `N/N blocked`. |
| `L5-02` | Product & brand names enforced | Attempt to create `mailforge`, `mail-forge`, `google`, `gmail`, `paypal`, `microsoft`, `cloudflare`, `bkash`, `openai`. | 100% rejected; zero rows inserted. | Automated test output. |
| `L5-03` | Bypass variants blocked | Attempt to create `ADMIN`, ` Admin `, `postmaster+test`, `no_reply`, `mail.forge`, `g.o.o.g.l.e`, non-ASCII lookalike (e.g., Cyrillic `аdmin`), **prefixed** reserved names (`addressPrefix`/`env.PREFIX` concatenated before check in `worker/src/common.ts:newAddress()`), and invalid `ADDRESS_CHECK_REGEX` (must fail **closed**, fixing `worker/src/utils/address_creation.ts:155`). | 100% rejected. | Test output. |
| `L5-04` | Random generation respects reserved list | Unit test random generator with mocked output returning `admin`, `abuse`, `mailforge`. | Generator skips reserved names and retries cleanly. | Unit test output. |
| `L5-05` | `postmaster@` routes to operator | Send real email from external account (e.g., Gmail) to `postmaster@<domain>`. | Arrives in owner's external recovery email; zero rows added to Lite D1. | Delivery confirmation + D1 row check. |
| `L5-06` | `abuse@` routes to operator | Send real email from external account to `abuse@<domain>`. | Arrives in owner's external recovery email; zero rows added to Lite D1. | Delivery confirmation + D1 row check. |

---

## 4. Rule 8 — Reject Unknown Recipients & No Shared/Public Inbox

| ID | Requirement | Check | Pass Criterion | Evidence |
|---|---|---|---|---|
| `L8-01` | Unknown recipient rejected in `email()` | Send email to an unregistered address (e.g., `does-not-exist-9f3k@<domain>`). | `worker/src/email/index.ts` normalizes local-part + domain, rejects unknown recipients **by default** (even when D1 `settings` key `email_rule_settings` / `blockReceiveUnknowAddressEmail` is unset) via `message.setReject("Recipient address does not exist")`, and **fails closed** on lookup exceptions instead of falling through to `storeRawMail()`. Zero rows inserted into `raw_mails` or `address`. | Bounce/rejection message + D1 query showing 0 matching rows. |
| `L8-02` | Tombstoned/deleted recipient rejected | Delete an active address, then send an email to it from Gmail. | Rejected cleanly via `message.setReject(...)`. Zero rows inserted into `raw_mails`. | Bounce/rejection + D1 query output. |
| `L8-03` | Oversized message rejected safely | Send or simulate an email > **1.5 MB** raw size (buffer below D1's verified 2,000,000-byte / 2 MB max row/BLOB limit; keep `ENABLE_RAW_MAIL_CHUNKS` disabled unless explicitly needed, ref. `worker/src/email/storage.ts`). | Worker rejects cleanly via `message.setReject("Message exceeds size limit")` before `storeRawMail()` without throwing an unhandled exception or truncating silently. | Unit/Worker test output. |
| `L8-04` | No shared or public inbox | Browse site root and unauthenticated API endpoints in an incognito window. | All `/api/mails*` require address JWT; `DISABLE_ADMIN_PASSWORD_CHECK` **must remain `false`**. No "public inbox", "random unread mail", "all mail feed", or unauthenticated message-list endpoint exists. | HTTP `401`/`403` outputs + UI check. |
| `L8-05` | Cross-address isolation | With User A's session/JWT, request User B's message ID or address inbox. | Returns `404` or `401`/`403` with zero message data leaked. | Test output. |
| `L8-06` | Active recipient succeeds | Send real email to a valid, active, non-tombstoned Lite address. | Message stored in D1 and readable only by its owner. | Gmail-to-Lite delivery confirmation (body redacted). |

> **Subdomain note (ADR-009):** If a temporary subdomain (`temp.<domain>`) is enabled during Lite, rules `L8-01` through `L8-06` apply identically to that subdomain.

---

## 5. Private Alpha Access Control

Phase 1 Lite is strictly a **private alpha** for the owner and explicitly invited testers.

| ID | Requirement | Check | Pass Criterion | Evidence |
|---|---|---|---|---|
| `PA-01` | Open self-registration disabled | Set `ENABLE_USER_CREATE_EMAIL = "false"` (upstream template defaults to `true`) and configure `DISABLE_ANONYMOUS_USER_CREATE_EMAIL` / `DISABLE_USER_SYSTEM` / `DISABLE_CUSTOM_ADDRESS_NAME` as needed. Load signup/create-address screen and call `/api/new_address` or `/user_api/register` without `PASSWORDS` (`x-custom-auth` header, `worker/src/worker.ts:68–79`, note skipped for `/open_api` and `/telegram/`). | Request fails with `401`/`403`. No address or user row created. | HTTP response + UI check. |
| `PA-02` | Invite code / access password via secret | Inspect `worker/wrangler.toml.template`, git history, and `pnpm exec wrangler secret list`. Note: upstream has no generic invite-code gate on `/api/new_address` or `/user_api/register` — use `PASSWORDS` site gate (and/or `ENABLE_REDEEM_CODE` `address_prefix_once` codes without `send_balance`). | Access/invite secrets exist only via `wrangler secret put` (never in repo or client bundle). Comparison uses constant-time comparison where supported. | `wrangler secret list` + repo grep. |
| `PA-03` | Turnstile enabled & fail-closed | Configure `CF_TURNSTILE_SITE_KEY`, `CF_TURNSTILE_SECRET_KEY`, and `ENABLE_GLOBAL_TURNSTILE_CHECK = "true"`. Call `/api/new_address`, `/user_api/register`, and `/open_api/*_login` with: (a) missing token, (b) bogus token, (c) valid widget token. Note: upstream `checkCfTurnstile()` (`worker/src/utils.ts:360`) previously failed **open** if either key was missing, and did **not** check `/api/address_login` or `/redeem_api/*`. | (a) and (b) are rejected (`400`/`403`) server-side via Cloudflare `siteverify`; missing keys **fail closed**; only (c) succeeds. Secret key stored via `wrangler secret put` only. | Test outputs for all 3 cases. |
| `PA-04` | Admin routes locked down | Verify `DISABLE_ADMIN_PASSWORD_CHECK` is **`false`**. Call every `/admin/*` route without `ADMIN_PASSWORDS` credential and with normal user JWT. | All fail with `401`/`403`. Admin password is strong random value stored via `wrangler secret put`. No default admin password remains. | HTTP status log. |
| `PA-05` | Basic creation rate limit / abuse guard | Check `RATE_LIMITER` binding (commented out upstream by default) / active address limit / per-IP throttle config and revoke test. | Normal tester cannot bulk-create unlimited addresses; revoking an access/redeem code blocks future signups immediately. | Config + test result. |
| `PA-06` | No secrets in frontend bundle | Inspect built static JS/HTML assets (`frontend/dist/`) for secret names/values (`CF_TURNSTILE_SECRET_KEY`, `JWT_SECRET`, `ADMIN_PASSWORDS`, `PASSWORDS`). | Only the public `CF_TURNSTILE_SITE_KEY` appears; zero secrets present. | Grep output on built `dist/`. |

---

## 6. Free-Tier Survival Budget (Workers Free + D1 Free)

Verified limits from [COSTS.md](../COSTS.md) (re-verified 2026-12-27) + official D1 row-size limit:
- **Cloudflare Workers Free:** **100,000 req/day**, **10 ms CPU/invocation**, 128 MB RAM.
- **Cloudflare D1 Free:** **500 MB** max/DB, **5,000,000 rows read/day**, **100,000 rows written/day**, **2,000,000 bytes (2 MB)** max string/BLOB/row size.
- **Escalation rules (`COSTS.md`):** **70%** = alert operator · **85%** = pause new signups automatically · **never** silently drop accepted mail.

### 6.1 Workers Request Budget Math (Polling)

**Why naive polling breaks the free tier (`COSTS.md`):**
- 1 tab polling every **5 s** = `86,400 / 5 = 17,280 req/day`
- **6 open tabs** = `6 × 17,280 = 103,680 req/day` → **103.7% (quota exhausted!)**

**Required Phase 1 Lite polling policy:**
1. **Visible-tab only:** Stop all automatic polling immediately when `document.visibilityState !== "visible"` (`0` background requests).
2. **Exponential backoff on empty polls:** Start at **30 s**, then **60 s → 120 s → 240 s** (cap = 4 min). Add ±10% random jitter to prevent synchronized bursts.
3. **Reset triggers:** Reset back to 30 s (debounced ≥ 5 s since last request) on manual Refresh click, tab returning to `visible`, or when a new message arrives.
4. **Idle auto-pause:** Stop automatic polling after **30 minutes** of no user activity / no new mail; show `"Paused — click Refresh"` button.
5. **No tight retry loop on error:** On `429`/`5xx`/network failure, back off to max interval (`240 s`) instead of hammering the API.

**Exact daily request math (24-hour worst-case, before 30-min idle pause):**

| Scenario | Formula | Requests / day | % of 100k/day |
|---|---|---:|---:|
| Naive 5 s, 1 tab (FORBIDDEN) | `86,400 / 5` | 17,280 | 17.3% |
| Naive 5 s, 6 tabs (FORBIDDEN) | `6 × 17,280` | 103,680 | **103.7%** |
| Constant 30 s, 1 visible tab 24/7 | `86,400 / 30` | 2,880 | 2.9% |
| Constant 30 s, 10 visible tabs 24/7 | `10 × 2,880` | 28,800 | 28.8% |
| Backoff (`30→60→120→240 s`), 1 idle visible tab 24/7 | `4 polls (450 s) + floor(85,950 / 240)` = `4 + 358` + 1 initial load | **363** | 0.36% |
| Backoff, 20 idle visible tabs 24/7 | `20 × 363` | **7,260** | 7.3% |
| Realistic alpha tester (2 active visible hrs/day at 30 s avg + 20 manual refreshes) | `(7,200 / 30) + 20` | **260** | 0.26% |
| 10 alpha testers + 48 canary/test emails + auth/misc | `(10 × 260) + 48 + 352` | **~3,000** | **3.0%** |

> Static frontend assets served via Cloudflare Pages / Workers Static Assets do **not** consume Worker API request invocations. Only API calls and Email Worker executions count against the 100k/day budget. **Target operating zone:** `< 10,000 req/day` (< 10%).

### 6.2 D1 500 MB Storage, Row Quota & Retention Math

Assume **~25% SQLite/D1 overhead** (indexes, metadata rows, page slack). Usable thresholds:
- **70% alert threshold:** `350 MB` (`350,000 KB`)
- **85% signup-pause threshold:** `425 MB` (`425,000 KB`)
- **100% hard ceiling:** `500 MB` (`500,000 KB`)

| Avg raw message size | Effective DB size (+25% overhead) | Messages at 70% (350 MB) | Messages at 85% (425 MB) | Messages at 100% (500 MB) |
|---:|---:|---:|---:|---:|
| 50 KB (typical OTP/text) | 62.5 KB | ~5,600 | ~6,800 | ~8,000 |
| 100 KB (mixed HTML) | 125.0 KB | ~2,800 | ~3,400 | ~4,000 |
| 200 KB (heavy marketing) | 250.0 KB | ~1,400 | ~1,700 | ~2,000 |
| 1.5 MB (Lite hard max/msg) | 1.875 MB | ~186 | ~226 | ~266 |

**Required Lite retention & cleanup policy:**
- **Raw messages (`raw_mails`):** default **7 days** (configurable up to 30 days max only if DB < 50%). At 10 alpha testers × 15 msgs/day × 50 KB = **7.5 MB/day** raw → steady-state 7-day window ≈ **52.5 MB raw (~66 MB with overhead = 13% of 500 MB)**. Even at 30 days ≈ **281 MB (56%)**.
- **Trash / spam:** **7 days** max (`COSTS.md`).
- **Tombstones (`address_tombstone`):** **Permanent (never purged).** Size is tiny: ~150 bytes/row → 100,000 tombstones ≈ **~15 MB** (3% of 500 MB).
- **Per-message size cap in Lite:** **1.5 MB max** (strictly below D1's verified 2 MB max row/BLOB limit).
- **Cleanup cron job:** runs once per hour (or daily minimum) using **batched deletes** (e.g., `LIMIT 500` per query) to stay well within Worker 10 ms CPU and D1 100,000 rows written/day.
- **Indexing:** Composite index on `(address, created_at)` (or equivalent) so inbox queries and cleanup deletes never trigger full table scans that exhaust D1's 5,000,000 rows read/day limit.

**Cleanup cron & upstream config notes (`worker/wrangler.toml.template`, `worker/src/scheduled.ts`):**
- Enable `[triggers] crons = ["0 0 * * *"]` (commented out upstream by default).
- Set `ENABLE_ADDRESS_EXPIRY = "true"` and `CLEANUP_BATCH_SIZE = "500"` (upstream default `3000`, max `5000` — kept smaller to stay comfortably under Worker 10 ms CPU and D1 100k writes/day).
- Upstream `auto_cleanup` tasks (`mails`, `mails_unknow`, `sendbox`, `inactiveAddress`, `addressCreated`, `unboundAddress`, `emptyAddress`, `customSqlCleanupList`) invoke `batchDeleteAddressWithData()` — **all** address cleanups must write `address_tombstone` atomically.
- **Polling upstream baseline fixed:** `frontend/src/store/index.ts` defaulted `autoRefresh` to `false` (`configAutoRefreshInterval = 60`), `components/MailBox.vue` used a 1 s countdown ignoring `document.visibilityState`, and `views/index/SimpleIndex.vue` **always** auto-refreshed every 60 s ignoring `document.visibilityState`. (Only `views/index/useWebPush.ts` listened to `visibilitychange`.)

### 6.3 Testable Acceptance Criteria

| ID | Requirement | Check | Pass Criterion | Evidence |
|---|---|---|---|---|
| `FB-01` | Hidden tab stops polling | Open DevTools Network tab, wait 1 poll, switch to another tab for 5 minutes, switch back. | **0** automatic API requests issued while tab is hidden. | DevTools Network screenshot/export. |
| `FB-02` | Visible tab exponential backoff | Stay on empty inbox with DevTools Network tab open for 10 minutes without clicking. | Intervals increase (`~30 s → ~60 s → ~120 s → ~240 s`, ±10% jitter). No 5 s polling exists. | Timestamped Network log. |
| `FB-03` | Idle pause works | Leave inbox untouched past idle timeout (30 min) or test with shortened test timer. | Polling halts and manual Refresh resumes cleanly. | Test/observation log. |
| `FB-04` | Cleanup cron deletes expired mail, keeps tombstones | Insert backdated test message (> retention window) and a tombstone row; run cleanup handler. | Expired message deleted; active fresh message untouched; `address_tombstone` row untouched. | Before/after SQL counts. |
| `FB-05` | Read/write queries indexed | Run `EXPLAIN QUERY PLAN` on inbox list query, recipient lookup, and cleanup delete. | Uses index (`SEARCH ... USING INDEX`), no full table `SCAN` on `raw_mails` or `address`. | SQL explain output. |
| `FB-06` | Thresholds monitored | Document operator check inside Cloudflare Dashboard (Workers & Pages + D1 metrics). | Owner knows where to check 70% alert (70k req/day, 350 MB D1) and 85% signup-pause trigger (85k req/day, 425 MB D1). | Confirmed in `LITE_DEPLOY.md` Step 9. |

---

## 7. Baseline Safety Cross-Checks (Rules 1, 6, 7)

| ID | Rule | Check | Pass Criterion |
|---|---|---|---|
| `BS-01` | Rule 1 — Zero cost | Check Cloudflare Billing → Subscriptions. | Only Free plans active, **$0.00/mo**, no payment method added. |
| `BS-02` | Rule 6 — Hostile email input | Send benign test HTML containing `<script>alert(1)</script>`, `<img src="https://example.invalid/pixel.png">`, and an `.html` attachment. | Script does **not** execute (sandboxed iframe without `allow-scripts` / sanitized HTML); remote image does **not** auto-load; attachment is download-only (not rendered inline). |
| `BS-03` | Rule 7 — No sensitive logging | Run `wrangler tail` while sending a test OTP email and creating an address with an invite code. | Logs contain **zero** OTP values, passwords, invite codes, Turnstile secrets, session tokens, or email bodies. |

---

## 8. Phase 1 Exit Test Checklist

All items must be **PASS** with recorded evidence before Phase 1 is closed (`TODO.md`):

- [ ] **Real Gmail delivery (`L8-06`):** Real email from Gmail arrives in an active Lite inbox.
- [ ] **Real OTP arrival (`L8-06`, `BS-03`):** Real OTP email from Gmail arrives and code is visible in UI, while **not** appearing in `wrangler tail` logs.
- [ ] **Unknown recipient rejected (`L8-01`):** Email to an unregistered address is rejected (`setReject`); zero rows added to D1.
- [ ] **Oversized message rejected (`L8-03`):** Message > 1.5 MB is rejected cleanly without crashing.
- [ ] **Sending fails (`L2-01`–`L2-05`):** Outbound UI hidden, bindings/keys absent, direct HTTP calls to any send/reply/forward endpoint fail closed.
- [ ] **Recreating deleted address fails (`L4-01`–`L4-06`):** Deleting an address writes a permanent `address_tombstone` row; recreating it (exact, uppercase, or `+tag`) fails with `409`.
- [ ] **Reserved names fail & operator mail works (`L5-01`–`L5-06`):** Creating `admin`, `postmaster`, `abuse`, `mailforge`, and brand names (e.g., `google`) fails; emails to `postmaster@` and `abuse@` arrive in owner's external recovery inbox.
- [ ] **Private alpha gate (`PA-01`–`PA-06`):** Account/address creation fails without valid invite code AND fails without valid Turnstile token; admin routes fail without secret; zero secrets in built frontend bundle.
- [ ] **Polling & retention survival (`FB-01`–`FB-06`):** Hidden tab stops polling; visible tab backs off `30s → 60s → 120s → 240s`; cleanup deletes expired mail while keeping tombstones.
- [ ] **Hostile HTML safe (`BS-02`):** `<script>` blocked, remote image blocked, attachment not rendered inline.
- [ ] **$0 billing confirmed (`BS-01`):** Cloudflare Billing shows `$0.00` and no card on file; Workers/D1 usage well under 70%.
- [ ] **Sign-off note recorded:** Date, commit SHA, tester name, and pass/fail table logged without any secrets or email bodies.
