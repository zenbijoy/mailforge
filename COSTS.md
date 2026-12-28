# MailForge — Verified Costs & Free-Tier Limits (`COSTS.md`)

**Verified on:** 2026-12-27
**Current approved monthly spend:** **$0.00 / month** (Rule 1: zero cost by default; no payment method added without explicit owner yes).

## 1. Free-tier matrix (re-verified)

| Need | Service | Verified free limit | Card required? | Notes & verification source |
|---|---|---|---|---|
| Inbound mail | Cloudflare Email Routing + Email Workers | Unmetered inbound routing; **25 MiB** max message (incl. attachments); requires Cloudflare nameservers | **No** | [Cloudflare Email Service limits](https://developers.cloudflare.com/email-service/platform/limits/) |
| Edge compute | Cloudflare Workers Free | **100,000 req/day**, **10 ms CPU/invocation**, 128 MB RAM, 50 subrequests/req, 64 MiB compressed script | **No** | [Cloudflare Workers limits](https://developers.cloudflare.com/workers/platform/limits/) |
| Lite DB & no-card buffer | Cloudflare D1 (Free) | **500 MB** max per DB, **5 GB** total (up to 10 DBs), **5M rows read/day**, **100k rows written/day**, 1,000 read subrequests/invocation | **No** | [Cloudflare D1 limits](https://developers.cloudflare.com/d1/platform/limits/) — hard-fails past daily quota |
| Object buffer, attachments, backups | Cloudflare R2 | **10 GB-month** Standard storage, **1M** Class A ops/mo, **10M** Class B ops/mo, **\$0 egress** | **Yes** (pay-as-you-go billing profile required) | [Cloudflare R2 pricing](https://developers.cloudflare.com/r2/pricing/) — fallback without card: D1 buffer (ADR-004) |
| Zero-trust ingress | Cloudflare Tunnel (Zero Trust Free) | Free up to 50 users, unlimited tunnels | **Yes** (Zero Trust onboarding asks for a payment method) | Fallback without card: Caddy + firewall restricted to Cloudflare IP ranges (ADR-005) |
| Core server | Oracle Always Free Ampere A1 | **2 OCPU / 12 GB RAM** (1,500 OCPU hrs + 9,000 GB hrs/mo), **200 GB** Block Storage (min 47 GB boot vol); **idle reclaim** if CPU, network, AND memory < 20% (95th pct) for 7 days; outbound TCP 25 blocked | **Yes** (verification at signup; home region locked) | [Oracle Free Tier resources](https://docs.oracle.com/iaas/Content/FreeTier/resourceref.htm) |
| System email (primary) | Brevo Free | **300 emails/day** (~9,000/mo effective ceiling) | **No** | Good headroom for 48/day canary + signups/resets |
| System email (alt 1) | Resend Free | **100 emails/day**, **3,000 emails/mo** (UTC day) | **No** | 48/day canary leaves 52/day for user auth mail |
| System email (alt 2) | SMTP2GO Free | **200 emails/day**, **1,000 emails/mo** | **No** | Canary alone (48 × 30 = 1,440/mo) exceeds 1,000/mo — do **not** use with 30-min canary |
| System email (alt 3) | Oracle Email Delivery | Baseline varies by tenancy (intro caps like 200/day; commonly ~3,000/mo eligible depending on account type) | Yes (part of OCI) | Verify exact quota inside OCI console if used |
| Cloudflare Email Sending (free) | Cloudflare Email Service | **Verified destination addresses only** (`E_RECIPIENT_PLAN_RESTRICTED` HTTP 403 for arbitrary recipients) | No (verified-only) | Cannot be used for new-user signup verification |
| Domain | GitHub Student Developer Pack | 1 year free `.me` (Namecheap + 1 yr SSL), `.tech`, or Name.com TLD selection (25+ TLDs) | **Varies** (Name.com requires card on file for verification; renewal is paid) | Turn off auto-renew; check TLD acceptance & year-2 renewal price |
| Static dashboard | Cloudflare Pages / Workers Static Assets | Static asset hosting | **No** | Avoid SSR/Node runtime charges |
| CI/CD | GitHub Actions | Free for public repos | **No** | Keep repo public (zero secrets committed) or monitor private minutes |

> **Important R2 pricing note:** Search results on 2026-12-27 noted Standard overage pricing moving to **\$0.0185/GB-month** (legacy \$0.015/GB-month). Staying inside the 10 GB-month free allowance keeps R2 at \$0, *if* a card is approved. Until approved, MailForge uses the D1 buffer fallback.

## 2. What runs out first (bottlenecks)

1. **Lite API polling (Workers 100k req/day):** 1 tab polling every 5 s = 17,280 req/day → 6 open tabs blow the entire daily quota.
   - *Mitigation:* visible-tab-only polling with exponential backoff (e.g. 30 s → 60 s → 120 s) and manual refresh; move to SSE in Core.
2. **Lite D1 storage (500 MB/DB):** holds ~10,000 messages at 50 KB avg (fewer with attachments).
   - *Mitigation:* short Lite retention, size cap, purge job, move to Core PostgreSQL before hitting 70%.
3. **System email daily cap:** 48 canary emails/day consumes 48% of Resend's 100/day or 16% of Brevo's 300/day.
   - *Mitigation:* prefer Brevo (300/day, no card) over Resend; avoid SMTP2GO for canary; use invite codes to throttle signups.
4. **Cloudflare Worker CPU (10 ms free):** MIME parsing can spike CPU on large messages.
   - *Mitigation:* Core-mode Worker performs zero MIME parsing — size check + HMAC sign + forward/buffer only.

## 3. Default quotas & alert thresholds (all configurable)

| Resource | Default limit |
|---|---|
| Aliases per user | 100 |
| Live temporary inboxes per user | 3 |
| Stored mail per user | 50 MB |
| Max message size | 10 MB (smaller in D1-only buffer mode to respect D1 row limits) |
| Alias mail retention | 90 days |
| Temporary inbox retention | 24 hours default (max 7 days) |
| Trash & spam retention | 7 days |
| Stored OTP value retention | 24 hours |
| Webhook delivery logs | 7 days |
| Audit logs | 90 days |

**Escalation rules:**
- **70% of any free limit:** alert operator.
- **85% of any free limit:** pause new signups automatically.
- **Never** drop accepted mail silently.

## 4. Where zero cost ends (future decisions requiring owner approval)

- **Year 2 domain renewal:** typically \$10–\$40/yr depending on TLD (or migrate to a cheaper/free domain before expiry).
- **Cloudflare Workers Paid:** starts at **\$5/mo** (lifts D1/Worker/CPU ceilings if free tier is consistently exhausted).
- **Extra storage / paid backups:** only if 200 GB Oracle block + 10 GB R2 fill up.
