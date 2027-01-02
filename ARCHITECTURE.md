# MailForge — Architecture (`ARCHITECTURE.md`)

**Style:** Modular monolith (no microservices).
**Priority order:** (1) user data safety, (2) no lost mail, (3) zero running cost, (4) simplicity, (5) features.

## 1. Three editions

| Edition | Phases | Stack | Purpose |
|---|---|---|---|
| **Lite** | Phase 1 | Fork of `cloudflare_temp_email` on Cloudflare Workers + Pages + D1 + Email Routing | Private alpha (owner + invited testers), \$0, no server required |
| **Core** | Phases 2–9 | FastAPI + PostgreSQL + Redis + TaskIQ + static dashboard, fed by thin Cloudflare Email Worker | Production MailForge with RLS, tombstones, OTP engine, API keys, webhooks, admin |
| **Pro Mailbox** | Phase 10 | Core + unmodified Stalwart 1.x (ARM64) | Customer-owned domains and IMAP/JMAP without duplicating mail bodies in MailForge |

## 2. High-level data flow (Core)

```text
Internet sender
      |
      v
Cloudflare MX (Email Routing)            Phase 10: customer domains -> Stalwart 1.x
      |                                                                      |
      v                                                                      v
Core Email Worker -- HMAC HTTPS --> POST /internal/v1/ingest <-- Stalwart JMAP adapter
      |  (timeout / 401 / 5xx)              |
      +--> pending buffer (D1 or R2)        |  commit DB tx FIRST, then return 202
           (1-min sweeper retries)          v
                           TaskIQ: parse -> nh3 sanitize -> OTP -> rules
                                            |
                  +-------------------------+-------------------------+
                  v                         v                         v
        PostgreSQL (RLS + DEK)       outbox -> webhooks         SSE / Web Push
                  |
                  v
            FastAPI /api/v1  <---  Static Dashboard (Pages), SDK, CLI, FastMCP
```

- **Ingress:** Cloudflare Tunnel (`cloudflared`) if owner approves Zero Trust card setup; otherwise Caddy with host firewall restricted strictly to Cloudflare IP ranges. No open web ports on the VM.
- **No MIME parsing in Core-mode Worker:** Keeps execution well inside the 10 ms free Workers CPU limit.
- **Object storage:** R2 (if activated) is strictly object storage (buffer, attachments, backups) — never SMTP/IMAP.

## 3. Ingest contract (source-agnostic)

```text
POST /internal/v1/ingest
Content-Type:   message/rfc822
X-MF-Recipient: envelope recipient
X-MF-Sender:    envelope sender
X-MF-Timestamp: unix seconds
X-MF-Signature: v1=HMAC-SHA256(key, timestamp\nrecipient\nsender\nsha256(body))
```

| Status | Meaning | Worker behavior |
|---|---|---|
| `202` | Stored (committed) | Done |
| `200` | Duplicate (`recipient` + body SHA-256) | Done |
| `401` | Invalid or stale signature (> 300 s) | Buffer + alert operator |
| `404` | Unknown, disabled, reserved, or expired address | Reject SMTP clearly |
| `413` | Over size cap | Reject SMTP clearly |
| `429` | Per-address rate limit | Reject SMTP clearly |
| `507` | Over user quota | Reject SMTP clearly |
| Timeout / `5xx` | Core unreachable / error | Write to pending buffer (D1/R2); sweeper retries every 1 min |

## 4. Core data model & tenant isolation

Entities: `User`, `UserProfile`, `Mailbox`, `EmailAlias` (`permanent` | `temporary`, `expires_at`), `AddressTombstone`, `Domain`, `DomainVerification`, `EmailMessageMetadata`, `MessageContent` (AES-256-GCM encrypted), `AttachmentMetadata`, `OtpDetection`, `SenderRule`, `InboundReceipt`, `ApiKey`, `Webhook`, `WebhookDelivery`, `OutboxEvent`, `Subscription`, `UsageRecord`, `InviteCode`, `AbuseReport`, `AuditLog`, `UserSession`, `MfaCredential`, `MfaRecoveryCode`, `PushSubscription` (26 entities).

- **Keys:** UUIDv7 primary keys, `created_at` / `updated_at`, foreign keys, indexes matching every list query.
- **Unique normalized address:** enforced globally across `EmailAlias` and `AddressTombstone` so deleted/expired addresses can never be reissued.
- **Defense-in-depth isolation:**
  1. PostgreSQL `FORCE ROW LEVEL SECURITY` on every tenant table.
  2. Application connects as a **non-owner** DB role.
  3. Each transaction executes `SET LOCAL app.user_id = ...` so pooled connections cannot leak tenant context.
  4. Explicit service-layer ownership checks; cross-tenant ID lookups return **404** (never 403).
- **Concurrency:** Atomic 100-alias limit and storage quota checks inside DB transactions.

## 5. Security boundaries

- **Auth:** Server-side Redis/DB sessions via HttpOnly, Secure, SameSite cookies + CSRF protection. No JWT refresh tokens and no `/auth/refresh`. Session ID rotates on login and privilege change.
- **Passwords & recovery:** Argon2id hashing. External recovery email only (never a MailForge address). Uniform responses on auth/reset endpoints.
- **API keys:** Prefixed `mf_live_`, shown once, stored hashed, scoped, expiring, revocable, `last_used_at` tracked.
- **Encryption at rest:** Message bodies and OTP values encrypted with a per-user AES-256-GCM Data Encryption Key (DEK), wrapped by a master KEK stored outside the DB and backups. Disclosed honestly in Privacy Policy as encryption-at-rest (not E2E).
- **Email rendering:** `nh3` server-side allow-list + `DOMPurify` client-side defense-in-depth + sandboxed `<iframe>` (no `allow-scripts`) + strict CSP. Remote images blocked by default; tracking params stripped from displayed links.
- **Attachments:** Download-only, `application/octet-stream`, separate origin.
- **AI / MCP safety:** Message content explicitly tagged as untrusted data; MCP tools restricted to `create_temp_inbox`, `list_messages`, `wait_for_code` (no send, no link fetch, no account mutations).
- **Secret hygiene:** `/.well-known/security.txt`, env/secret-file loading, rotation script, CI `gitleaks`.

## 6. Pure-Python OTP engine

No network access, no OTP logging:
1. Extract `text/plain` + visible text of sanitized HTML (ignore hidden nodes).
2. Unicode NFKC + map Bangla digits (`০-৯`) and other scripts to ASCII `0-9`.
3. Match candidates (4–10 digits, grouped `123 456` / `G-123456`, alphanumeric containing a digit).
4. Score English & Bangla context keywords, subject presence, emphasis/isolation, sender history.
5. Penalize traps (years, prices `৳`/`$`/`Tk`, phones, order/tracking numbers, postal codes).
6. Thresholds: `>= 0.85` confirmed, `0.50–0.85` possible, `< 0.50` none.
7. Gate: >= 200 synthetic labeled messages (incl. traps), **>= 98% precision** for confirmed.

## 7. Developer platform

- **REST `/api/v1`:** Auth, Aliases, Messages, Temporary Inboxes (incl. `wait?for=otp`), Webhooks, API Keys, Domains (Phase 10), Usage, SSE `/events`, Account Export/Delete.
- **Conventions:** OpenAPI, cursor pagination, RFC 9457 `problem+json`, rate-limit headers, `Idempotency-Key` on creates.
- **Webhooks:** Standard Webhooks HMAC-SHA256 + transactional outbox + TaskIQ retries (30 s, 2 m, 10 m, 1 h, 6 h, 24 h) + dead-letter + secret rotation overlap. Strict SSRF guard: HTTPS:443 only, DNS resolve & reject private/loopback/link-local/CGNAT/reserved IPv4 & IPv6, connect to verified IP, no redirects, 5 s timeout, capped response.
- **Clients:** Hand-written TS & Python SDKs (kept aligned with `core/openapi.json` and the Core serializers), CLI (`mailforge`), FastMCP server.

## 8. Operations & Phase 10 notes

- **Server:** Disposable Oracle A1 VM (2 OCPU / 12 GB / 200 GB), Docker Compose with memory limits (start: 2 API workers, 1 TaskIQ worker), SSH keys only, JSON redacted logs with rotation.
- **Backups & canary:** Nightly `restic` encrypted off-server + monthly clean-machine restore drill; 30-min real mail canary (48/day via Brevo) + external Uptime Kuma.
- **Pro Mailbox (Phase 10):** Stalwart 1.x latest patch via JMAP (`/jmap`) or `stalwart-cli`; MailForge creates 1 Stalwart account per customer with aliases (never relies on Enterprise multi-tenancy or internal DB tables).
