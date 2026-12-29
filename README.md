# MailForge

MailForge is a **privacy-first, receive-only email platform**: permanent aliases,
temporary inboxes, and an English/Bangla verification-code (OTP) engine, with a
REST API, SDKs, a CLI, webhooks, and a prompt-injection-safe MCP server for
developers and AI agents.

Users **cannot send or forward mail** in v1 — only the system sends
(verification, password reset, alerts). There are no shared/public inboxes, no
bulk account creation, no auto-verification clicking, and no domain rotation:
MailForge is built for protecting your real inbox, not for evading other
services' rules.

> **Status — read this first.** Local engineering for Phases 0–10 is complete
> (see [`PROJECT_STATE.md`](PROJECT_STATE.md)), but MailForge is **not yet
> deployed live**. There is no public instance to sign up for today. Going live
> is blocked on owner infrastructure steps: a domain, a Cloudflare account
> (Email Routing + Turnstile + D1) for Lite, and a server for Core/Pro.
> Test counts quoted in the project docs are local results, not production
> proof; the live PostgreSQL row-level-security run, backup restore drill,
> 7-day mail canary, and Stalwart open-relay test are still pending.

## Three editions

| Edition | What it is | Stack | Needs |
|---|---|---|---|
| **Lite** | Private alpha for the owner + invited testers; hardened fork of [`cloudflare_temp_email`](https://github.com/dreamhunter2333/cloudflare_temp_email) | Cloudflare Workers + Pages + D1 + Email Routing | Domain + Cloudflare Free account; no server |
| **Core** | The production platform: aliases, temp inboxes, OTP engine, API keys, webhooks, admin, dashboard | FastAPI + PostgreSQL (RLS) + Redis + TaskIQ, fed by a thin Cloudflare Email Worker | A small server (designed for a free-tier ARM VM) |
| **Pro Mailbox** | Customer-owned domains with IMAP/JMAP, without duplicating mail bodies in MailForge | Core + unmodified Stalwart 1.x | A host with outbound TCP 25 |

All three are designed to run at **zero cost by default**; see
[`COSTS.md`](COSTS.md) for the verified free-tier limits and card walls.

## Architecture in one picture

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
            FastAPI /api/v1  <---  Static Dashboard, SDK, CLI, FastMCP
```

Full design: [`ARCHITECTURE.md`](ARCHITECTURE.md) and the decision log in
[`ARCHITECTURE_DECISIONS.md`](ARCHITECTURE_DECISIONS.md). The API contract is
[`core/openapi.json`](core/openapi.json) (55 paths).

Key properties:

- **Tenant isolation in depth** — PostgreSQL `FORCE ROW LEVEL SECURITY`,
  non-owner app role, `SET LOCAL` per transaction, plus service-layer checks;
  cross-tenant lookups return 404, never 403.
- **No address reuse** — deleted/expired addresses are tombstoned permanently.
  187 reserved names (`admin`, `postmaster`, `abuse`, brands, …) are blocked.
- **Email is hostile input** — server-side `nh3` sanitization, sandboxed
  iframe rendering, remote images blocked by default, download-only
  attachments, no automatic link following.
- **Encryption at rest** — message bodies and OTP values are AES-256-GCM
  encrypted with a per-user key wrapped by a master key kept outside the
  database and backups. This is encryption-at-rest, honestly disclosed as
  **not** end-to-end encryption (see `docs/LEGAL_PRIVACY.md`).
- **OTP engine** — pure Python, no network, never logs codes; English +
  Bangla keywords and Bangla digits, trap penalties for years/prices/phones.
  On the project's 240-message labeled corpus it measured 100.00% confirmed
  precision (TP=105, FP=0) and 95.45% recall.
- **Developer platform** — scoped `mf_live_` API keys, cursor pagination,
  RFC 9457 `problem+json`, `Idempotency-Key` on creates, Standard Webhooks
  (HMAC-SHA256) with a strict SSRF guard, and an MCP server exposing
  **strictly three** tools (`create_temp_inbox`, `list_messages`,
  `wait_for_code`) that tag all email content as untrusted data.

## Quickstart (local development)

Prerequisites per component are noted inline. Nothing below deploys anything or
costs money; live deployment guides are `docs/LITE_DEPLOY.md` (Lite) and
`docs/DEPLOY.md` (Core) and require the owner's domain/accounts.

### Core API (Python ≥ 3.11, `uv` recommended)

```bash
cd core
uv sync            # creates .venv with FastAPI, SQLAlchemy, TaskIQ, FastMCP
uv run pytest -q   # live PG RLS test runs when MF_TEST_POSTGRES_URL is set
```

Or the full local stack (Postgres 16, Redis 7, API, worker, dashboard, Caddy,
Mailpit) with Docker Compose from the repo root:

```bash
docker compose up --build
```

Copy `.env.example` to `.env` first and fill in your own values — never commit
real secrets.

### Dashboard (Vite + React + TypeScript, `pnpm`)

```bash
cd dashboard
pnpm install
pnpm dev           # local dev server
pnpm test && pnpm typecheck && pnpm build
```

### Lite (Cloudflare fork, `pnpm`)

```bash
cd lite/worker && pnpm install && pnpm lint
cd ../frontend && pnpm install && pnpm test && pnpm typecheck && pnpm build
```

Deploying Lite for real is an owner step-by-step in `docs/LITE_DEPLOY.md`
(domain → Cloudflare → Email Routing → Turnstile → D1 → secrets → exit test).

### Python SDK

```bash
cd sdk/python
pip install -e .            # or: pip install -e ".[dev]" for tests
```

```python
from mailforge_sdk import MailForgeClient

with MailForgeClient("https://your-mailforge.example", "mf_live_...") as client:
    inbox = client.create_temporary_inbox(ttl_seconds=3600)
    print(inbox.address)
    otp = client.wait_for_otp(inbox.id, timeout=60)
    print(otp.code if otp.detected else "no code yet")
```

An async client (`AsyncMailForgeClient`) exposes the same surface, and
`verify_webhook_signature(...)` verifies Standard Webhooks deliveries.
Run tests with `python -m pytest tests -q`.

### TypeScript SDK (zero runtime dependencies; tested on Node 24)

```ts
import { MailForgeClient, verifyWebhookSignature } from "./sdk/typescript/src/index.ts";

const client = new MailForgeClient({
    baseUrl: "https://your-mailforge.example",
    apiKey: "mf_live_...",
});
const inbox = await client.createTemporaryInbox(3600);
const otp = await client.waitForOtp(inbox.id, 60);
```

```bash
cd sdk/typescript
node --test src/index.test.mjs   # tests
npm run typecheck                # needs `npm install` for typescript
```

### CLI

```bash
cd cli && pip install -e .
export MAILFORGE_API_KEY="mf_live_..."
export MAILFORGE_BASE_URL="https://your-mailforge.example"   # default http://127.0.0.1:8000

mailforge inbox create --ttl 1h
mailforge wait-otp <inbox_id> --timeout 60
mailforge messages list --inbox <inbox_id> --limit 10
mailforge alias create --name shop --note Shopping
mailforge --help
```

### MCP server (for AI agents)

```bash
cd mcp && pip install -e .
MAILFORGE_API_KEY="mf_live_..." MAILFORGE_BASE_URL="https://your-mailforge.example" \
  python -m mailforge_mcp.server
```

It exposes exactly three receive-only tools — `create_temp_inbox`,
`list_messages`, `wait_for_code` — and marks every email-derived field as
untrusted data. It cannot send mail, fetch links, or mutate account settings.

### Browser extension

```bash
cd extension
pnpm install
pnpm test && pnpm typecheck && pnpm build
```

Minimal permissions only (`storage`, `activeTab`, `clipboardWrite`); it creates
aliases/temp inboxes and copies the address — it never auto-fills signup forms
or clicks verification links.

## Security rules (summary)

The binding rules live in [`AGENTS.md`](AGENTS.md). In short: zero cost by
default (no paid service without explicit owner approval); receive-first;
tenant isolation proven by tests; no address reuse; reserved names blocked;
email treated as hostile input; OTPs, passwords, API keys, session IDs, and
message bodies are never logged; unknown recipients are rejected; no abuse
features (bulk account creation, auto-verification clicking, domain rotation
to evade blocklists); destructive actions, production deploys, and public DNS
changes require asking the owner first.

## Repository map

```text
mailforge/
  README.md                     # this file
  AGENTS.md                     # binding rules, key commands, folder map
  PROJECT_STATE.md              # phase status, metrics, owner blockers
  TODO.md                       # ordered phase/task checklist
  ARCHITECTURE.md               # system design across Lite, Core, Pro
  ARCHITECTURE_DECISIONS.md     # ADRs 001-010
  COSTS.md                      # verified free-tier limits and card walls
  THIRD_PARTY_COMPONENTS.md     # shortlist verification and licenses
  RISKS.md                      # risk register
  .env.example                  # all runtime/deploy env vars (no secrets)
  docker-compose.yml            # local Core stack (dev)
  lite/                         # Phase 1 hardened cloudflare_temp_email fork (MIT)
  edge-worker/                  # thin HMAC Email Worker + D1 buffer fallback
  core/                         # FastAPI + SQLAlchemy + Alembic RLS + OTP/policy/webhooks
  dashboard/                    # static React/Vite/Tailwind SPA
  extension/                    # MV3 minimal-permission alias/temp-inbox creator
  sdk/                          # Python & TypeScript SDKs + Standard Webhooks verifier
  cli/                          # mailforge CLI
  mcp/                          # FastMCP server (3 safe tools only)
  ops/                          # Caddyfile, backup/restore, logrotate, uptime monitors
  loadtest/                     # Locust load-test profile
  docs/                         # deploy, runbook, legal, retention, phase specs
```

## License

The `lite/` directory is a hardened fork of
[`dreamhunter2333/cloudflare_temp_email`](https://github.com/dreamhunter2333/cloudflare_temp_email),
used under its **MIT License** — the upstream copyright notice is preserved in
[`lite/LICENSE`](lite/LICENSE) and must stay with any redistribution of that
fork. The Python SDK, CLI, and MCP packages declare MIT in their
`pyproject.toml` metadata. No root `LICENSE` file has been added yet, so treat
the rest of the repository as all-rights-reserved until the owner chooses and
adds one.
