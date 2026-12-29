# MailForge — Agent Instructions (`AGENTS.md`)

Read `AGENTS.md`, `PROJECT_STATE.md`, `TODO.md`, and `ARCHITECTURE_DECISIONS.md` at the start of every session.

## Non-negotiable rules

1. **Zero cost by default.** Never add a paid service, payment method, plan upgrade, or usage billing without explicit owner approval.
2. **Receive-first.** Users cannot send or forward mail in v1. Only the system sends (verification, password reset, alerts).
3. **Tenant isolation** enforced in both application code and PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY`, non-owner app role, `SET LOCAL` per transaction), proven by automated tests.
4. **No address reuse.** Deleted and expired addresses stay tombstoned permanently.
5. **Reserved names** blocked (187 exact names synced across `lite/` and `core/`): `admin`, `administrator`, `webmaster`, `hostmaster`, `postmaster`, `abuse`, `security`, `root`, `support`, `noreply`, `mailer-daemon`, `billing`, `info`, `contact`, `mail`, `www`, `api`, product name, well-known brands. Route `postmaster@` and `abuse@` to the operator.
6. **Email is hostile input.** No script execution, no automatic link following, no remote content loading, no inline attachment rendering.
7. **Never log** OTPs, passwords, API keys, session IDs, or message bodies.
8. **Reject unknown recipients.** No shared or public inboxes.
9. **Verify before using.** Read current official docs/source for every dependency, API, and limit. Do not write integration code from memory.
10. **Show evidence.** Never claim something works without the command and its output.
11. **Ask first** before destructive actions, production deploys, public DNS changes, or anything in rule 1.
12. **No silent architecture changes.** Record every change in `ARCHITECTURE_DECISIONS.md`.
13. **No abuse features.** No bulk account creation, auto-verification clicking, or domain rotation to evade blocklists. Keep MailForge completely separate from unrelated tools in the parent folder.

## Key commands

- **Core (Python 3.13/3.14 via `uv`):**
  - `cd mailforge/core; .\.venv\Scripts\ruff.exe check src tests alembic`
  - `cd mailforge/core; .\.venv\Scripts\pytest.exe -v` *(live PG RLS runs when `MF_TEST_POSTGRES_URL` is set)*
- **Edge Worker (Cloudflare Core ingest buffer):**
  - `cd mailforge/edge-worker; node --test src/worker.test.mjs`
- **Lite (hardened `cloudflare_temp_email` fork, `pnpm@10.10.0`):**
  - `cd mailforge/lite/worker; pnpm lint; node --test src/email/junk_mail_policy.test.mjs src/utils/address_policy.test.mjs`
  - `cd mailforge/lite/frontend; pnpm test; pnpm typecheck; pnpm build`
- **Dashboard SPA (Vite + React + TS):**
  - `cd mailforge/dashboard; pnpm test; pnpm typecheck; pnpm build`
- **DevX & Extension (SDKs, CLI, FastMCP, MV3 Extension):**
  - `cd mailforge/sdk/typescript; node --test src/index.test.mjs`
  - `cd mailforge/extension; pnpm test; pnpm typecheck; pnpm build`
  - `mailforge/core/.venv/Scripts/pytest.exe mailforge/sdk/python/tests mailforge/cli/tests mailforge/mcp/tests -v`

## Folder map

```text
mailforge/
  AGENTS.md                     # Rules, key commands, folder map
  PROJECT_STATE.md              # Current phase status, metrics, blockers
  TODO.md                       # Ordered phase/task checklist
  ARCHITECTURE.md               # System design across Lite, Core, Pro Mailbox
  ARCHITECTURE_DECISIONS.md     # Short ADRs (ADR-001 through ADR-010)
  COSTS.md                      # Verified free-tier limits, quotas, card walls
  THIRD_PARTY_COMPONENTS.md     # Shortlist verification & licenses
  RISKS.md                      # Risk register and mitigations
  .env.example                  # All runtime/deploy env vars (no secrets)
  docker-compose.yml            # Postgres 16, Redis 7, API, Worker, Dashboard, Caddy, Mailpit (dev)
  .github/workflows/ci.yml      # Full CI incl. live PG 16 RLS, gitleaks CLI, trivy
  lite/                         # Phase 1 hardened cloudflare_temp_email fork (MIT)
  edge-worker/                  # Phase 3 thin HMAC Email Worker + D1 buffer fallback
  core/                         # FastAPI + SQLAlchemy (26 entities) + Alembic RLS (0001+0002) + ingest/otp/policy/advanced/mfa/domains/notifications/webhooks/api_v1
  dashboard/                    # Phase 5 static React/Vite/Tailwind SPA (13 pages, EN/BN, dark/light, sw.js)
  extension/                    # Phase 9 MV3 minimal-permission alias/temp-inbox creator
  sdk/                          # Phase 6 Python & TypeScript SDKs + Standard Webhooks verifier
  cli/                          # Phase 6 mailforge CLI
  mcp/                          # Phase 6 FastMCP server (3 safe read/temp-inbox tools)
  ops/                          # Caddyfile, backup.sh, restore.sh, logrotate.conf, Uptime Kuma monitors
  loadtest/locustfile.py        # Locust load test profile
  docs/                         # LITE_HARDENING_SPEC, LITE_DEPLOY, DEPLOY, RUNBOOK, LEGAL_*, RETENTION_POLICY, PHASE9_ADDONS, PHASE10_PRO_MAILBOX, SUPABASE_SETUP
```

## Working style

- One phase per session; end a phase only when its exit test passes.
- Small steps: one task, its test, one commit.
- Never paste or commit secrets. Keep `.env` files untracked.
- When the owner must perform a manual step, give numbered click-by-click instructions.
