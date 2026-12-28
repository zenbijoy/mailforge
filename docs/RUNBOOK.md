# MailForge — Operations Runbook (`RUNBOOK.md`)

**Priority order:** (1) user data safety, (2) no lost mail, (3) zero running cost, (4) simplicity, (5) features.  
**Rule 7 reminder:** Never paste OTPs, passwords, API keys, session IDs, or email bodies into tickets, logs, or chat.

---

## 1. Escalation Thresholds (`COSTS.md`)

| Threshold | Action |
|---|---|
| **70%** of any free limit (Workers req, D1 size, Brevo daily cap, VM disk) | Alert operator; inspect cause and prepare mitigation. |
| **85%** of any free limit | **Pause new signups automatically** via Admin kill switch (`signups_enabled=false`). |
| Any mail outage | Buffer at Edge Worker; **never** silently drop accepted mail. |

---

## 2. Core Outage & Pending Buffer Recovery

1. Confirm outage via external Uptime Kuma (`/healthz` / `/readyz`) and Edge Worker `/health` (check `pending` count — **no** mail bodies are exposed).
2. Edge Worker automatically buffers `message/rfc822` in D1 `pending_inbound` on timeout/`5xx` and retries every 1 minute with exponential backoff.
3. Inspect Core VM (`docker compose ps`, `docker compose logs --tail=100 api worker postgres redis`).
4. Fix and restart affected services (`docker compose up -d <service>`).
5. Confirm Edge Worker sweeper drains `pending_inbound` back to `0`.
6. If any rows hit `dead_letter`, inspect **metadata only** (status, attempt count, `error_code`), resolve root cause, and reset `status='pending', attempts=0` to replay safely (Core deduplicates by `recipient_normalized + body_sha256`).

---

## 3. Edge Worker `401` HMAC Secret Rotation

Trigger: Uptime Kuma alerts `hmacAlert: true` on Edge Worker `/health` OR scheduled secret rotation.

1. Generate a new 48-byte URL-safe secret locally:
   ```bash
   python3 -c "import secrets; print(secrets.token_urlsafe(48))"
   ```
2. Update Core `.env` `MF_INGEST_HMAC_SECRET` and restart `api` (`docker compose up -d api`).
   - *Brief `401` window is safe:* Edge Worker buffers `401` messages in D1 (`auth_error`) with an alert flag instead of dropping them.
3. Immediately update Edge Worker secret via interactive prompt (never in chat):
   ```bash
   cd mailforge/edge-worker
   pnpm exec wrangler secret put INGEST_HMAC_SECRET
   ```
4. Reset `worker_alerts` HMAC flag and verify `hmacAlert: false` on `/health`.
5. Replay buffered `auth_error` rows once `/internal/v1/ingest` returns `202`/`200`.

---

## 4. Oracle Always Free Idle Reclamation Recovery (Risk `R-03`)

Oracle reclaims A1 instances if CPU, network, AND memory all stay < 20% (95th pct) for 7 days. **Never run fake load.**
1. Incoming mail remains buffered in Cloudflare Edge Worker D1 `pending_inbound`.
2. Follow [DEPLOY.md §5](./DEPLOY.md#5-disposable-rebuild-checklist) to spin up a replacement VM (or temporarily fall back to local/alternate Docker host).
3. Restore latest nightly `restic` snapshot via `ops/restore.sh`.
4. Switch DNS A/AAAA record to the new VM IP; confirm buffer drains cleanly.

---

## 5. Monthly Clean-Machine Restore Drill (Risk `R-10`)

Perform once per month on a temporary database or clean machine:
1. Run:
   ```bash
   RESTIC_REPOSITORY=... RESTIC_PASSWORD=... RESTORE_TARGET_DB=mailforge_drill ./ops/restore.sh latest
   ```
2. Verify all 23 tables exist and `rowsecurity = true` on all 19 tenant tables.
3. Verify offline `MF_MASTER_KEK_BASE64` successfully decrypts a test message record.
4. Drop temporary drill DB (`DROP DATABASE mailforge_drill;`) after recording date + pass result (no sensitive data in log).

---

## 6. Abuse & Takedown Workflow (Target: <= 24 h)

Reports arrive via `abuse@<domain>` (routed straight to operator external email), `postmaster@<domain>`, `/.well-known/security.txt`, or Admin Abuse Reports queue.
1. Triage report within **24 hours** (record `abuse_report_id` and timestamp in audit log).
2. **Do NOT read user email bodies by default.** Act on metadata, reporter evidence, and sender/domain telemetry unless legal/safety necessity requires documented break-glass review.
3. Actions as warranted:
   - Suspend offending user (`POST /api/v1/admin/users/{id}/suspend`).
   - Toggle kill switch (signups, temp inbox creation, or inbound per domain).
   - Ban/tombstone abusive address permanently (`address_tombstone.reason = 'banned'`).
4. Respond to reporter and record resolution metadata in `AuditLog`.

---

## 7. Lite → Core Cutover (Phase 7)

**Rule 4 guarantee:** Every single Lite address (active **and** tombstoned) must be imported into Core so zero deleted addresses are ever reused.

1. Pause new signups on Lite (`ENABLE_USER_CREATE_EMAIL = "false"`).
2. Export both tables from Lite D1 (metadata only — no secrets):
   ```bash
   pnpm exec wrangler d1 execute mailforge-lite --remote --json \
     --command="SELECT name, created_at FROM address ORDER BY name;" > lite_active.json
   pnpm exec wrangler d1 execute mailforge-lite --remote --json \
     --command="SELECT address_normalized, local_part, domain, reason, deleted_at FROM address_tombstone ORDER BY address_normalized;" > lite_tombstones.json
   ```
3. Import into Core PostgreSQL:
   - Every `lite_tombstones.json` row → `address_tombstone` (`ON CONFLICT DO NOTHING`).
   - Every `lite_active.json` row → either mapped to its verified owner account as `email_aliases` OR inserted into `address_tombstone` (`reason = 'reserved_migration'`) if unclaimed.
4. Verify count parity:
   `count(lite_active) + count(lite_tombstones) == count(imported_owned) + count(imported_tombstones)`.
5. Keep Core running parallel with a test subdomain until **7 days of 30-min canary success** passes.
6. Switch Email Routing catch-all from Lite Worker to Core Edge Worker (keep `postmaster@`/`abuse@` custom rules active).
7. Verify real test mail + OTP arrives in Core and drains `pending_inbound` to `0`.
8. Archive Lite export offline; remove temporary export files from workstation.
