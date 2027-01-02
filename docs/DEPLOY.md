# MailForge Core — Production Deployment Guide (`DEPLOY.md`)

**Target host:** Oracle Cloud Always Free Ampere A1 (**2 OCPU / 12 GB RAM / 200 GB Block**, ARM64)  
**Cost target:** **$0.00 / month** (see [COSTS.md](../COSTS.md))  
**Ingress default:** Caddy HTTPS + host firewall restricted to Cloudflare IP ranges (ADR-005). Swap to Cloudflare Tunnel only if Zero Trust payment-method setup is explicitly approved.

> [!CAUTION]
> **Store keys offline BEFORE deploying (Risk `R-10`).**  
> Keep `MF_MASTER_KEK_BASE64` and `RESTIC_PASSWORD` offline in **two** separate safe locations outside the server, database, and backups. Never paste secrets in chat or commit `.env`.

---

## 1. Provision a Disposable Oracle A1 VM

1. Choose **Ubuntu 24.04 LTS (ARM64 / aarch64)**.
2. Shape: `VM.Standard.A1.Flex` — **2 OCPU / 12 GB RAM**, boot volume **50–100 GB** (min 47 GB; total Always Free allowance 200 GB).
3. Auth: **SSH public key only** (disable password SSH login in `/etc/ssh/sshd_config`).
4. **Network / Firewall rules (both OCI Security List AND host `ufw`):**
   - Allow `TCP 22` from **your admin IP only** (recommended).
   - Allow `TCP 80` and `TCP 443` **strictly from published Cloudflare IPv4/IPv6 ranges** (`https://www.cloudflare.com/ips-v4` and `https://www.cloudflare.com/ips-v6`).
   - Do **NOT** open `5432` (Postgres), `6379` (Redis), or `8000` (API).
5. Install Docker Engine + Compose plugin + `restic` + `logrotate`.

> **Optional Tunnel path (requires card on Cloudflare Zero Trust Free):** Run `cloudflared tunnel` pointing to `http://caddy:80` and close public `TCP 80/443` completely.

---

## 2. Configure DNS, Edge Worker & System Email

1. **Cloudflare DNS (proxied orange-cloud):**
   - `app.<domain>` → A/AAAA record to Oracle A1 public IP (SSL/TLS mode: **Full (strict)**).
   - `files.<domain>` → separate download-only attachment origin (Rule 6).
2. **Cloudflare Edge Worker (`mailforge/edge-worker/`):**
   - Create D1 buffer DB (`pending_inbound` + `worker_alerts`) using `edge-worker/db/buffer_schema.sql` (ADR-004 — zero card required; optional R2 only if approved).
   - Set `INGEST_HMAC_SECRET` via `wrangler secret put` (must match `MF_INGEST_HMAC_SECRET` in Core `.env`).
   - Set `CORE_INGEST_URL` to `https://app.<domain>` and deploy with 1-min cron (`* * * * *`).
   - Route Email Routing catch-all to the Edge Worker; keep `postmaster@` and `abuse@` custom-address rules forwarding directly to the operator's external email (Rule 5).
3. **System Email (ADR-006):**
   - Create a free **Brevo** account (300 emails/day, no card) for auth verification, password resets, security alerts, and the 30-min canary (48/day = 16% of cap).
   - Configure **Resend** (100/day, 3,000/mo, no card) as backup. Do **not** use SMTP2GO with the 30-min canary (48×30 = 1,440/mo > 1,000/mo cap).

---

## 3. Deploy MailForge Core with Docker Compose

```bash
git clone <your-mailforge-repo> /opt/mailforge
cd /opt/mailforge
cp .env.example .env
chmod 600 .env
# Edit .env with generated secrets (do NOT commit!)
```

1. Start database and cache first:
   ```bash
   docker compose up -d postgres redis
   ```
2. Run Alembic migrations as the owner role (creates all 29 tables + `mailforge_login`/`mailforge_app`/`mailforge_system` roles + `FORCE ROW LEVEL SECURITY` on all tenant tables, ADR-012):
   ```bash
   docker compose run --rm -e MF_DATABASE_URL="$MF_MIGRATION_DATABASE_URL" api \
     alembic -c alembic.ini upgrade head
   ```
3. Set the password for the runtime login role `mailforge_login` (verify `NOBYPASSRLS`, `NOINHERIT`) and point `MF_DATABASE_URL` at it:
   ```bash
   docker compose exec postgres psql -U "$POSTGRES_ADMIN_USER" -d "${POSTGRES_DB:-mailforge}" -c \
     "ALTER ROLE mailforge_login LOGIN PASSWORD '<MAILFORGE_LOGIN_DB_PASSWORD>';"
   ```
4. Build and start the full stack:
   ```bash
   docker compose up -d --build api worker dashboard caddy
   ```
5. Verify health checks:
   ```bash
   curl -fsS https://app.<domain>/healthz
   curl -fsS https://app.<domain>/readyz
   curl -fsS https://app.<domain>/.well-known/security.txt
   ```

---

## 4. Nightly Backups, Logs & External Monitoring

1. Install log rotation: `sudo cp ops/logrotate.conf /etc/logrotate.d/mailforge`.
2. Initialize `restic` repository once (`restic init`) against off-server storage.
3. Add a daily cron/systemd timer executing `ops/backup.sh` (loads `RESTIC_REPOSITORY`/`RESTIC_PASSWORD` from a root-only file, **never** includes `.env` or `MF_MASTER_KEK_BASE64`).
4. Import `ops/uptime-kuma-monitors.json` into an **external** Uptime Kuma instance (not hosted on the same VM!) and configure alerts at **70%** free-tier utilization (signup pause at **85%**).

---

## 5. Disposable Rebuild Checklist

Because Oracle Always Free can reclaim idle VMs (Risk `R-03`), rebuilding from scratch should take < 20 minutes:
1. Provision a new Ubuntu 24.04 ARM64 VM + firewall rules.
2. Restore `.env` (pull `MF_MASTER_KEK_BASE64` from offline backup).
3. Clone repo, start `postgres` + `redis`, run `ops/restore.sh latest` with `RESTORE_TARGET_DB=mailforge`.
4. Start `api`, `worker`, `dashboard`, `caddy`; point Cloudflare DNS to the new IP.
5. Verify `/healthz`, `/readyz`, and Edge Worker `pending_inbound` buffer drains cleanly to zero (zero lost mail).
