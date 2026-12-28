# MailForge Lite — Beginner Deployment Guide (`LITE_DEPLOY.md`)

**Estimated time:** 45–60 minutes  
**Cost:** **$0.00 / month** (no credit card required for Cloudflare Free, Email Routing, Workers Free, D1 Free, or Turnstile Free)  
**Spec reference:** [LITE_HARDENING_SPEC.md](./LITE_HARDENING_SPEC.md) · **Verified limits:** [COSTS.md](../COSTS.md)

> [!CAUTION]
> **Security Rule — NEVER paste secrets in chat.**  
> Never paste passwords, Turnstile Secret Keys, JWT secrets, invite codes, or API keys into an AI chat, screenshot, GitHub issue, or `wrangler.toml`. You will enter secrets only into your local PowerShell prompt via `wrangler secret put`.

> **Pinned upstream & local tooling:** `mailforge/lite/` is cloned from `dreamhunter2333/cloudflare_temp_email` (MIT, commit `af48795f78eaf728cdec54c0444deb17ce7f1698` / `v1.16.0`). Both `worker/` and `frontend/` use **`pnpm@10.10.0`**, and **`wrangler` (`^4.171.0`) is installed as a local devDependency** in `mailforge/lite/worker/` (no global install needed — run commands with `pnpm exec wrangler ...`).

---

## Step 1: Move `mailforge/` Out of OneDrive (Recommended) & Run `git init`

OneDrive sync can corrupt `node_modules`, `.venv`, and `.git` locks (Risk `R-13`). Moving `mailforge/` to a plain local folder like `C:\dev\mailforge` avoids weird errors and keeps MailForge strictly separated from unrelated projects in the parent folder (Rule 13).

1. Open **Windows PowerShell** (not inside OneDrive if you are moving the folder).
2. Create a clean local folder and copy **only** `mailforge/` (do **not** move or touch any other folder in the parent directory):
   ```powershell
   New-Item -ItemType Directory -Force -Path "C:\dev" | Out-Null
   Copy-Item -Recurse -Path "$env:USERPROFILE\OneDrive\Desktop\muse unlimited account\mailforge" -Destination "C:\dev\mailforge"
   ```
3. Verify the copy exists and switch into it:
   ```powershell
   cd "C:\dev\mailforge"
   dir
   ```
   You should see `AGENTS.md`, `COSTS.md`, `docs\`, and (once cloned) `lite\`.
4. *(Optional, after verifying the copy works)* Delete the old OneDrive copy later once you are 100% confident everything is safe in `C:\dev\mailforge`.
5. Initialize a clean Git repository inside `mailforge/`:
   ```powershell
   git init -b main
   ```
6. Make sure a `.gitignore` excludes secrets and build artifacts (create or verify `.gitignore` contains `.env`, `.env.*`, `.dev.vars`, `node_modules/`, `dist/`, `.wrangler/`, `*.log`).
7. Check your installed tools:
   ```powershell
   git --version; node --version; npm --version; pnpm --version
   ```
8. Verify `wrangler` (local devDependency in `mailforge/lite/worker/` — no global install required):
   ```powershell
   cd C:\dev\mailforge\lite\worker
   pnpm install
   pnpm exec wrangler --version
   cd C:\dev\mailforge
   ```
   *(If `pnpm` is missing, enable it via Corepack or `npm install -g pnpm@10.10.0`.)*
9. Stage and make your first safe commit (check `git status` first so zero secrets are staged):
   ```powershell
   git status
   git add AGENTS.md ARCHITECTURE.md ARCHITECTURE_DECISIONS.md COSTS.md PROJECT_STATE.md RISKS.md THIRD_PARTY_COMPONENTS.md TODO.md docs/
   git commit -m "docs: initialize MailForge Phase 0 and Lite hardening docs"
   ```

---

## Step 2: Get a Domain & Add It to Cloudflare (with 2FA Enabled)

You need one domain whose nameservers point to Cloudflare.

### 2A. Obtain a domain
- **Option 1 — GitHub Student Developer Pack (free Year 1):**
  - Go to [education.github.com/pack](https://education.github.com/pack).
  - Popular options: `.me` via **Namecheap** (free 1 yr + SSL), `.tech`, or **Name.com** (25+ TLDs).
  - **Card warning (`COSTS.md`):** Name.com asks for a card on file for verification even when the domain is free. If you have no card, choose a no-card option (or verify checkout shows `$0.00`).
  - **Turn OFF auto-renew immediately** inside your registrar's domain settings so Year 2 never surprise-charges you (Risk `R-11`). Set a calendar reminder 90 days before expiry.
- **Option 2 — Own domain from a registrar:**
  - Any domain where you can change nameservers works. Check Year-1 *and* renewal pricing before purchasing (Rule 1: only buy if you explicitly approve the spend).

### 2B. Create a free Cloudflare account & turn ON 2FA
1. Go to [dash.cloudflare.com/sign-up](https://dash.cloudflare.com/sign-up) and sign up with your **external recovery email** (e.g., Gmail — never an email on your new domain).
2. Verify your email address via the link Cloudflare emails you.
3. **Do NOT add a credit card** and skip any paid plan prompts.
4. Immediately enable **Two-Factor Authentication (2FA)**:
   - Click the **profile icon** (top-right) → **My Profile**.
   - Click **Authentication** in the left menu.
   - Under **Two-Factor Authentication**, click **Set up** next to **Mobile App Authentication** (or Security Key / Passkey).
   - Scan the QR code with an authenticator app (Bitwarden, Google Authenticator, 2FAS, etc.) and enter the 6-digit code.
   - **Save the backup recovery codes** offline in two safe places (password manager + printed/offline copy).

### 2C. Add your domain to Cloudflare
1. In the Cloudflare Dashboard, click **Add a domain** (or **Onboard a domain**).
2. Enter your domain name (e.g., `example.me`) and click **Continue**.
3. Scroll down and select the **Free ($0)** plan → click **Continue**.
4. Cloudflare will scan existing DNS records; click **Continue to activation**.
5. Cloudflare displays **two nameservers** (e.g., `ada.ns.cloudflare.com` and `bob.ns.cloudflare.com`).
6. Open your **domain registrar's** dashboard → **DNS / Nameservers** → switch to **Custom nameservers** → paste the two Cloudflare nameservers → **Save**.
7. Back in Cloudflare, click **Check nameservers now**.
8. Wait until the domain status says **Active** (usually 5–30 minutes, occasionally up to 24 hours).

> [!IMPORTANT]
> **Stay card-free:** Do **NOT** click "Enable R2" or "Zero Trust / Tunnel" — both ask for a payment method on Cloudflare (`COSTS.md`, ADR-004, ADR-005). Lite needs neither.

---

## Step 3: Enable Email Routing (MX & SPF Records)

1. In the Cloudflare Dashboard, click **your domain**.
2. In the left sidebar, click **Email** → **Email Routing**.
3. Click **Get started** (or **Enable Email Routing**).
4. **Add your external destination address** (your Gmail or other personal recovery email):
   - In the **Destination address** field, enter your personal email → click **Create and continue**.
   - Open your personal inbox, find the email from Cloudflare, and click **Verify email address**.
   - *(Note: Free Email Routing allows up to 200 destination addresses per account and 200 routing rules per domain.)*
5. Back in Cloudflare → Email Routing, review the **DNS records** prompt (MX records + SPF TXT record).
   - Click **Add records and enable** so Cloudflare automatically creates:
     - Cloudflare MX records (`route1/route2/route3.mx.cloudflare.net` or the exact records Cloudflare shows)
     - SPF TXT record (`v=spf1 include:_spf.mx.cloudflare.net ~all` — keep whatever exact record Cloudflare generates)
   - If you already have conflicting MX records from an old registrar parking page, allow Cloudflare to replace them (only if you are not using another mail host on this domain).
6. Confirm **Email Routing status** shows **Enabled** and **DNS records** show green/valid.

---

## Step 4: Configure `postmaster@` and `abuse@` Forwarding (Rule 5)

Do this **before** connecting the catch-all Email Worker so operator mail always reaches you directly — even if the Worker is paused or broken.

1. In Cloudflare Dashboard → **your domain** → **Email** → **Email Routing** → **Routing rules**.
2. Under **Custom addresses**, click **Create address**:
   - **Custom address:** `postmaster` (`@yourdomain`)
   - **Action:** **Send to an email**
   - **Destination:** select your verified external email from Step 3.
   - Click **Save**.
3. Click **Create address** again:
   - **Custom address:** `abuse` (`@yourdomain`)
   - **Action:** **Send to an email**
   - **Destination:** select your verified external email from Step 3.
   - Click **Save**.
4. Verify both rules show **Active** in the **Custom addresses** list.
5. **Quick live check:** From a *different* email account (or Gmail), send a short test email to `postmaster@yourdomain` and `abuse@yourdomain`. Confirm both arrive in your external recovery inbox.

---

## Step 5: Create a Free Turnstile Widget

Cloudflare Turnstile Free allows up to **20 widgets/account**, **10 hostnames/widget**, and **unlimited verification requests** with no credit card.

1. In the Cloudflare Dashboard, return to your **Account Home** (click the Cloudflare logo top-left, outside the domain view).
2. In the left sidebar, click **Turnstile**.
3. Click **Add widget**.
4. Fill in:
   - **Widget name:** `mailforge-lite-alpha`
   - **Hostnames:** click **Add Hostnames** and add the exact hostname where users open your Lite frontend (e.g., `mail.yourdomain.me` and/or your `*.pages.dev` URL). Do not include `https://` or trailing slashes.
   - **Widget Mode:** **Managed** (recommended).
   - **Pre-clearance:** leave **Off** (unless needed).
5. Click **Create**.
6. Cloudflare shows two values:
   - **Site Key** (public — safe to put in frontend build config). Copy this down.
   - **Secret Key** (PRIVATE — **never** paste this in chat, git, or screenshots). Keep the browser tab open briefly so you can paste it straight into `wrangler secret put` in Step 7.

---

## Step 6: Create the D1 Database & Apply the Schema

1. In PowerShell, move into the Lite worker folder:
   ```powershell
   cd C:\dev\mailforge\lite\worker
   ```
2. Log into Cloudflare via Wrangler (opens your browser to approve):
   ```powershell
   pnpm exec wrangler login
   ```
3. Confirm you are authenticated:
   ```powershell
   pnpm exec wrangler whoami
   ```
4. Create your free D1 database:
   ```powershell
   pnpm exec wrangler d1 create mailforge-lite
   ```
5. Wrangler prints a `[[d1_databases]]` block containing a `database_id` (a UUID).
   - Copy `worker/wrangler.toml.template` to `worker/wrangler.toml` (keep `wrangler.toml` untracked if it holds local config; verify `.gitignore`) and paste that `database_id` under `[[d1_databases]]` (keep the exact `binding` name expected by `mailforge/lite/worker/`, i.e. `DB`).
   - Note: `database_id` is an identifier, not a password.
6. Apply the database schema and standalone tombstone migration (`db/schema.sql` + `db/2026-12-27-mailforge-tombstones.sql`, mirrored in `worker/src/admin_api/db_api.ts` `DB_INIT_QUERIES`):
   ```powershell
   pnpm exec wrangler d1 execute mailforge-lite --remote --file=../db/schema.sql
   pnpm exec wrangler d1 execute mailforge-lite --remote --file=../db/2026-12-27-mailforge-tombstones.sql
   ```
7. Verify `address_tombstone` exists on remote D1:
   ```powershell
   pnpm exec wrangler d1 execute mailforge-lite --remote --command="PRAGMA table_info(address_tombstone);"
   ```
   Confirm the output lists `address_normalized`, `local_part`, `domain`, `source_address_id`, `reason`, and `deleted_at`.

---

## Step 7: Set Secrets via `wrangler secret put`

> [!WARNING]
> **Double-check (Rule 2):** Do **NOT** set any email-sending secret (`RESEND_TOKEN`, `RESEND_TOKEN_<DOMAIN>`, `SMTP_CONFIG`, `SEND_MAIL_DOMAINS`, `SEND_MAIL_FALLBACK_PROVIDERS`, `ENABLE_AUTO_REPLY`, `FORWARD_ADDRESS_LIST`, `SUBDOMAIN_FORWARD_ADDRESS_LIST`) and do **NOT** add any `SEND_MAIL` (`SendEmail`) binding in `wrangler.toml`.

1. Generate strong random secrets locally on your machine (no website needed, nothing leaves your PC):
   ```powershell
   node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
   ```
   Run that once for each password/JWT secret you need, copying each result directly into the interactive `wrangler secret put` prompt below (and saving your admin/invite codes in your password manager).
2. Set each secret interactively using the **exact variable names** from `mailforge/lite/worker/src/types.d.ts`:
   ```powershell
   # Session / JWT signing secret
   pnpm exec wrangler secret put JWT_SECRET

   # Admin panel password (strong random value; JSON array if expected, e.g. ["..."])
   pnpm exec wrangler secret put ADMIN_PASSWORDS

   # Private-alpha site access password(s) (checked via x-custom-auth header)
   pnpm exec wrangler secret put PASSWORDS

   # Turnstile Secret Key (copy from Step 5 browser tab and paste when prompted)
   pnpm exec wrangler secret put CF_TURNSTILE_SECRET_KEY
   ```
   *(When prompted, paste the value and press Enter. Your input is not echoed or saved into project files. Put the **public** Turnstile Site Key in `[vars]` as `CF_TURNSTILE_SITE_KEY` — it is not secret.)*
3. Confirm all expected secrets are registered (this prints **names only**, never values):
   ```powershell
   pnpm exec wrangler secret list
   ```
4. Verify **zero** sending keys (`RESEND_TOKEN*`, `SMTP_CONFIG`, etc.) appear in `wrangler secret list`.

---

## Step 8: Deploy Worker, Static Frontend & Wire Catch-All

1. Review `worker/wrangler.toml` before deploying:
   - [ ] `SEND_MAIL` (`SendEmail`), `RESEND_TOKEN`, `SMTP_CONFIG`, `ENABLE_AUTO_REPLY`, `FORWARD_ADDRESS_LIST`, and `SUBDOMAIN_FORWARD_ADDRESS_LIST` are **absent** (Rule 2).
   - [ ] `ENABLE_USER_CREATE_EMAIL = "false"` (upstream template defaults to `true`), `DISABLE_ADMIN_PASSWORD_CHECK = "false"`, and `ENABLE_GLOBAL_TURNSTILE_CHECK = "true"` are set.
   - [ ] Public `CF_TURNSTILE_SITE_KEY` matches Step 5.
   - [ ] Reserved-name enforcement uses `worker/src/utils/reserved_names.ts` (Rule 5).
   - [ ] Cleanup cron trigger is **uncommented** (`[triggers] crons = ["0 0 * * *"]`), with `ENABLE_ADDRESS_EXPIRY = "true"` and `CLEANUP_BATCH_SIZE = "500"` (upstream default `3000`).
   - [ ] Your domain name matches `[vars]` (`DOMAINS` / `DEFAULT_DOMAINS`).
   - [ ] Zero secrets are hardcoded in `wrangler.toml`.
2. Deploy the Worker (dry-run bundle check first via `pnpm build`, then deploy):
   ```powershell
   cd C:\dev\mailforge\lite\worker
   pnpm lint
   pnpm build
   pnpm run deploy
   ```
   Copy the deployed Worker name (e.g., `mailforge-lite-worker`).
3. Build & deploy the static frontend (Cloudflare Pages or Workers Static Assets — **free, zero SSR**):
   ```powershell
   cd C:\dev\mailforge\lite\frontend
   pnpm install
   pnpm test
   pnpm typecheck
   pnpm build:pages:nopwa
   ```
   - Set the **public** build variables: API base URL (pointing to your deployed Worker) and `CF_TURNSTILE_SITE_KEY` (from Step 5 — NOT the Secret Key).
   - *(Alternative script in `frontend/package.json`: `pnpm build:pages` or `pnpm build`.)*
   - Attach your custom subdomain (e.g., `mail.yourdomain.me`) under Pages → Custom domains (and verify that hostname matches Step 5's Turnstile widget).
4. Wire Email Routing **Catch-all** to your Worker:
   - Cloudflare Dashboard → **your domain** → **Email** → **Email Routing** → **Routing rules**.
   - Find **Catch-all address** → click **Edit**.
   - Set **Action:** **Send to a Worker**.
   - Select your deployed Worker (e.g., `mailforge-lite-worker`).
   - Toggle Catch-all to **Active** → click **Save**.
5. Double-check **Custom addresses** (`postmaster@` and `abuse@` from Step 4) are still **Active** and pointing to your external email.

---

## Step 9: Run the Phase 1 Exit Test & Confirm `$0.00` Billing

Run every check from [LITE_HARDENING_SPEC.md Section 8](./LITE_HARDENING_SPEC.md#8-phase-1-exit-test-checklist):

1. **Private alpha gate test:**
   - Open your Lite frontend in an **Incognito/Private** browser window.
   - Confirm you cannot create an address without a valid invite code and passing Turnstile.
   - Confirm there is no public/shared inbox showing anyone's emails.
2. **Create a normal test address:**
   - Use your invite code + Turnstile to create a harmless address like `alpha-check-1@yourdomain`.
3. **Real Gmail + OTP test:**
   - Start a log tail in PowerShell (inside `C:\dev\mailforge\lite\worker`):
     ```powershell
     pnpm exec wrangler tail
     ```
   - Send a real email from Gmail to `alpha-check-1@yourdomain` containing a fake OTP like `Your test code is 482910`.
   - Confirm the email arrives and `482910` is visible inside the Lite UI.
   - Confirm `482910` and the email body do **NOT** appear in the `wrangler tail` output (Rule 7). Stop `wrangler tail` with `Ctrl+C`.
4. **Unknown recipient rejection test:**
   - Send an email from Gmail to `no-such-user-999@yourdomain`.
   - Confirm Gmail receives a bounce/rejection notice (or Email Routing logs show rejected) and D1 contains zero rows for it.
5. **Sending-disabled test (Rule 2):**
   - Confirm there are **no** Send, Reply, or Forward buttons anywhere in the UI.
   - Verify direct HTTP requests to any disabled send route return `403`/`404`/`405`.
6. **Tombstone / no-reuse test (Rule 4):**
   - Delete `alpha-check-1@yourdomain`.
   - Verify it exists in `address_tombstone`:
     ```powershell
     pnpm exec wrangler d1 execute mailforge-lite --remote --command="SELECT address_normalized, reason, deleted_at FROM address_tombstone WHERE local_part = 'alpha-check-1';"
     ```
   - Try to recreate `alpha-check-1@yourdomain`, `ALPHA-CHECK-1@yourdomain`, and `alpha-check-1+tag@yourdomain`. All **must fail**.
7. **Reserved names & operator routing test (Rule 5):**
   - Try to create `admin`, `postmaster`, `abuse`, `mailforge`, and `google`. All **must fail**.
   - Confirm your Step 4 emails to `postmaster@yourdomain` and `abuse@yourdomain` landed in your external recovery inbox.
8. **Polling backoff check:**
   - Open Browser DevTools (`F12`) → **Network** tab → filter `Fetch/XHR`.
   - Leave the inbox open and visible: verify intervals slow down (`~30s → ~60s → ~120s → ~240s`).
   - Switch to another browser tab for 5 minutes: verify **zero** requests fire while hidden.
9. **Confirm `$0.00` billing & free-tier headroom:**
   - In Cloudflare Dashboard → top-right profile icon → **Billing** → **Subscriptions**.
     - Confirm every product shows **Free ($0.00/mo)**.
     - Confirm **Payment method** shows **none attached** (unless you explicitly approved one later).
   - Check **Workers & Pages** → **Overview** → confirm daily requests are well below **70,000/day** (70% alert threshold).
   - Check **Workers & Pages** → **D1 SQL Database** → `mailforge-lite` → confirm size is well below **350 MB** (70% alert threshold).
10. **Final registrar reminder:** Confirm **auto-renew is OFF** on your domain so Year 2 cannot charge you unexpectedly.

---

## Troubleshooting & Emergency Kill Switch

| Symptom | Likely cause | Fix |
|---|---|---|
| Domain stuck on "Pending Nameserver Update" | Registrar DNS still propagating | Wait up to 24 h; double-check exact spelling of the two Cloudflare nameservers. |
| Turnstile widget shows error / invalid domain | Hostname mismatch | Open Cloudflare → Turnstile → Edit widget → add exact frontend hostname (no `https://`). |
| Email never reaches Worker | Catch-all inactive or MX missing | Email Routing → check MX/SPF green checkmarks and Catch-all = **Active → Send to a Worker**. |
| `postmaster@` hits Worker instead of Gmail | Custom rule missing or disabled | Email Routing → Custom addresses → confirm `postmaster` and `abuse` are **Active** and destination is verified. |
| `wrangler` auth error | Session expired | Run `pnpm exec wrangler login` again. |
| Worker returns `500` on create | Missing secret or D1 ID mismatch | Run `pnpm exec wrangler secret list` and check `database_id` in `wrangler.toml`; inspect `pnpm exec wrangler tail` (do not paste secrets). |
| **Emergency pause (stop all inbound/abuse immediately)** | Spam flood or quota spike | Go to **Email Routing → Routing rules** and toggle **Catch-all** **OFF**. Your D1 database and `address_tombstone` table stay intact, and `postmaster@`/`abuse@` continue reaching you! |
