# MailForge Phase 9 — Opt-In Add-Ons Architecture & Security Spec (`PHASE9_ADDONS.md`)

**Status:** In progress (local build wave underway)  
**Guiding rules:** [AGENTS.md](../AGENTS.md) Rules 1 (zero cost), 2 (receive-first), 6 (hostile input), 7 (no secret/OTP logging), and 13 (no abuse / no bulk / no auto-verify).

All Phase 9 add-ons are **feature-flagged (`MF_FF_*`) and strictly opt-in** for customers. Zero third-party paid dependencies are required.

---

## 1. Customer & Admin MFA — TOTP (RFC 6238) & Passkeys (WebAuthn)

- **Default:** Optional for customers; **mandatory for admins in production** (`MF_ENFORCE_ADMIN_MFA=true` in `prod`, `false` in `dev`/`test`).
- **TOTP (`core/src/mailforge/mfa.py`, `/api/v1/mfa/*`):**
  - Standard **RFC 6238** (HMAC-SHA1, 6 digits, 30 s time step, ±1 skew window).
  - **Replay protection:** stores the last accepted time-step counter per credential; reusing the same code inside the same time step is rejected.
  - **Encryption at rest:** TOTP shared secret is encrypted with the user/mailbox AES-256-GCM DEK (wrapped by offline-backed master KEK). Provisioning URI (`otpauth://totp/MailForge:...`) is shown **once** during setup and never returned or logged afterward.
  - **Single-use recovery codes:** 10 CSPRNG codes generated per enrollment, stored **SHA-256 hashed** only, shown once at creation/regeneration.
  - **Safe disable:** disabling TOTP requires a valid current TOTP code **or** an unused single-use recovery code.
- **Passkeys / WebAuthn:**
  - Optional extra (`py-webauthn` / `webauthn` dependency). If the optional extra is not installed, WebAuthn endpoints fail gracefully with RFC 9457 `501 Not Implemented` without affecting TOTP or core auth.
- **Endpoints:**
  - `GET /api/v1/mfa/status`
  - `POST /api/v1/mfa/totp/setup`
  - `POST /api/v1/mfa/totp/verify`
  - `POST /api/v1/mfa/totp/disable`
  - `POST /api/v1/mfa/recovery-codes/regenerate`
- **Database isolation:** `MfaCredential`, `MfaRecoveryCode`, and `PushSubscription` added via forward-only migration `alembic/versions/0002_mfa_and_push.py` with PostgreSQL `FORCE ROW LEVEL SECURITY` (never modifies `0001_initial_rls.py`).

---

## 2. Web Push Notifications (Metadata-Only Default)

- **Default:** **OFF** (`MF_FF_WEB_PUSH=false`; explicit browser opt-in via Dashboard `PushManager`).
- **Privacy rule:**
  - Default payload contains **metadata only** (e.g., `"New MailForge message"`, sanitized alias label, `message_id`).
  - Email bodies are **never** sent through push providers.
  - OTP values are excluded unless the user **explicitly opts in** (`include_otp=true`).
  - Control characters are stripped from all sender/alias labels before serialization.
- **SSRF & endpoint allowlist (`core/src/mailforge/notifications/web_push.py`):**
  - Strictly **HTTPS port 443** only.
  - Rejects private, loopback, link-local (`169.254.169.254`), CGNAT (`100.64.0.0/10`), multicast, and reserved IPv4/IPv6 ranges.
  - Restricts endpoints to known browser push service hosts (`fcm.googleapis.com`, `updates.push.services.mozilla.com`, `*.push.apple.com`, `*.notify.windows.com`; injectable override for unit tests only).
- **Lifecycle:**
  - `404` / `410` responses mark `gone=true` so stale subscriptions are automatically pruned.
  - Respects `429 Retry-After` backoff.
- **Service Worker (`dashboard/public/sw.js`):**
  - Displays a privacy-safe fallback notification (`"New MailForge message"`).
  - **Never** fetches external URLs and **never** logs OTPs or payloads.
  - `notificationclick` focuses/opens the **MailForge dashboard origin ONLY** (never arbitrary URLs from a push payload).

---

## 3. Optional Telegram Bot Alerts (Receive-Only)

- **Default:** **OFF** (`MF_FF_TELEGRAM_BOT=false`).
- **Endpoint lock (`core/src/mailforge/notifications/telegram.py`):**
  - Sends receive-only alerts exclusively to `https://api.telegram.org/bot<token>/sendMessage` (injectable override for offline unit tests only).
  - **Token masking:** bot tokens are redacted/masked in **every** error, result, and log string (Rule 7).
- **Payload & escaping safety:**
  - Default payload is **metadata-only** (`include_otp=false` by default).
  - Never sends full email bodies and never sends clickable auto-verify links (Rule 6 / Rule 13).
  - Escapes HTML/MarkdownV2 strictly and strips control characters to prevent injection.
- **Error handling:**
  - `429` returns structured `retry_after`.
  - `403` (bot blocked by user) returns `disable_chat=true` so MailForge stops retrying.

---

## 4. Browser Extension (MV3 One-Click Alias Creator)

- **Default:** **OFF** / optional user install (`mailforge/extension/`, `MF_FF_BROWSER_EXTENSION=false`).
- **Minimal MV3 permissions ONLY:**
  - `storage` (stores user's MailForge Base URL and scoped `mf_live_` API key in `chrome.storage.local`)
  - `activeTab` (reads current tab **hostname only** as an optional alias note when the user clicks the popup)
  - `clipboardWrite` (copies newly created alias/temp-inbox address to clipboard)
  - **Forbidden:** `<all_urls>`, content scripts reading forms/passwords, auto-filling signup forms, bulk account creation, or auto-clicking verification links (Rule 13).
- **Transport & contract security:**
  - Enforces **HTTPS** Base URL (exception: `http://localhost` / `http://127.0.0.1` for local dev).
  - Authenticates strictly with the user's own scoped `mf_live_` API key (`Authorization: Bearer mf_live_...`).
  - Matches `mailforge/core/openapi.json` exactly (`POST /api/v1/aliases` with `{ local_part, notes }`, `POST /api/v1/temporary-inboxes`, RFC 9457 error rendering).
  - Displays an explicit privacy notice in the popup: *"No page content or passwords are ever read."*

---

## 5. Verification Checklist

- [ ] RFC 6238 official test vectors pass; same time-step replay rejected; single-use recovery code works once; TOTP disable requires current TOTP or recovery code.
- [ ] `alembic/versions/0002_mfa_and_push.py` applies cleanly and enables `FORCE ROW LEVEL SECURITY` on `MfaCredential`, `MfaRecoveryCode`, and `PushSubscription`.
- [ ] Web Push blocks `http://`, private/link-local IPs, and non-allowlisted hosts; excludes OTP/body by default; handles `404`/`410` cleanup.
- [ ] Telegram escapes HTML/Markdown, masks bot token in every error string, handles `429`/`403`, excludes OTP/body by default.
- [ ] Extension manifest contains strictly `storage`, `activeTab`, `clipboardWrite` (no `<all_urls>` or content scripts); enforces HTTPS; matches `openapi.json`.
- [ ] Dashboard `sw.js` opens dashboard origin only and never fetches external URLs.
