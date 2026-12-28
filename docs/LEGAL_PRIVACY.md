# MailForge — Privacy Policy (`LEGAL_PRIVACY.md`)

**Draft status:** Template for Phase 8 beta (review before public launch).  
**Last updated:** 2026-12-27

## 1. Plain-Language Commitments
- **No ads. No data selling. No third-party analytics trackers.**
- **Encryption at rest — NOT end-to-end encryption (E2EE):** Message bodies and detected OTP values are encrypted in our database using per-user AES-256-GCM data encryption keys wrapped by a server master key (KEK) stored outside the database and backups. Because MailForge must receive standard SMTP mail and extract OTP codes server-side, this is **encryption at rest**, not end-to-end encryption.
- **No default admin access to email content:** Administrators manage quotas, abuse reports, and system health via metadata and audit logs — they cannot view your email bodies by default.
- **No logging of secrets or content:** We never log OTP values, passwords, API keys, session tokens, or email bodies.
- **AI features opt-in only:** Optional AI-assisted fallback features are **OFF by default** and never receive your mail unless you explicitly enable them.

## 2. Data We Collect
- **Account data:** External recovery email address (never a MailForge address), Argon2id password hash, optional 2FA/passkey metadata, active session metadata.
- **Alias & tombstone data:** Active aliases, expiry timestamps, notes, first-sender domain (for leak detection), and permanent normalized tombstones (`address_tombstone`) for deleted/expired addresses (kept strictly to prevent address reuse).
- **Mail data:** Envelope/header metadata, sanitized HTML, encrypted message bodies, attachment metadata/downloads, and encrypted OTP detections.
- **Operational data:** Usage counts, webhook delivery logs, API key hashes/scopes, and security audit logs.

## 3. Infrastructure & Subprocessors
- **Cloudflare** (DNS, Email Routing, Edge Worker buffering, Turnstile bot protection).
- **Oracle Cloud Always Free** (application server & PostgreSQL database host).
- **Brevo** (primary) / **Resend** (backup) for **system emails only** (account verification, password resets, security alerts, canary).

## 4. Security & Privacy Protections
- Database-enforced tenant isolation (`FORCE ROW LEVEL SECURITY` in PostgreSQL).
- Remote images blocked by default; tracking parameters stripped from displayed links.
- Emails rendered inside sandboxed iframes with scripts disabled; attachments are download-only on a separate origin.
- Webhooks exclude OTP values unless you explicitly enable `include_otp`.

## 5. Retention, Export & Deletion
- Retention windows are published in [RETENTION_POLICY.md](./RETENTION_POLICY.md).
- You can export your account data or delete your account at any time from **Settings & Security**.
- Upon deletion, your messages and active aliases are deleted according to the retention policy, while normalized address names remain **permanently tombstoned** (without linking to your body content) to prevent future hijacking.

## 6. Contact
Privacy inquiries: `privacy@<domain>` · Security disclosures: `/.well-known/security.txt`.
