# MailForge — Terms of Service (`LEGAL_TERMS.md`)

**Draft status:** Template for Phase 8 private/open beta (not formal legal advice; review before public launch).  
**Last updated:** 2026-12-27

## 1. Service Description
MailForge provides **receive-first** email aliases, temporary inboxes, automated verification-code (OTP) extraction, and developer APIs/webhooks. Standard accounts cannot send or forward email to arbitrary recipients in v1.

## 2. Eligibility & Accounts
- You must provide a valid **external recovery email address** (not a MailForge address).
- Alpha and beta access may require an invite code and human-verification challenge (Turnstile).
- You are responsible for safeguarding your password, passkeys/TOTP, and `mf_live_` API keys.

## 3. Address Lifecycle & Non-Reuse
- Deleted and expired addresses are **permanently tombstoned** and can never be reclaimed or reassigned to prevent account takeover.
- Reserved names (system roles, product names, well-known brands) may not be registered.
- Third-party sites may block disposable or alias domains; MailForge **cannot guarantee** third-party signup acceptance and does not provide blocklist-evasion features.

## 4. Acceptable Use & Enforcement
Use of MailForge is governed by [LEGAL_AUP.md](./LEGAL_AUP.md). We may throttle, suspend, or terminate accounts for abuse, excessive resource consumption, or legal compliance.

## 5. Free Tier, Availability & Liability
- MailForge is provided **"as is"** without uptime or delivery warranties.
- Free-tier quotas apply (defaults in [RETENTION_POLICY.md](./RETENTION_POLICY.md)) and new signups may pause automatically when infrastructure reaches 85% capacity.
- Keep your own backups of important messages via account export before deleting aliases or accounts.

## 6. Changes & Contact
We may update these terms as the service evolves with reasonable notice for material changes. Report security issues via `/.well-known/security.txt` and abuse via `abuse@<domain>`.
