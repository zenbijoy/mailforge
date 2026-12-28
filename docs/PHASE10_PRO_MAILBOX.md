# MailForge Phase 10 — Pro Mailbox Architecture (`PHASE10_PRO_MAILBOX.md`)

**Status:** Future roadmap (only after Phases 2–9 are stable)  
**Component:** **Stalwart Mail Server 1.x** (latest patch, ARM64 container, **unmodified**)  
**License boundary (ADR-008):** Stalwart is **AGPL-3.0**. Run it **unmodified** as an external network service. **NEVER** copy Stalwart code into MailForge Core.

---

## 1. Strict Integration Rules

- **Management plane:** Use **JMAP (`/jmap`)** and/or **`stalwart-cli`** **ONLY**.
  - Do **NOT** use removed legacy REST `/api/*` endpoints.
  - Do **NOT** generate or mutate Stalwart internal TOML configuration files programmatically.
  - Do **NOT** query or modify Stalwart internal database tables directly.
- **Tenancy model:** MailForge owns multi-tenancy — create **one Stalwart account per MailForge customer** with aliases attached to that account. Do **NOT** depend on Enterprise-only multi-tenancy features.
- **No body duplication:** Customer Pro Mailbox mail lives in Stalwart (IMAP/JMAP native); Core stores domain metadata, verification status, and optional adapter pointers via the source-agnostic ingest contract (`ARCHITECTURE.md` §3).

---

## 2. Prerequisites & Infrastructure Reality Check

Oracle Always Free **blocks outbound TCP 25** and residential/cheap cloud IPs frequently have poor sender reputation. Therefore:
- **Inbound TCP 25** is required for customer-owned domains delivering straight to Stalwart (check host provider allows inbound port 25).
- **Outbound sending** (if enabled later for Pro Mailbox) must relay through an approved authenticated SMTP relay with proper DKIM/SPF/DMARC rather than direct port 25.
- **Separate subdomain/IP recommended** so Pro Mailbox traffic stays isolated from MailForge Core system email (Brevo/Resend).

---

## 3. Customer Domain Onboarding & DNS Verification

For each customer domain verified inside MailForge Core (`Domain` + `DomainVerification`):

1. **Ownership proof:** Customer adds a unique TXT record (`_mailforge-verify.<domain>`) checked by Core before provisioning in Stalwart.
2. **Required DNS records:**
   - **MX:** `<customer-domain>` → `mail.<mailforge-domain>` (priority 10)
   - **TLS / Hostname:** Valid ACME certificate on `mail.<mailforge-domain>` covering IMAP (993), JMAP/HTTPS (443), and SMTP STARTTLS (25/587).
   - **SPF:** `v=spf1 mx ~all` (or explicit relay include if outbound enabled)
   - **DKIM:** Provisioned selector TXT record generated via Stalwart JMAP/`stalwart-cli`
   - **DMARC:** `v=DMARC1; p=quarantine; rua=mailto:dmarc@<customer-domain>`
   - **PTR (rDNS):** Forward-confirmed reverse DNS matching `mail.<mailforge-domain>` (essential for external deliverability).
3. **Reserved names & tombstones:** Apply MailForge's exact 187 reserved-name list and permanent tombstone checks on all customer aliases where MailForge manages provisioning.

---

## 4. Phase 10 Exit Test Checklist

- [ ] Stalwart 1.x (ARM64) runs unmodified and passes health check via JMAP (`/jmap`).
- [ ] Core creates, updates, and suspends a test customer account/alias using JMAP/`stalwart-cli` only (zero REST `/api/*`, zero TOML edits, zero direct DB writes).
- [ ] Customer domain TXT verification blocks unverified domain takeover.
- [ ] External inbound email (e.g., Gmail → verified customer domain) arrives over **TLS** with valid **MX/SPF/DKIM/DMARC/PTR** checks passing.
- [ ] IMAP (993) and JMAP (443) logins work with per-account credentials and isolate Tenant A from Tenant B.
- [ ] **Open-relay refusal test PASS:** Attempting unauthenticated relay through SMTP port 25 to an external destination (`gmail.com`) is **hard-rejected** (`550`/`554 Relay access denied`).
- [ ] Automated backup + clean-machine restore test covers Stalwart store separately from MailForge Core PostgreSQL.
