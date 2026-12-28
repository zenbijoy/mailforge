# MailForge — Risk Register (`RISKS.md`)

**Last updated:** 2026-12-27

| ID | Risk | Likelihood | Impact | Mitigation / Trigger |
|---|---|---|---|---|
| R-01 | **Free tier shrinks or account suspended** (Cloudflare, Oracle, Brevo) | Medium | High | Keep infra disposable (Compose + scripts), nightly off-server `restic` backups, buffer decouples mail edge from Core, alert at 70% / pause signups at 85%. |
| R-02 | **Credit card wall blocks R2 / Tunnel / Oracle A1** | High | Medium | Documented no-card fallbacks: D1 buffer (ADR-004), Caddy + Cloudflare-IP firewall (ADR-005), keep Lite live + develop Core locally without Oracle. |
| R-03 | **Oracle Always Free idle reclamation** (CPU, net, & RAM < 20% for 7 days) | Medium | High | Never run fake load. Rely on pending buffer, off-server backups, and reproducible rebuild script. Monitor via external Uptime Kuma. |
| R-04 | **Lost mail during Core outage or Worker bug** | Low–Med | Critical | Commit-before-202, HMAC + dedupe hash, pending buffer + 1-min sweeper, live test of sender bounce behavior on Worker failure, 30-min canary. |
| R-05 | **Cross-tenant data leak or address re-issue** | Low | Critical | `FORCE ROW LEVEL SECURITY` + non-owner DB role + `SET LOCAL`, permanent `AddressTombstone`, OpenAPI-generated 404 isolation sweep + direct SQL RLS tests in CI. |
| R-06 | **Abuse gets domain blocklisted or provider closed** | High | High | Receive-only v1, invite codes in alpha/closed beta, Turnstile + per-IP limits at open beta, burst alerts, reserved names, `postmaster@`/`abuse@` routing, published AUP & takedown workflow. |
| R-07 | **Third-party sites block MailForge domain** | High | Medium | Put temp inboxes on `temp.<domain>` subdomain; set honest expectations (never promise acceptance); no evasion/domain-rotation features. |
| R-08 | **Malicious email XSS / tracking / prompt injection** | High | High | `nh3` + `DOMPurify` + sandboxed iframe (no `allow-scripts`), strict CSP, blocked remote images, download-only attachments on separate origin, untrusted-data labels in API/MCP. |
| R-09 | **Workers Free 100k req/day or D1 500 MB exhausted in Lite** | Medium | Medium | Visible-tab polling with backoff (no 5 s blind polling), short retention, migrate to Core before 70% threshold. |
| R-10 | **Master KEK or `restic` backup password lost** | Low | Critical | Store both offline in two safe locations outside the server, DB, and backups; verify monthly restore drill on a clean machine. |
| R-11 | **Domain expires in year 2** (Student Pack is 1 yr free) | High | High | Disable auto-renew surprise; decide renewal budget or migration path 90 days before expiry. |
| R-12 | **Bus factor = 1 (solo beginner maintainer)** | High | Medium | Minimal custom code, mature open source, short docs (`AGENTS.md`, `RUNBOOK.md`, `DEPLOY.md`), automated CI + backups. |
| R-13 | **OneDrive sync corrupts dev artifacts** (`node_modules`, `.venv`, `.git`) | Medium | Medium | Workspace currently sits under `OneDrive\Desktop`. Recommend moving `mailforge/` to a non-synced local path (e.g. `C:\dev\mailforge`) before Phase 1 coding. |
| R-14 | **AGPL license contamination** | Low | High | Strict study-only policy for `simple-login`, `anonaddy`, `blip`; run Stalwart unmodified over JMAP in Phase 10 only. |
