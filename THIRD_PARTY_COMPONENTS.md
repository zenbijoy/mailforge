# MailForge — Third-Party Components (`THIRD_PARTY_COMPONENTS.md`)

**Verified on:** 2026-12-27
Rules: reuse mature open source, verify license before adopting, keep copyright notices in forks, **study** (do not copy) AGPL-3.0 code into MailForge Core, never recreate paid-edition features from source.

| Component | Repository | License | Verified (2026-12-27) | Decision | Notes / Risks |
|---|---|---|---|---|---|
| `cloudflare_temp_email` | https://github.com/dreamhunter2333/cloudflare_temp_email | **MIT** | Yes | **Adopt (Lite, Phase 1)** | Workers + Pages + D1 + Email Routing + Rust WASM parser; has Telegram/IMAP/custom names. **Must patch/configure:** disable outbound sending (Rule 2), enforce tombstones (Rule 4), reserved names (Rule 5), reject unknown recipients (Rule 8). Preserve MIT notice. |
| `FastAPI-boilerplate` | https://github.com/benavlabs/FastAPI-boilerplate | **MIT** | Yes | **Adopt (Core, Phase 2)** | Async FastAPI + Pydantic v2 + SQLAlchemy 2 + Postgres + Redis + server-side sessions & CSRF (`crudauth`) + TaskIQ + FastCRUD + optional SQLAdmin. **Verify on clone:** confirm Argon2id password hashing (replace if not Argon2id) and trim unused OAuth/plugins. |
| `stalwart` | https://github.com/stalwartlabs/stalwart | **AGPL-3.0** (+ paid Enterprise) | Yes | **Phase 10 only** | Rust, official `linux/arm64` Docker/binaries. Use latest 1.x patch (post-1.0 ARM64 fix). Manage via JMAP (`/jmap`) or `stalwart-cli` — REST `/api/*` & TOML removed in 0.16. Built-in multi-tenancy is Enterprise-only; MailForge owns tenancy. |
| `simple-login/app` | https://github.com/simple-login/app | **AGPL-3.0** | Yes | **Study only** | Alias UX patterns only. Do not copy code. |
| `anonaddy/anonaddy` | https://github.com/anonaddy/anonaddy | **AGPL-3.0** | Yes | **Study only** | Rules and alias format ideas only. Do not copy code. |
| `blipemail/blip` | https://github.com/blipemail/blip | **AGPL-3.0** (core API) | Yes | **Study only** | API, webhook, and MCP UX patterns only. Small project; do not copy code. |
| `cloakmail` | https://github.com/DreamsHive/cloakmail | **MIT** | Yes | **Study / reference** | Expiry and cleanup patterns; self-hosted disposable email reference. |
| `Mailu` | https://github.com/Mailu/Mailu | **MIT** | Yes | **Comparison only** | Benchmark against Stalwart for Phase 10 only. |
| `mailpit` | https://github.com/axllent/mailpit | **MIT** | Yes | **Adopt (dev/CI)** | Local & CI SMTP testing harness. |
| `inbucket` | https://github.com/inbucket/inbucket | **MIT** | Yes | **Reference only** | Receive-only SMTP + REST design reference. |
| `postal-mime` | https://github.com/postalsys/postal-mime | **MIT-0** | Yes | **Optional (Lite/JS)** | Zero-attribution JS MIME parser if a Worker ever needs parsing (not used in Core-mode Worker). |
| `nh3` | https://github.com/messense/nh3 | **MIT** | Yes | **Adopt (Core)** | Fast Rust-backed server-side HTML sanitizer for Python. |
| `DOMPurify` | https://github.com/cure53/DOMPurify | **Apache-2.0 / MPL-2.0** | Yes | **Adopt (Dashboard)** | Browser-side defense-in-depth HTML sanitization before sandboxed iframe render. |
| `standard-webhooks` | https://github.com/standard-webhooks/standard-webhooks | **Apache-2.0** | Yes | **Adopt (spec & SDK)** | Standard HMAC-SHA256 webhook headers, message ID, timestamp, replay protection. |
| `py_webauthn` | https://github.com/duo-labs/py_webauthn | **BSD-3-Clause** | Yes | **Adopt (Phase 7/9)** | Passkeys / WebAuthn for admin 2FA and customer accounts. |
| `fastmcp` | https://github.com/PrefectHQ/fastmcp (formerly `jlowin/fastmcp`) | **Apache-2.0** | Yes | **Adopt (Phase 6)** | MCP server exposing `create_temp_inbox`, `list_messages`, `wait_for_code` only. |
| `shadcn/ui` | https://github.com/shadcn-ui/ui | **MIT** | Yes | **Adopt (Phase 5)** | Accessible UI component primitives (Radix + Tailwind). |
| `next-shadcn-dashboard-starter` | https://github.com/Kiranism/next-shadcn-dashboard-starter | **MIT** | Yes | **Adopt (Phase 5)** | Dashboard scaffold; verify clean static export (else switch to Vite + React). |
| `wxt` | https://github.com/wxt-dev/wxt | **MIT** | Yes | **Adopt (Phase 9)** | Browser extension framework for alias creation on signup forms. |
| `uptime-kuma` | https://github.com/louislam/uptime-kuma | **MIT** | Yes | **Adopt (Phase 7)** | External uptime monitor hosted **away** from the primary Core server. |
| `restic` | https://github.com/restic/restic | **BSD-2-Clause** | Yes | **Adopt (Phase 7)** | Encrypted nightly backups with monthly clean-machine restore drills. |
| `opentofu` | https://github.com/opentofu/opentofu | **MPL-2.0** | Yes | **Optional (Phase 7)** | Declarative infra rebuild if helpful; keep Oracle setup reproducible. |
| `gitleaks` | https://github.com/gitleaks/gitleaks | **MIT** (CLI core) | Yes | **Adopt (CI)** | Secret scanning in CI. Note: certain enterprise GitHub Action wrappers have separate terms; run the MIT CLI directly. |
| `trivy` | https://github.com/aquasecurity/trivy | **Apache-2.0** | Yes | **Adopt (CI)** | Dependency and container image vulnerability scanning. |

## License boundary summary

- **MailForge Core** uses only permissive dependencies (`MIT`, `MIT-0`, `Apache-2.0`, `BSD-2/3-Clause`, `MPL-2.0` external tools). No AGPL-3.0 code is copied into Core.
- **Phase 10 Stalwart** runs as an unmodified external service over JMAP/SMTP so AGPL-3.0 stays cleanly separated from MailForge's application code.
- **Notice:** Always verify exact pinned versions, container ARM64 manifests, and open security advisories before adding each package during its implementation phase.
