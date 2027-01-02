# MailForge Browser Extension (MV3)

Minimal Chrome/Firefox Manifest V3 extension for one-click MailForge alias and 24-hour temporary inbox creation.

## Privacy & Permissions (Rule 13)

- Requested permissions **only**: `storage`, `activeTab`, `clipboardWrite`.
- Server access uses **optional host permissions**: on save/first use the
  browser asks for access to exactly the MailForge origin you configured
  (no blanket `<all_urls>`); without it the popup fetch is CORS-blocked.
- **No** `<all_urls>` host permission.
- **No** content scripts, no form auto-fill, no password reading, and no automatic verification-link clicking.
- Uses only the active tab's **hostname** (never path, query string, or page content) as an optional alias note.
- Stores your MailForge Base URL (HTTPS required; HTTP allowed for `localhost`/`127.0.0.1` only) and scoped `mf_live_` API key locally in `chrome.storage.local`.

## Commands

```bash
pnpm install
pnpm typecheck
pnpm test
pnpm build
```

Load the built `dist/` folder as an unpacked extension in Chrome (`chrome://extensions`) or temporary add-on in Firefox (`about:debugging`).
