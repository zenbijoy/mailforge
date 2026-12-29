import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  apiFetch,
  mailforgeApi,
  normalizeMessageDetail,
  normalizeOtp,
  readCsrfCookie,
  setCsrfToken,
} from '../api'
import { sanitizeEmailHtml } from '../sanitize'

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

describe('core contract normalization', () => {
  afterEach(() => {
    setCsrfToken(null)
    document.cookie = 'mf_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/'
    vi.restoreAllMocks()
  })

  it('reads the CSRF token from the mf_csrf cookie (Core never returns it in JSON)', async () => {
    expect(readCsrfCookie('other=1; mf_csrf=abc%20123; x=y')).toBe('abc 123')
    expect(readCsrfCookie('other=1')).toBeNull()
    document.cookie = 'mf_csrf=cookie-token; path=/'
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse({ ok: true }))
    await apiFetch('/aliases', { method: 'POST', body: '{}' })
    const headers = fetchSpy.mock.calls[0][1]?.headers as Record<string, string>
    expect(headers['X-CSRF-Token']).toBe('cookie-token')
  })

  it('unwraps {items} envelopes for sessions, api keys and webhooks', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        jsonResponse({
          items: [
            {
              id: 's1',
              user_agent: 'Firefox',
              ip_prefix: '203.0.113.0/24',
              created_at: '2026-12-29T00:00:00Z',
              expires_at: '2027-01-29T00:00:00Z',
              is_current: true,
            },
          ],
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          items: [
            {
              id: 'k1',
              name: 'ci',
              key_prefix: 'mf_live_abcd1234',
              scopes: ['otp:read'],
              expires_at: null,
              revoked_at: null,
              last_used_at: null,
            },
          ],
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          items: [
            {
              id: 'w1',
              url: 'https://hook.example/in',
              events: ['message.received'],
              include_otp: false,
              enabled: true,
              disabled_reason: null,
              created_at: '2026-12-29T00:00:00Z',
            },
          ],
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          items: [
            {
              id: 'd1',
              event_type: 'message.received',
              status: 'pending',
              attempts: 1,
              http_status: null,
              last_error_code: null,
            },
          ],
        }),
      )

    const sessions = await mailforgeApi.listSessions()
    expect(sessions).toHaveLength(1)
    expect(sessions[0].is_current).toBe(true)

    const keys = await mailforgeApi.listApiKeys()
    expect(keys[0].prefix).toBe('mf_live_abcd1234')

    const hooks = await mailforgeApi.listWebhooks()
    expect(hooks[0].url).toBe('https://hook.example/in')
    expect(hooks[0].deliveries?.[0].status).toBe('pending')
    expect(hooks[0].deliveries?.[0].delivered).toBe(false)
  })

  it('maps created api key plaintext from `key` and webhook secret from create', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        jsonResponse(
          {
            id: 'k1',
            name: 'ci',
            key: 'mf_live_secretvalue',
            key_prefix: 'mf_live_secretva',
            scopes: [],
            expires_at: null,
          },
          201,
        ),
      )
      .mockResolvedValueOnce(
        jsonResponse(
          {
            id: 'w1',
            url: 'https://hook.example/in',
            events: [],
            include_otp: false,
            enabled: true,
            created_at: '2026-12-29T00:00:00Z',
            signing_secret: 'whsec_abc',
          },
          201,
        ),
      )
    const key = await mailforgeApi.createApiKey({ name: 'ci', scopes: [] })
    expect(key.plaintext_key).toBe('mf_live_secretvalue')
    const hook = await mailforgeApi.createWebhook({
      url: 'https://hook.example/in',
      events: ['message.received'],
      include_otp: false,
    })
    expect(hook.signing_secret).toBe('whsec_abc')
  })

  it('routes temporary aliases to /temporary-inboxes and filters q client-side', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({
        items: [
          { id: 't1', address: 'abc@temp.example', kind: 'temporary', status: 'active' },
          { id: 't2', address: 'xyz@temp.example', kind: 'temporary', status: 'active', notes: 'bank' },
        ],
      }),
    )
    const page = await mailforgeApi.listAliases({ kind: 'temporary', q: 'bank' })
    expect(String(fetchSpy.mock.calls[0][0])).toBe('/api/v1/temporary-inboxes')
    expect(page.items).toHaveLength(1)
    expect(page.items[0].id).toBe('t2')
    expect(page.items[0].message_count).toBeNull()
  })

  it('sends unread as its own query param, not as a folder', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse({ items: [], next_cursor: null }))
    await mailforgeApi.listMessages({ folder: 'unread' })
    const url = String(fetchSpy.mock.calls[0][0])
    expect(url).toContain('unread=true')
    expect(url).not.toContain('folder=unread')
  })

  it('returns null when wait-for-otp times out with detected:false', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({ detected: false, code: null, confidence: 0, status: 'none' }),
    )
    await expect(mailforgeApi.waitForOtp('t1', 1)).resolves.toBeNull()
    expect(normalizeOtp({ detected: true, code: '123456', status: 'confirmed' })?.code).toBe(
      '123456',
    )
  })

  it('normalizes a real Core message detail (html_sanitized, mime_type, sha256_hex)', () => {
    const detail = normalizeMessageDetail(
      {
        id: 'm1',
        alias_id: 'a1',
        sender_address: 'noreply@bank.example',
        sender_domain: 'bank.example',
        recipient: 'shop@example.com',
        subject: 'Code',
        folder: 'inbox',
        is_read: false,
        leak_flagged: true,
        spf_result: 'pass',
        dkim_result: 'fail',
        dmarc_result: 'none',
        received_at: '2026-12-29T00:00:00Z',
        text_plain: 'hi',
        html_sanitized: '<p>hi</p>',
        remote_images_blocked: 2,
        tracking_params_stripped: 1,
        link_mismatches: [{ href: 'https://evil.example' }],
        trust_warnings: ['Reply-To domain differs'],
        attachments: [
          {
            id: 'att1',
            filename: 'doc.pdf',
            mime_type: 'application/pdf',
            size_bytes: 10,
            sha256_hex: 'abcdef0123456789',
          },
        ],
      },
      { detected: true, code: '654321', status: 'possible', confidence: 0.6, message_id: 'm1' },
    )
    expect(detail.sender).toBe('noreply@bank.example')
    expect(detail.alias_address).toBe('shop@example.com')
    expect(detail.html_body).toBe('<p>hi</p>')
    expect(detail.trust_status).toBe('danger')
    expect(detail.trust.dkim).toBe('fail')
    expect(detail.trust.link_mismatch_count).toBe(1)
    expect(detail.trust.reply_to_mismatch).toBe(true)
    expect(detail.attachments[0].content_type).toBe('application/pdf')
    expect(detail.attachments[0].sha256).toBe('abcdef0123456789')
    expect(detail.attachments[0].download_url).toBe(
      '/api/v1/messages/m1/attachments/att1',
    )
    expect(detail.otp?.code).toBe('654321')
    expect(detail.blocked_remote_images_count).toBe(2)
  })

  it('composes the admin overview from the four Core endpoints', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        jsonResponse({
          users_count: 3,
          aliases_count: 9,
          tombstones_count: 2,
          open_abuse_reports: 1,
          kill_switches: { signups_paused: false, temp_inboxes_paused: true, paused_domains: [] },
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          items: [
            { id: 'u1', email: 'a@example.com', is_active: false, is_verified: true, is_admin: false, display_name: null },
          ],
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          items: [
            { id: 'r1', reported_address: 'x@example.com', category: 'spam', status: 'open', created_at: '2026-12-29T00:00:00Z' },
          ],
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          items: [
            { id: 'l1', actor_type: 'admin', action: 'user.suspend', target_type: 'user', target_id: 'u1', created_at: '2026-12-29T00:00:00Z' },
          ],
        }),
      )
    const admin = await mailforgeApi.getAdminOverview()
    expect(admin.users_count).toBe(3)
    expect(admin.users[0].status).toBe('suspended')
    expect(admin.abuse_reports[0].target_address).toBe('x@example.com')
    expect(admin.audit_logs[0].target).toBe('user:u1')
    expect(admin.kill_switches.temp_inboxes_paused).toBe(true)
  })

  it('reports partial bulk failures instead of failing the whole batch', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse({ ok: true }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ title: 'Not Found', status: 404, detail: 'gone' }), {
          status: 404,
          headers: { 'content-type': 'application/problem+json' },
        }),
      )
    const result = await mailforgeApi.bulkUpdateMessages(['m1', 'm2'], 'read')
    expect(result).toEqual({ succeeded: 1, failed: 1 })
  })

  it('surfaces Core 422 field errors and tolerates empty 200 bodies', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            title: 'Validation Error',
            status: 422,
            detail: 'Request validation failed.',
            errors: [{ loc: ['body', 'password'], msg: 'String should have at least 12 characters', type: 'string_too_short' }],
          }),
          { status: 422, headers: { 'content-type': 'application/problem+json' } },
        ),
      )
      .mockResolvedValueOnce(new Response('', { status: 200 }))
    await expect(apiFetch('/auth/register', { method: 'POST', body: '{}' })).rejects.toThrow(
      /password: String should have at least 12/,
    )
    await expect(apiFetch('/auth/logout', { method: 'POST' })).resolves.toBeUndefined()
  })

  it('sends recovery codes as recovery_code when disabling TOTP', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => jsonResponse({ totp_enabled: false }))
    await mailforgeApi.disableTotp('ABCD-EFGH-IJKL')
    await mailforgeApi.disableTotp('123456')
    expect(JSON.parse(String(fetchSpy.mock.calls[0][1]?.body))).toEqual({
      recovery_code: 'ABCD-EFGH-IJKL',
    })
    expect(JSON.parse(String(fetchSpy.mock.calls[1][1]?.body))).toEqual({ code: '123456' })
  })
})

describe('sanitizer gaps', () => {
  it('blocks remote candidates anywhere in picture source srcset and strips ping', () => {
    const html =
      '<picture><source srcset="/local.png 1x, https://tracker.example/x.png 2x"><img src="/local.png" alt="x"></picture>' +
      '<a href="https://example.com" ping="https://tracker.example/ping">go</a>' +
      '<video poster="https://tracker.example/poster.png"></video>'
    const result = sanitizeEmailHtml(html)
    expect(result.html).not.toContain('tracker.example')
    expect(result.html).not.toContain('ping=')
    expect(result.blockedRemoteImages).toBeGreaterThanOrEqual(2)
  })
})
