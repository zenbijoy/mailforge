import { afterEach, describe, expect, it, vi } from 'vitest'
import { ApiError, apiFetch, mailforgeApi, setCsrfToken } from '../api'

describe('api client', () => {
  afterEach(() => {
    setCsrfToken(null)
    vi.restoreAllMocks()
  })

  it('attaches credentials: include and X-CSRF-Token on mutating requests', async () => {
    setCsrfToken('csrf-secret-token')
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    )

    const result = await apiFetch<{ ok: boolean }>('/aliases', {
      method: 'POST',
      body: JSON.stringify({ local_part: 'shop' }),
      idempotencyKey: 'idem-123',
    })

    expect(result).toEqual({ ok: true })
    expect(fetchSpy).toHaveBeenCalledTimes(1)
    const [url, init] = fetchSpy.mock.calls[0]
    expect(url).toBe('/api/v1/aliases')
    expect(init?.credentials).toBe('include')
    const headers = init?.headers as Record<string, string>
    expect(headers['X-CSRF-Token']).toBe('csrf-secret-token')
    expect(headers['Idempotency-Key']).toBe('idem-123')
  })

  it('does not attach X-CSRF-Token on GET requests', async () => {
    setCsrfToken('csrf-secret-token')
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ items: [] }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    )

    await apiFetch('/messages')
    const headers = fetchSpy.mock.calls[0][1]?.headers as Record<string, string>
    expect(headers['X-CSRF-Token']).toBeUndefined()
  })

  it('parses RFC 9457 application/problem+json errors', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          type: 'https://mailforge.dev/problems/not-found',
          title: 'Not Found',
          status: 404,
          detail: 'Alias does not exist',
          code: 'alias_not_found',
        }),
        {
          status: 404,
          headers: { 'content-type': 'application/problem+json' },
        },
      ),
    )

    await expect(apiFetch('/aliases/missing')).rejects.toMatchObject({
      name: 'ApiError',
      status: 404,
      message: 'Alias does not exist',
      problem: {
        title: 'Not Found',
        status: 404,
        code: 'alias_not_found',
      },
    })

    try {
      vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
        new Response('', { status: 429, statusText: 'Too Many Requests' }),
      )
      await apiFetch('/otps')
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError)
      expect((err as ApiError).status).toBe(429)
    }
  })

  it('sends OpenAPI-aligned payloads for register, alias, burn, rules, webhooks, kill switches, and bulk message actions', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(
      async () =>
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    )

    await mailforgeApi.register({
      email: 'a@example.com',
      password: 'a-very-long-password',
      display_name: 'Alice',
      invite_code: 'INV-1',
    })
    await mailforgeApi.createAlias({ domain: 'example.com', local_part: 'shop', notes: 'n' })
    await mailforgeApi.burnAlias('al-1', true, true)
    await mailforgeApi.createSenderRule('al-1', {
      match_field: 'sender_domain',
      match_pattern: 'spam.example',
      action: 'spam',
      priority: 50,
    })
    await mailforgeApi.createWebhook({
      url: 'https://hook.example/in',
      events: ['otp.detected'],
      include_otp: false,
    })
    await mailforgeApi.updateKillSwitches({
      signups_paused: true,
      temp_inboxes_paused: false,
      paused_domains: ['temp.example'],
    })
    await mailforgeApi.bulkUpdateMessages(['m-1', 'm-2'], 'archive')
    await mailforgeApi.bulkUpdateMessages(['m-3'], 'delete')

    const calls = fetchSpy.mock.calls.map(([url, init]) => ({
      url: String(url),
      method: init?.method,
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    }))

    expect(calls[0]).toMatchObject({
      url: '/api/v1/auth/register',
      body: { email: 'a@example.com', password: 'a-very-long-password', display_name: 'Alice', invite_code: 'INV-1' },
    })
    expect(calls[0].body).not.toHaveProperty('recovery_email')

    expect(calls[1]).toMatchObject({
      url: '/api/v1/aliases',
      body: { domain: 'example.com', local_part: 'shop', notes: 'n' },
    })
    expect(calls[1].body).not.toHaveProperty('mode')

    expect(calls[2]).toMatchObject({
      url: '/api/v1/aliases/al-1/burn',
      body: { replace: true, tombstone: true },
    })

    expect(calls[3]).toMatchObject({
      url: '/api/v1/aliases/al-1/rules',
      body: { match_field: 'sender_domain', match_pattern: 'spam.example', action: 'spam', priority: 50 },
    })

    expect(calls[4]).toMatchObject({
      url: '/api/v1/webhooks',
      body: { url: 'https://hook.example/in', events: ['otp.detected'], include_otp: false },
    })
    expect(calls[4].body).not.toHaveProperty('description')

    expect(calls[5]).toMatchObject({
      url: '/api/v1/admin/kill-switches',
      body: { signups_paused: true, temp_inboxes_paused: false, paused_domains: ['temp.example'] },
    })

    expect(calls[6]).toMatchObject({
      url: '/api/v1/messages/m-1',
      method: 'PATCH',
      body: { folder: 'archived', is_archived: true },
    })
    expect(calls[7]).toMatchObject({
      url: '/api/v1/messages/m-2',
      method: 'PATCH',
      body: { folder: 'archived', is_archived: true },
    })
    expect(calls[8]).toMatchObject({
      url: '/api/v1/messages/m-3',
      method: 'DELETE',
    })
  })
})
