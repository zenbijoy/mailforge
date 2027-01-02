import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  filenameFromContentDisposition,
  isSseKeepalive,
  mailforgeApi,
  normalizeUser,
  sanitizeDownloadFilename,
  sseReconnectDelay,
} from '../api'
import { applicationServerKeyMatches } from '../push'

const USER = {
  id: 'u1',
  email: 'a@example.com',
  is_admin: false,
  is_verified: true,
  display_name: null,
  locale: 'en',
  created_at: '2027-01-01T00:00:00Z',
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': status >= 400 ? 'application/problem+json' : 'application/json' },
  })
}

describe('round2 dashboard contracts', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('login returns a session for a UserMe body and rejects unexpected shapes', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(jsonResponse(USER))
    const ok = await mailforgeApi.login('a@example.com', 'pw')
    expect(ok.kind).toBe('session')
    if (ok.kind === 'session') expect(ok.user.email).toBe('a@example.com')

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(jsonResponse({ message: 'hi' }))
    await expect(mailforgeApi.login('a@example.com', 'pw')).rejects.toThrow(/Unexpected/)
    expect(normalizeUser({ message: 'hi' })).toBeNull()
  })

  it('login feature-detects MFA challenges in 200 and problem+json bodies', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse({ mfa_required: true, challenge_token: 'chal-1' }),
    )
    expect(await mailforgeApi.login('a@example.com', 'pw')).toEqual({
      kind: 'mfa',
      challengeToken: 'chal-1',
    })

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse(
        {
          title: 'MFA Required',
          status: 401,
          code: 'mfa_required',
          detail: 'Enter your verification code.',
          challenge_token: 'chal-2',
        },
        401,
      ),
    )
    expect(await mailforgeApi.login('a@example.com', 'pw')).toEqual({
      kind: 'mfa',
      challengeToken: 'chal-2',
    })

    // Wrong password is not an MFA challenge.
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse({ title: 'Unauthorized', status: 401, detail: 'Invalid credentials.' }, 401),
    )
    await expect(mailforgeApi.login('a@example.com', 'bad')).rejects.toThrow(/Invalid/)
  })

  it('completeMfaLogin uses the challenge route, falls back on 404, never retries a wrong code', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse(USER))
    const user = await mailforgeApi.completeMfaLogin({
      email: 'a@example.com',
      password: 'pw',
      code: '123456',
      challengeToken: 'chal-1',
    })
    expect(user.email).toBe('a@example.com')
    expect(fetchSpy.mock.calls[0][0]).toBe('/api/v1/auth/login/mfa')
    expect(JSON.parse(fetchSpy.mock.calls[0][1]?.body as string)).toEqual({
      challenge_token: 'chal-1',
      code: '123456',
    })

    // Route missing (older Core): fall through to login+mfa_code.
    const fetchSpy2 = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse({ title: 'Not Found', status: 404 }, 404))
      .mockResolvedValueOnce(jsonResponse({ title: 'Not Found', status: 404 }, 404))
      .mockResolvedValueOnce(jsonResponse(USER))
    await mailforgeApi.completeMfaLogin({
      email: 'a@example.com',
      password: 'pw',
      code: '123456',
      challengeToken: 'chal-1',
    })
    const lastBody = JSON.parse(
      fetchSpy2.mock.calls[fetchSpy2.mock.calls.length - 1][1]?.body as string,
    )
    expect(lastBody).toEqual({ email: 'a@example.com', password: 'pw', mfa_code: '123456' })

    // Wrong code (401): exactly one attempt, no fall-through burning attempts.
    const fetchSpy3 = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse({ title: 'Unauthorized', status: 401, detail: 'Bad code' }, 401))
    await expect(
      mailforgeApi.completeMfaLogin({
        email: 'a@example.com',
        password: 'pw',
        code: '000000',
        challengeToken: 'chal-1',
      }),
    ).rejects.toThrow(/Bad code/)
    expect(fetchSpy3).toHaveBeenCalledTimes(1)
  })

  it('completeMfaLogin routes recovery codes to recovery_code', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(jsonResponse(USER))
    await mailforgeApi.completeMfaLogin({
      email: 'a@example.com',
      password: 'pw',
      code: 'ABCD-EFGH',
      challengeToken: 'chal-1',
    })
    expect(JSON.parse(fetchSpy.mock.calls[0][1]?.body as string)).toEqual({
      challenge_token: 'chal-1',
      recovery_code: 'ABCD-EFGH',
    })
  })

  it('register omits empty invite/display-name fields, sends a real invite code', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => jsonResponse({ message: 'ok' }, 201))
    await mailforgeApi.register({ email: 'a@example.com', password: 'pw', invite_code: '  ' })
    expect(JSON.parse(fetchSpy.mock.calls[0][1]?.body as string)).toEqual({
      email: 'a@example.com',
      password: 'pw',
    })
    await mailforgeApi.register({
      email: 'a@example.com',
      password: 'pw',
      invite_code: ' INV-9 ',
      display_name: ' Bijoy ',
    })
    expect(JSON.parse(fetchSpy.mock.calls[1][1]?.body as string)).toEqual({
      email: 'a@example.com',
      password: 'pw',
      display_name: 'Bijoy',
      invite_code: 'INV-9',
    })
  })

  it('deleteAccount sends password re-auth, falls through on shape errors only', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse({ deleted: true }))
    await mailforgeApi.deleteAccount('pw')
    expect(fetchSpy.mock.calls[0][0]).toBe('/api/v1/account')
    expect(fetchSpy.mock.calls[0][1]?.method).toBe('DELETE')
    expect(JSON.parse(fetchSpy.mock.calls[0][1]?.body as string)).toEqual({ password: 'pw' })

    // 422 unknown-field -> current_password variant.
    const fetchSpy2 = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse({ title: 'Validation', status: 422 }, 422))
      .mockResolvedValueOnce(jsonResponse({ deleted: true }))
    await mailforgeApi.deleteAccount('pw')
    expect(JSON.parse(fetchSpy2.mock.calls[1][1]?.body as string)).toEqual({
      current_password: 'pw',
    })

    // Wrong password (403): no retry.
    const fetchSpy3 = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(
        jsonResponse({ title: 'Forbidden', status: 403, detail: 'Password incorrect' }, 403),
      )
    await expect(mailforgeApi.deleteAccount('bad')).rejects.toThrow(/Password incorrect/)
    expect(fetchSpy3).toHaveBeenCalledTimes(1)
  })

  it('downloadAttachment surfaces 501 in-page and sanitizes filenames', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse(
        { title: 'Attachment Content Unavailable', status: 501, detail: 'not stored' },
        501,
      ),
    )
    await expect(
      mailforgeApi.downloadAttachment({
        download_url: '/api/v1/messages/m1/attachments/a1',
        filename: 'x.pdf',
      }),
    ).rejects.toMatchObject({ status: 501 })

    expect(sanitizeDownloadFilename('../../etc/passwd')).toBe('_.._etc_passwd')
    expect(sanitizeDownloadFilename('...')).toBe('attachment')
    expect(filenameFromContentDisposition('attachment; filename="report.pdf"')).toBe('report.pdf')
    expect(
      filenameFromContentDisposition("attachment; filename*=UTF-8''r%C3%A9port.pdf"),
    ).toBe('réport.pdf')
    expect(filenameFromContentDisposition(null)).toBeNull()
  })

  it('SSE reconnect backoff is exponential and capped; keepalives are identified', () => {
    expect(sseReconnectDelay(0)).toBe(1000)
    expect(sseReconnectDelay(1)).toBe(2000)
    expect(sseReconnectDelay(3)).toBe(8000)
    expect(sseReconnectDelay(20)).toBe(30_000)
    expect(isSseKeepalive('connected')).toBe(true)
    expect(isSseKeepalive('heartbeat')).toBe(true)
    expect(isSseKeepalive('message.received')).toBe(false)
    expect(isSseKeepalive('otp.detected')).toBe(false)
  })

  it('push applicationServerKeyMatches detects VAPID rotation', () => {
    const key = new Uint8Array([1, 2, 3])
    const sub = { options: { applicationServerKey: new Uint8Array([1, 2, 3]).buffer } }
    expect(applicationServerKeyMatches(sub as never, key)).toBe(true)
    const rotated = { options: { applicationServerKey: new Uint8Array([9, 9, 9]).buffer } }
    expect(applicationServerKeyMatches(rotated as never, key)).toBe(false)
    expect(applicationServerKeyMatches({ options: {} } as never, key)).toBe(false)
  })
})
