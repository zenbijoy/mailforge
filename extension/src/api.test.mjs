import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildCreateAliasPayload,
  buildCreateTempInboxPayload,
  createRandomAlias,
  createTempInbox24h,
  extractSafeHostname,
  originPatternForBaseUrl,
  parseProblemError,
  sanitizeRecentList,
  validateApiKey,
  validateBaseUrl,
} from './api.ts'

test('validateBaseUrl allows HTTPS and localhost HTTP only, rejects credentials and insecure hosts', () => {
  assert.equal(validateBaseUrl('https://api.mailforge.example/'), 'https://api.mailforge.example')
  assert.equal(validateBaseUrl('http://localhost:8000/'), 'http://localhost:8000')
  assert.equal(validateBaseUrl('http://127.0.0.1:8000'), 'http://127.0.0.1:8000')

  assert.throws(() => validateBaseUrl('http://api.mailforge.example'), /HTTPS/i)
  assert.throws(() => validateBaseUrl('https://user:pass@api.mailforge.example'), /credentials/i)
  assert.throws(() => validateBaseUrl('javascript:alert(1)'), /HTTPS/i)
  assert.throws(() => validateBaseUrl(''), /required/i)
})

test('validateApiKey enforces mf_live_ prefix', () => {
  assert.equal(validateApiKey('  mf_live_1234567890abcdef  '), 'mf_live_1234567890abcdef')
  assert.throws(() => validateApiKey('sk_test_1234567890abcdef'), /mf_live_/i)
  assert.throws(() => validateApiKey('mf_live_short'), /mf_live_/i)
})

test('extractSafeHostname keeps hostname only and drops paths/queries/internal schemes', () => {
  assert.equal(
    extractSafeHostname('https://Accounts.Example.com/login?token=secret#frag'),
    'accounts.example.com',
  )
  assert.equal(extractSafeHostname('http://localhost:3000/signup'), 'localhost')
  assert.equal(extractSafeHostname('chrome://extensions'), undefined)
  assert.equal(extractSafeHostname('about:blank'), undefined)
  assert.equal(extractSafeHostname(null), undefined)
})

test('buildCreateAliasPayload and buildCreateTempInboxPayload match OpenAPI contract', () => {
  assert.deepEqual(buildCreateAliasPayload({ notes: 'example.com' }), { notes: 'example.com' })
  assert.deepEqual(
    buildCreateAliasPayload({ localPart: 'shop', notes: 'shop.example' }),
    { local_part: 'shop', notes: 'shop.example' },
  )
  assert.deepEqual(buildCreateTempInboxPayload({ notes: 'example.com' }), {
    ttl_seconds: 86_400,
    notes: 'example.com',
  })
  assert.equal(buildCreateTempInboxPayload({ ttlSeconds: 60 }).ttl_seconds, 300)
})

test('createRandomAlias and createTempInbox24h send exact headers/payloads and redact errors', async () => {
  const calls = []
  const mockFetch = async (url, init) => {
    calls.push({ url, init })
    return new Response(
      JSON.stringify({ id: 'id-1', address: 'abc12345@example.com' }),
      { status: 201, headers: { 'content-type': 'application/json' } },
    )
  }

  const config = {
    baseUrl: 'https://api.mailforge.example',
    apiKey: 'mf_live_supersecret123456',
  }

  const alias = await createRandomAlias({ config, hostname: 'github.com', fetchImpl: mockFetch })
  assert.equal(alias.address, 'abc12345@example.com')
  assert.equal(alias.kind, 'permanent')
  assert.equal(calls[0].url, 'https://api.mailforge.example/api/v1/aliases')
  assert.equal(calls[0].init.headers.Authorization, `Bearer ${config.apiKey}`)
  assert.deepEqual(JSON.parse(calls[0].init.body), { notes: 'github.com' })
  assert.ok(!('local_part' in JSON.parse(calls[0].init.body)))

  const temp = await createTempInbox24h({ config, hostname: 'service.example', fetchImpl: mockFetch })
  assert.equal(temp.kind, 'temporary')
  assert.equal(calls[1].url, 'https://api.mailforge.example/api/v1/temporary-inboxes')
  assert.deepEqual(JSON.parse(calls[1].init.body), { ttl_seconds: 86_400, notes: 'service.example' })

  const failingFetch = async () =>
    new Response(
      JSON.stringify({ title: 'Unauthorized', detail: `Bad key ${config.apiKey}` }),
      { status: 401, headers: { 'content-type': 'application/problem+json' } },
    )

  await assert.rejects(
    () => createRandomAlias({ config, fetchImpl: failingFetch }),
    (err) => {
      assert.ok(!err.message.includes(config.apiKey), 'API key must be redacted from errors')
      assert.ok(err.message.includes('[REDACTED]'))
      return true
    },
  )
})

test('parseProblemError handles problem+json and plain HTTP fallback', () => {
  assert.equal(
    parseProblemError(
      409,
      'Conflict',
      'application/problem+json',
      JSON.stringify({ title: 'Conflict', detail: 'Address already exists' }),
    ),
    'Address already exists',
  )
  assert.equal(parseProblemError(502, 'Bad Gateway', 'text/plain', 'oops'), 'HTTP 502: Bad Gateway')
})

test('validateBaseUrl strips a pasted /api/v1 suffix and origin pattern is exact-origin', () => {
  assert.equal(validateBaseUrl('https://api.example.com/api/v1/'), 'https://api.example.com')
  assert.equal(validateBaseUrl('https://api.example.com/mailforge/api/v1'), 'https://api.example.com/mailforge')
  assert.equal(originPatternForBaseUrl('https://api.example.com:8443/api/v1'), 'https://api.example.com/*')
  // Match patterns cannot contain a port; hostname-only matches any port.
  assert.equal(originPatternForBaseUrl('http://localhost:8000'), 'http://localhost/*')
  assert.equal(originPatternForBaseUrl('https://api.example.com:8443'), 'https://api.example.com/*')
  assert.equal(originPatternForBaseUrl('http://[::1]:8000'), 'http://[::1]/*')
  assert.throws(() => validateApiKey('mf_live_has spaces in it ok'), /mf_live_/i)
})

test('parseProblemError handles array detail and postJson rejects bad shapes/timeouts', async () => {
  assert.equal(
    parseProblemError(422, 'Unprocessable', 'application/problem+json',
      JSON.stringify({ detail: [{ msg: 'ttl too large' }] })),
    'ttl too large',
  )
  const config = { baseUrl: 'https://api.example.com', apiKey: 'mf_live_1234567890abcdef' }
  await assert.rejects(
    () => createRandomAlias({ config, fetchImpl: async () => new Response('<html>nope</html>', { status: 200 }) }),
    /non-JSON/i,
  )
  await assert.rejects(
    () => createRandomAlias({ config, fetchImpl: async () => new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } }) }),
    /did not include an alias/i,
  )
  const timeoutFetch = async () => { const e = new Error('timed out'); e.name = 'TimeoutError'; throw e }
  await assert.rejects(
    () => createRandomAlias({ config, fetchImpl: timeoutFetch }),
    /timed out after 15s/i,
  )
  const downFetch = async () => { throw new TypeError('Failed to fetch') }
  await assert.rejects(
    () => createRandomAlias({ config, fetchImpl: downFetch }),
    /Could not reach/i,
  )
})

test('parseProblemError surfaces Core 422 errors[] field messages', () => {
  assert.equal(
    parseProblemError(422, 'Unprocessable', 'application/problem+json',
      JSON.stringify({
        detail: 'Request validation failed.',
        errors: [{ loc: ['body', 'ttl_seconds'], msg: 'Input should be less than or equal to 604800' }],
      })),
    'ttl_seconds: Input should be less than or equal to 604800',
  )
})

test('sanitizeRecentList drops malformed stored records and coerces fields', () => {
  const out = sanitizeRecentList([
    { id: '1', address: 'a@x.example', kind: 'temporary', note: { evil: true }, expiresAt: 42 },
    { id: 2, address: 'b@x.example' },
    null,
    'junk',
    { id: '3', address: 'c@x.example', kind: 'weird', note: 'ok' },
  ])
  assert.equal(out.length, 2)
  assert.equal(out[0].note, undefined)
  assert.equal(out[0].expiresAt, null)
  assert.equal(out[1].kind, 'permanent')
  assert.deepEqual(sanitizeRecentList('nope'), [])
})

test('create calls pass through a caller idempotency key for safe retries', async () => {
  const seen = []
  const fetchImpl = async (url, init) => {
    seen.push(init.headers['Idempotency-Key'])
    return new Response(JSON.stringify({ id: 'a1', address: 'x@x.example' }), {
      status: 201,
      headers: { 'content-type': 'application/json' },
    })
  }
  const config = { baseUrl: 'https://api.example.com', apiKey: 'mf_live_1234567890abcdef' }
  await createRandomAlias({ config, fetchImpl, idempotencyKey: 'retry-key-1' })
  await createTempInbox24h({ config, fetchImpl, idempotencyKey: 'retry-key-1' })
  assert.deepEqual(seen, ['retry-key-1', 'retry-key-1'])
})
