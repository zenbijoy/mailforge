export interface ExtensionConfig {
  baseUrl: string
  apiKey: string
}

export interface CreatedAliasRecord {
  id: string
  address: string
  kind: 'permanent' | 'temporary'
  note?: string
  createdAt: string
}

export interface CreateAliasRequestPayload {
  local_part?: string
  domain?: string
  notes?: string
}

export interface CreateTempInboxRequestPayload {
  ttl_seconds: number
  local_part?: string
  notes?: string
}

export interface ApiResponseAlias {
  id: string
  address: string
  expires_at?: string | null
}

const LOCALHOST_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]'])
export const DEFAULT_TEMP_TTL_SECONDS = 86_400

export function validateBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim()
  if (!trimmed) {
    throw new Error('MailForge Base URL is required.')
  }
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    throw new Error('Enter a valid URL (e.g. https://api.example.com).')
  }
  if (parsed.username || parsed.password) {
    throw new Error('Base URL must not contain embedded credentials.')
  }
  const isHttps = parsed.protocol === 'https:'
  const isLocalHttp = parsed.protocol === 'http:' && LOCALHOST_HOSTS.has(parsed.hostname.toLowerCase())
  if (!isHttps && !isLocalHttp) {
    throw new Error('Base URL must use HTTPS (HTTP is allowed only for localhost/127.0.0.1).')
  }
  return `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '')
}

export function validateApiKey(rawKey: string): string {
  const trimmed = rawKey.trim()
  if (!trimmed || !trimmed.startsWith('mf_live_') || trimmed.length < 16) {
    throw new Error('Enter a valid scoped API key starting with mf_live_.')
  }
  return trimmed
}

/**
 * Extracts only the safe lowercase hostname from an active tab URL.
 * Never returns query strings, paths, hashes, or non-http(s) URLs.
 */
export function extractSafeHostname(tabUrl: string | null | undefined): string | undefined {
  if (!tabUrl) return undefined
  try {
    const parsed = new URL(tabUrl)
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return undefined
    const host = parsed.hostname.trim().toLowerCase()
    return host || undefined
  } catch {
    return undefined
  }
}

export function buildCreateAliasPayload(options?: {
  localPart?: string
  notes?: string
}): CreateAliasRequestPayload {
  const payload: CreateAliasRequestPayload = {}
  if (options?.localPart && options.localPart.trim()) {
    payload.local_part = options.localPart.trim()
  }
  if (options?.notes && options.notes.trim()) {
    payload.notes = options.notes.trim().slice(0, 1000)
  }
  return payload
}

export function buildCreateTempInboxPayload(options?: {
  ttlSeconds?: number
  notes?: string
}): CreateTempInboxRequestPayload {
  const ttl = options?.ttlSeconds ?? DEFAULT_TEMP_TTL_SECONDS
  const payload: CreateTempInboxRequestPayload = {
    ttl_seconds: Math.max(300, Math.min(7 * 86_400, Math.round(ttl))),
  }
  if (options?.notes && options.notes.trim()) {
    payload.notes = options.notes.trim().slice(0, 500)
  }
  return payload
}

export function parseProblemError(
  status: number,
  statusText: string,
  contentType: string,
  bodyText: string,
): string {
  if (contentType.includes('application/problem+json') || contentType.includes('application/json')) {
    try {
      const parsed = JSON.parse(bodyText) as { detail?: string; title?: string }
      if (parsed.detail) return String(parsed.detail)
      if (parsed.title) return String(parsed.title)
    } catch {
      // Fallback to HTTP status below.
    }
  }
  return statusText ? `HTTP ${status}: ${statusText}` : `HTTP ${status}`
}

function makeIdempotencyKey(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID()
  }
  return `mf-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`
}

async function postJson<T>(
  config: ExtensionConfig,
  path: string,
  payload: unknown,
  fetchImpl: typeof fetch = fetch,
): Promise<T> {
  const baseUrl = validateBaseUrl(config.baseUrl)
  const apiKey = validateApiKey(config.apiKey)
  const response = await fetchImpl(`${baseUrl}${path}`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      Accept: 'application/json, application/problem+json',
      'Content-Type': 'application/json',
      'Idempotency-Key': makeIdempotencyKey(),
    },
    body: JSON.stringify(payload),
  })

  if (!response.ok) {
    const bodyText = await response.text().catch(() => '')
    const message = parseProblemError(
      response.status,
      response.statusText,
      response.headers.get('content-type') || '',
      bodyText,
    )
    // Never include API key material in thrown error messages.
    throw new Error(message.replaceAll(apiKey, '[REDACTED]'))
  }

  return (await response.json()) as T
}

export async function createRandomAlias(options: {
  config: ExtensionConfig
  hostname?: string
  fetchImpl?: typeof fetch
}): Promise<CreatedAliasRecord> {
  const payload = buildCreateAliasPayload({ notes: options.hostname })
  const data = await postJson<ApiResponseAlias>(
    options.config,
    '/api/v1/aliases',
    payload,
    options.fetchImpl,
  )
  return {
    id: data.id,
    address: data.address,
    kind: 'permanent',
    note: options.hostname,
    createdAt: new Date().toISOString(),
  }
}

export async function createTempInbox24h(options: {
  config: ExtensionConfig
  hostname?: string
  ttlSeconds?: number
  fetchImpl?: typeof fetch
}): Promise<CreatedAliasRecord> {
  const payload = buildCreateTempInboxPayload({
    ttlSeconds: options.ttlSeconds ?? DEFAULT_TEMP_TTL_SECONDS,
    notes: options.hostname,
  })
  const data = await postJson<ApiResponseAlias>(
    options.config,
    '/api/v1/temporary-inboxes',
    payload,
    options.fetchImpl,
  )
  return {
    id: data.id,
    address: data.address,
    kind: 'temporary',
    note: options.hostname,
    createdAt: new Date().toISOString(),
  }
}
