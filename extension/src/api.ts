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
  expiresAt?: string | null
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
  // Accept a pasted API root ("https://host/api/v1") without doubling the
  // prefix when posting to /api/v1/aliases.
  const path = parsed.pathname.replace(/\/+$/, '').replace(/\/api\/v1$/, '')
  return `${parsed.origin}${path}`
}

/**
 * Match pattern for the exact origin the user configured, for use with
 * chrome.permissions.request (optional host permission, granted per-origin
 * by the user — never a blanket <all_urls>).
 */
export function originPatternForBaseUrl(rawUrl: string): string {
  const base = validateBaseUrl(rawUrl)
  const parsed = new URL(base)
  // Chrome match patterns cannot contain a port: "http://localhost:8000/*"
  // is invalid and permissions.request rejects it, so a local Core on
  // :8000 could never be granted. Hostname-only patterns match any port.
  return `${parsed.protocol}//${parsed.hostname}/*`
}

export function validateApiKey(rawKey: string): string {
  const trimmed = rawKey.trim()
  if (
    !trimmed ||
    !trimmed.startsWith('mf_live_') ||
    trimmed.length < 16 ||
    !/^mf_live_[A-Za-z0-9_-]+$/.test(trimmed)
  ) {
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
      const parsed = JSON.parse(bodyText) as {
        detail?: unknown
        title?: string
        errors?: unknown
      }
      // Core 422s: detail is generic, field specifics live in errors[].
      if (Array.isArray(parsed.errors)) {
        const first = parsed.errors[0] as { loc?: unknown; msg?: unknown } | undefined
        if (first && typeof first.msg === 'string') {
          const loc = Array.isArray(first.loc)
            ? first.loc.filter((part) => part !== 'body').join('.')
            : ''
          return loc ? `${loc}: ${first.msg}` : first.msg
        }
      }
      if (typeof parsed.detail === 'string' && parsed.detail) return parsed.detail
      if (Array.isArray(parsed.detail)) {
        const first = parsed.detail[0] as { msg?: unknown } | undefined
        if (first && typeof first.msg === 'string') return first.msg
      }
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
  idempotencyKey?: string,
): Promise<T> {
  const baseUrl = validateBaseUrl(config.baseUrl)
  const apiKey = validateApiKey(config.apiKey)
  let response: Response
  try {
    response = await fetchImpl(`${baseUrl}${path}`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        Accept: 'application/json, application/problem+json',
        'Content-Type': 'application/json',
        'Idempotency-Key': idempotencyKey || makeIdempotencyKey(),
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(15_000),
    })
  } catch (err) {
    if (err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError')) {
      throw new Error('Request timed out after 15s. Check the Base URL and your connection.')
    }
    throw new Error(
      'Could not reach the MailForge server. Check the Base URL, your connection, and that host access was granted.',
    )
  }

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

  let data: unknown
  try {
    data = await response.json()
  } catch {
    throw new Error('Server returned a non-JSON response. Check the Base URL.')
  }
  const record = data as Partial<ApiResponseAlias> | null
  if (!record || typeof record.id !== 'string' || typeof record.address !== 'string') {
    throw new Error('Server response did not include an alias address. Check the Base URL.')
  }
  return data as T
}

export async function createRandomAlias(options: {
  config: ExtensionConfig
  hostname?: string
  fetchImpl?: typeof fetch
  idempotencyKey?: string
}): Promise<CreatedAliasRecord> {
  const payload = buildCreateAliasPayload({ notes: options.hostname })
  const data = await postJson<ApiResponseAlias>(
    options.config,
    '/api/v1/aliases',
    payload,
    options.fetchImpl,
    options.idempotencyKey,
  )
  return {
    id: data.id,
    address: data.address,
    kind: 'permanent',
    note: options.hostname,
    createdAt: new Date().toISOString(),
    expiresAt: data.expires_at ?? null,
  }
}

export async function createTempInbox24h(options: {
  config: ExtensionConfig
  hostname?: string
  ttlSeconds?: number
  fetchImpl?: typeof fetch
  idempotencyKey?: string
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
    options.idempotencyKey,
  )
  return {
    id: data.id,
    address: data.address,
    kind: 'temporary',
    note: options.hostname,
    createdAt: new Date().toISOString(),
    expiresAt: data.expires_at ?? null,
  }
}

/** Validate/sanitize the stored recent-alias list (storage is untrusted). */
export function sanitizeRecentList(value: unknown): CreatedAliasRecord[] {
  if (!Array.isArray(value)) return []
  const out: CreatedAliasRecord[] = []
  for (const item of value) {
    if (!item || typeof item !== 'object') continue
    const r = item as Record<string, unknown>
    if (typeof r.id !== 'string' || typeof r.address !== 'string' || !r.address) continue
    out.push({
      id: r.id,
      address: r.address,
      kind: r.kind === 'temporary' ? 'temporary' : 'permanent',
      note: typeof r.note === 'string' ? r.note.slice(0, 200) : undefined,
      createdAt: typeof r.createdAt === 'string' ? r.createdAt : '',
      expiresAt: typeof r.expiresAt === 'string' ? r.expiresAt : null,
    })
  }
  return out
}
