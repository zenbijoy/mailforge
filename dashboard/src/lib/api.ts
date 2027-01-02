import { useEffect, useRef, useState } from 'react'
import type {
  ActiveSessionItem,
  AdminOverview,
  ApiKeyItem,
  AuthVerdict,
  CreatedApiKeyResponse,
  CursorPage,
  EmailAlias,
  EmailMessageDetail,
  EmailMessageSummary,
  MessageFolder,
  OtpInfo,
  ProblemDetails,
  SenderRule,
  UsageSummary,
  UserSessionInfo,
  WebhookDeliveryItem,
  WebhookItem,
} from '../types'

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

/** Name of the double-submit CSRF cookie set by Core (httponly=False by design). */
export const CSRF_COOKIE_NAME = 'mf_csrf'

export class ApiError extends Error {
  status: number
  problem: ProblemDetails

  constructor(problem: ProblemDetails) {
    super(problem.detail || problem.title || `HTTP ${problem.status}`)
    this.name = 'ApiError'
    this.status = problem.status
    this.problem = problem
  }
}

let csrfToken: string | null = null
let unauthorizedHandler: (() => void) | null = null

export function setCsrfToken(token: string | null): void {
  csrfToken = token
}

export function getCsrfToken(): string | null {
  return csrfToken
}

/** Register a callback invoked when any request returns 401 (session expired). */
export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler
}

/**
 * Core never returns the CSRF token in JSON (UserMeResponse has no such
 * field); it is delivered as the non-HttpOnly `mf_csrf` cookie for
 * double-submit verification. Read it fresh on every mutating request so
 * login/logout/rotation are picked up without extra plumbing.
 */
export function readCsrfCookie(cookieString?: string): string | null {
  const raw = cookieString ?? (typeof document !== 'undefined' ? document.cookie : '')
  if (!raw) return null
  for (const part of raw.split(';')) {
    const eq = part.indexOf('=')
    if (eq === -1) continue
    if (part.slice(0, eq).trim() === CSRF_COOKIE_NAME) {
      const value = part.slice(eq + 1).trim()
      try {
        return decodeURIComponent(value) || null
      } catch {
        return value || null
      }
    }
  }
  return null
}

export function getApiBaseUrl(): string {
  const configured = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.trim()
  return configured ? configured.replace(/\/+$/, '') : '/api/v1'
}

interface RawProblem {
  type?: string
  title?: string
  status?: number
  detail?: unknown
  instance?: string
  code?: string
  errors?: unknown
  mfa_required?: unknown
  requires_mfa?: unknown
  challenge_token?: unknown
  mfa_challenge_token?: unknown
}

export async function parseProblemResponse(response: Response): Promise<ProblemDetails> {
  const contentType = response.headers.get('content-type') || ''
  if (contentType.includes('application/problem+json') || contentType.includes('application/json')) {
    try {
      const body = (await response.json()) as RawProblem
      // Core validation errors: detail is a string and `errors` is an array
      // of {loc, msg, type}. Surface the first field errors in the message.
      let detail = typeof body.detail === 'string' ? body.detail : undefined
      const fieldErrors: string[] = []
      if (Array.isArray(body.errors)) {
        for (const entry of body.errors as Array<{ loc?: unknown; msg?: unknown }>) {
          if (entry && typeof entry.msg === 'string') {
            const loc = Array.isArray(entry.loc)
              ? entry.loc.filter((p) => p !== 'body').join('.')
              : ''
            fieldErrors.push(loc ? `${loc}: ${entry.msg}` : entry.msg)
          }
        }
      }
      if (fieldErrors.length > 0) {
        detail = `${detail ?? 'Request validation failed.'} (${fieldErrors.slice(0, 3).join('; ')})`
      }
      return {
        type: body.type,
        title: body.title || response.statusText || `HTTP ${response.status}`,
        status: body.status ?? response.status,
        detail,
        instance: body.instance,
        code: body.code,
        errors: fieldErrors.length > 0 ? fieldErrors : undefined,
        mfa_required: body.mfa_required === true || body.requires_mfa === true,
        challenge_token:
          typeof body.challenge_token === 'string'
            ? body.challenge_token
            : typeof body.mfa_challenge_token === 'string'
              ? body.mfa_challenge_token
              : undefined,
      }
    } catch {
      // Fallback below
    }
  }
  return {
    title: response.statusText || `HTTP ${response.status}`,
    status: response.status,
  }
}

export interface ApiRequestOptions extends Omit<RequestInit, 'headers'> {
  headers?: Record<string, string>
  idempotencyKey?: string
}

export async function apiFetch<T>(path: string, options: ApiRequestOptions = {}): Promise<T> {
  const method = (options.method || 'GET').toUpperCase()
  const headers: Record<string, string> = {
    Accept: 'application/json, application/problem+json',
    ...options.headers,
  }

  if (options.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json'
  }
  if (MUTATING_METHODS.has(method)) {
    const token = csrfToken ?? readCsrfCookie()
    if (token) headers['X-CSRF-Token'] = token
  }
  if (options.idempotencyKey) {
    headers['Idempotency-Key'] = options.idempotencyKey
  }

  const url = `${getApiBaseUrl()}${path.startsWith('/') ? path : `/${path}`}`
  const response = await fetch(url, {
    ...options,
    method,
    credentials: 'include',
    headers,
  })

  if (!response.ok) {
    const problem = await parseProblemResponse(response)
    if (response.status === 401) unauthorizedHandler?.()
    throw new ApiError(problem)
  }

  if (response.status === 204) {
    return undefined as T
  }
  const text = await response.text()
  if (!text.trim()) return undefined as T
  return JSON.parse(text) as T
}

// ---------------------------------------------------------------------------
// Normalizers: Core serializers (core/openapi.json + api_v1.py) differ from
// the dashboard's page-facing types. Map once here so pages never crash on
// missing fields (sender_address vs sender, html_sanitized vs html_body,
// {items: [...]} envelopes, key_prefix vs prefix, ...).
// ---------------------------------------------------------------------------

type Raw = Record<string, unknown>

function asRecord(value: unknown): Raw {
  return value && typeof value === 'object' ? (value as Raw) : {}
}

function str(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback
}

function num(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback
}

function itemsOf(value: unknown): Raw[] {
  if (Array.isArray(value)) return value.map(asRecord)
  const items = asRecord(value).items
  return Array.isArray(items) ? items.map(asRecord) : []
}

export function normalizeAlias(raw: unknown): EmailAlias {
  const r = asRecord(raw)
  const kind = r.kind === 'temporary' ? 'temporary' : 'permanent'
  const status = ['active', 'disabled', 'expired', 'burned', 'deleted'].includes(str(r.status))
    ? (str(r.status) as EmailAlias['status'])
    : 'active'
  return {
    id: str(r.id),
    address: str(r.address),
    local_part: str(r.local_part),
    domain: str(r.domain),
    kind,
    status,
    notes: typeof r.notes === 'string' ? r.notes : null,
    first_sender_domain: typeof r.first_sender_domain === 'string' ? r.first_sender_domain : null,
    leak_flagged: r.leak_flagged === true,
    expires_at: typeof r.expires_at === 'string' ? r.expires_at : null,
    message_count: typeof r.message_count === 'number' ? r.message_count : null,
    created_at: str(r.created_at),
    rules: Array.isArray(r.rules) ? r.rules.map((rule) => normalizeSenderRule(rule)) : undefined,
  }
}

export function normalizeSenderRule(raw: unknown): SenderRule {
  const r = asRecord(raw)
  return {
    id: str(r.id),
    alias_id: typeof r.alias_id === 'string' ? r.alias_id : undefined,
    match_field: (['sender_domain', 'sender_email', 'subject'].includes(str(r.match_field))
      ? str(r.match_field)
      : 'sender_domain') as SenderRule['match_field'],
    match_pattern: str(r.match_pattern),
    action: (['archive', 'spam', 'notify', 'webhook', 'allow', 'block'].includes(str(r.action))
      ? str(r.action)
      : 'spam') as SenderRule['action'],
    priority: num(r.priority, 100),
  }
}

function verdict(value: unknown): AuthVerdict {
  const v = str(value).toLowerCase()
  return v === 'pass' || v === 'fail' || v === 'softfail' || v === 'none'
    ? (v as AuthVerdict)
    : 'unknown'
}

function trustStatus(r: Raw): EmailMessageSummary['trust_status'] {
  const verdicts = [verdict(r.spf_result), verdict(r.dkim_result), verdict(r.dmarc_result)]
  if (verdicts.includes('fail')) return 'danger'
  if (verdicts.includes('softfail')) return 'warning'
  if (verdicts.every((v) => v === 'pass')) return 'verified'
  return 'unknown'
}

export function normalizeMessageSummary(raw: unknown): EmailMessageSummary {
  const r = asRecord(raw)
  const folder = ['inbox', 'archived', 'spam', 'trash'].includes(str(r.folder))
    ? (str(r.folder) as MessageFolder)
    : 'inbox'
  return {
    id: str(r.id),
    alias_id: str(r.alias_id),
    alias_address: str(r.alias_address) || str(r.recipient),
    sender: str(r.sender) || str(r.sender_address),
    sender_domain: str(r.sender_domain),
    subject: str(r.subject),
    snippet: str(r.snippet),
    folder,
    is_read: r.is_read === true,
    leak_flagged: r.leak_flagged === true,
    trust_status: trustStatus(r),
    has_attachments: r.has_attachments === true,
    otp_status: 'none',
    received_at: str(r.received_at),
  }
}

export function normalizeOtp(raw: unknown): OtpInfo | null {
  const r = asRecord(raw)
  const code = typeof r.code === 'string' && r.code ? r.code : null
  if (!code || r.detected === false || str(r.status) === 'none') return null
  return {
    id: str(r.id) || str(r.message_id),
    message_id: str(r.message_id),
    alias_address: str(r.alias_address),
    code,
    sender: str(r.sender),
    subject: str(r.subject),
    confidence: num(r.confidence),
    status: str(r.status) === 'confirmed' ? 'confirmed' : 'possible',
    signals: Array.isArray(r.signals) ? r.signals.map((s) => String(s)) : [],
    received_at: str(r.received_at),
  }
}

export function normalizeMessageDetail(raw: unknown, otpRaw?: unknown): EmailMessageDetail {
  const r = asRecord(raw)
  const summary = normalizeMessageSummary(r)
  const linkMismatches = Array.isArray(r.link_mismatches) ? r.link_mismatches : []
  const warnings = Array.isArray(r.trust_warnings) ? r.trust_warnings.map((w) => String(w)) : []
  const attachments = (Array.isArray(r.attachments) ? r.attachments : []).map((entry) => {
    const a = asRecord(entry)
    const attId = str(a.id)
    return {
      id: attId,
      filename: str(a.filename, 'attachment'),
      content_type: str(a.content_type) || str(a.mime_type, 'application/octet-stream'),
      size_bytes: num(a.size_bytes),
      sha256: str(a.sha256) || str(a.sha256_hex),
      download_url:
        str(a.download_url) ||
        `${getApiBaseUrl()}/messages/${encodeURIComponent(summary.id)}/attachments/${encodeURIComponent(attId)}`,
    }
  })
  const otp = otpRaw !== undefined ? normalizeOtp(otpRaw) : null
  return {
    ...summary,
    has_attachments: attachments.length > 0,
    otp_status: otp ? otp.status : 'none',
    text_plain: typeof r.text_plain === 'string' ? r.text_plain : null,
    html_body:
      (typeof r.html_body === 'string' && r.html_body) ||
      (typeof r.html_sanitized === 'string' && r.html_sanitized) ||
      null,
    reply_to: typeof r.reply_to === 'string' ? r.reply_to : null,
    attachments,
    otp,
    trust: {
      spf: verdict(r.spf_result),
      dkim: verdict(r.dkim_result),
      dmarc: verdict(r.dmarc_result),
      punycode_flagged: warnings.some((w) => /punycode|homograph|lookalike/i.test(w)),
      homograph_flagged: warnings.some((w) => /homograph/i.test(w)),
      reply_to_mismatch: warnings.some((w) => /reply-?to/i.test(w)),
      link_mismatch_count: linkMismatches.length,
      warnings,
    },
    blocked_remote_images_count:
      typeof r.remote_images_blocked === 'number' ? r.remote_images_blocked : undefined,
    stripped_tracking_params_count:
      typeof r.tracking_params_stripped === 'number' ? r.tracking_params_stripped : undefined,
  }
}

export function normalizeApiKey(raw: unknown): ApiKeyItem {
  const r = asRecord(raw)
  return {
    id: str(r.id),
    name: str(r.name),
    prefix: str(r.prefix) || str(r.key_prefix),
    scopes: Array.isArray(r.scopes) ? r.scopes.map((s) => String(s)) : [],
    expires_at: typeof r.expires_at === 'string' ? r.expires_at : null,
    last_used_at: typeof r.last_used_at === 'string' ? r.last_used_at : null,
    revoked_at: typeof r.revoked_at === 'string' ? r.revoked_at : null,
    created_at: str(r.created_at),
  }
}

export function normalizeWebhookDelivery(raw: unknown): WebhookDeliveryItem {
  const r = asRecord(raw)
  const status = str(r.status).toLowerCase()
  return {
    id: str(r.id),
    event_type: str(r.event_type),
    status_code: typeof r.http_status === 'number' ? r.http_status : null,
    attempt: num(r.attempts, num(r.attempt)),
    delivered: ['delivered', 'succeeded', 'success'].includes(status),
    status,
    error: typeof r.last_error_code === 'string' ? r.last_error_code : null,
    created_at: str(r.created_at),
  }
}

export function normalizeWebhook(raw: unknown): WebhookItem {
  const r = asRecord(raw)
  return {
    id: str(r.id),
    url: str(r.url),
    description: typeof r.description === 'string' ? r.description : null,
    events: Array.isArray(r.events) ? r.events.map((e) => String(e)) : [],
    include_otp: r.include_otp === true,
    enabled: r.enabled !== false,
    secret_prefix: str(r.secret_prefix),
    last_delivery_at: typeof r.last_delivery_at === 'string' ? r.last_delivery_at : null,
    created_at: str(r.created_at),
    deliveries: Array.isArray(r.deliveries)
      ? r.deliveries.map((d) => normalizeWebhookDelivery(d))
      : undefined,
  }
}

function pageOf<T>(raw: unknown, map: (item: Raw) => T): CursorPage<T> {
  const r = asRecord(raw)
  const nextCursor = typeof r.next_cursor === 'string' ? r.next_cursor : null
  return { items: itemsOf(raw).map(map), next_cursor: nextCursor, has_more: nextCursor !== null }
}

/**
 * Validate a UserMe-shaped payload before treating the user as signed in.
 * A 200 with an unexpected shape (e.g. an MFA challenge or a {message}
 * body) must never produce a broken authenticated shell.
 */
export function normalizeUser(raw: unknown): UserSessionInfo | null {
  const r = asRecord(raw)
  if (typeof r.id !== 'string' || !r.id || typeof r.email !== 'string' || !r.email) {
    return null
  }
  return {
    id: r.id,
    email: r.email,
    display_name: typeof r.display_name === 'string' ? r.display_name : null,
    is_admin: r.is_admin === true,
    is_verified: r.is_verified === true,
    locale: r.locale === 'bn' ? 'bn' : 'en',
    created_at: str(r.created_at),
  }
}

export type LoginResult =
  | { kind: 'session'; user: UserSessionInfo }
  | { kind: 'mfa'; challengeToken: string | null }

/** Detect an MFA challenge in a 200 body or a problem+json error. */
export function mfaChallengeFrom(raw: unknown): { challengeToken: string | null } | null {
  const r = asRecord(raw)
  const problem = asRecord(r.problem)
  const flagged =
    r.mfa_required === true ||
    r.requires_mfa === true ||
    problem.mfa_required === true ||
    (typeof r.code === 'string' && /mfa|totp|two.factor/i.test(r.code)) ||
    (typeof problem.code === 'string' && /mfa|totp|two.factor/i.test(problem.code)) ||
    (typeof r.type === 'string' && /mfa|totp|two-factor/i.test(r.type)) ||
    (typeof problem.type === 'string' && /mfa|totp|two-factor/i.test(problem.type))
  if (!flagged) return null
  const token =
    (typeof r.challenge_token === 'string' && r.challenge_token) ||
    (typeof r.mfa_challenge_token === 'string' && r.mfa_challenge_token) ||
    (typeof problem.challenge_token === 'string' && problem.challenge_token) ||
    null
  return { challengeToken: token }
}

/** Strip path separators/control chars from a sender-controlled filename. */
export function sanitizeDownloadFilename(name: string): string {
  const cleaned = name
    .replace(/[\\/:*?"<>|]/g, '_')
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/^\.+/, '')
    .trim()
    .slice(0, 200)
  return cleaned || 'attachment'
}

export function filenameFromContentDisposition(header: string | null): string | null {
  if (!header) return null
  const utf8 = /filename\*=UTF-8''([^;]+)/i.exec(header)
  if (utf8) {
    try {
      return sanitizeDownloadFilename(decodeURIComponent(utf8[1]))
    } catch {
      return sanitizeDownloadFilename(utf8[1])
    }
  }
  const plain = /filename="?([^";]+)"?/i.exec(header)
  return plain ? sanitizeDownloadFilename(plain[1]) : null
}

function isRouteOrShapeError(err: unknown): boolean {
  // Only fall through to the next contract variant when the route/field
  // shape was rejected — never on an auth failure (wrong code), which
  // would burn MFA attempts and could lock the account.
  return err instanceof ApiError && [404, 405, 422, 501].includes(err.status)
}

export interface CreatedWebhook extends WebhookItem {
  /** Shown exactly once at creation; Core never returns it again. */
  signing_secret: string
}

export const mailforgeApi = {
  // Auth. Register returns only {message} (verification email); no session
  // is issued until the address is verified and the user signs in.
  me: async (): Promise<UserSessionInfo> => {
    const user = normalizeUser(await apiFetch<unknown>('/auth/me'))
    if (!user) {
      throw new ApiError({ title: 'Unauthorized', status: 401, detail: 'Invalid session response.' })
    }
    return user
  },
  /**
   * Password step of login. Core may answer with a session (UserMe), or —
   * when TOTP MFA is enabled — an MFA challenge, signalled either as a 200
   * {mfa_required:true, challenge_token?} body or as a 401/403 problem+json
   * with code/type naming MFA. Both are feature-detected; see
   * completeMfaLogin for the second step.
   */
  login: async (email: string, password: string): Promise<LoginResult> => {
    let raw: unknown
    try {
      raw = await apiFetch<unknown>('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password }),
      })
    } catch (err) {
      const challenge = mfaChallengeFrom(err)
      if (challenge) return { kind: 'mfa', challengeToken: challenge.challengeToken }
      throw err
    }
    const challenge = mfaChallengeFrom(raw)
    if (challenge) return { kind: 'mfa', challengeToken: challenge.challengeToken }
    const user = normalizeUser(raw)
    if (!user) {
      throw new ApiError({
        title: 'Login failed',
        status: 502,
        detail: 'Unexpected login response from server.',
      })
    }
    return { kind: 'session', user }
  },
  /**
   * Second MFA step. Contract variants are tried in order, falling through
   * ONLY on route/field-shape rejections (404/405/422/501), never on a
   * wrong-code auth failure:
   *  1. POST /auth/login/mfa {challenge_token, code|recovery_code}
   *  2. POST /auth/login {email, password, mfa_code|totp_code|code}
   * A 6-digit code is TOTP; anything else is treated as a recovery code.
   */
  completeMfaLogin: async (input: {
    email: string
    password: string
    code: string
    challengeToken?: string | null
  }): Promise<UserSessionInfo> => {
    const code = input.code.trim()
    const isTotp = /^\d{6}$/.test(code)
    const attempts: Array<{ path: string; body: Record<string, string> }> = []
    if (input.challengeToken) {
      attempts.push({
        path: '/auth/login/mfa',
        body: isTotp
          ? { challenge_token: input.challengeToken, code }
          : { challenge_token: input.challengeToken, recovery_code: code },
      })
      attempts.push({
        path: '/auth/login/mfa',
        body: { challenge_token: input.challengeToken, code },
      })
    }
    const loginFields = isTotp ? ['mfa_code', 'totp_code', 'code'] : ['recovery_code', 'mfa_code']
    for (const field of loginFields) {
      attempts.push({
        path: '/auth/login',
        body: { email: input.email, password: input.password, [field]: code },
      })
    }
    let lastError: unknown = null
    for (const attempt of attempts) {
      try {
        const raw = await apiFetch<unknown>(attempt.path, {
          method: 'POST',
          body: JSON.stringify(attempt.body),
        })
        const user = normalizeUser(raw)
        if (user) return user
        if (mfaChallengeFrom(raw)) {
          throw new ApiError({
            title: 'MFA verification failed',
            status: 401,
            detail: 'The verification code was not accepted.',
          })
        }
        throw new ApiError({
          title: 'Login failed',
          status: 502,
          detail: 'Unexpected login response from server.',
        })
      } catch (err) {
        lastError = err
        if (!isRouteOrShapeError(err)) throw err
      }
    }
    throw lastError instanceof Error
      ? lastError
      : new ApiError({ title: 'MFA verification failed', status: 501 })
  },
  register: (payload: {
    email: string
    password: string
    display_name?: string | null
    invite_code?: string | null
  }) => {
    // Omit empty optional fields entirely: a present-but-empty invite code
    // may be validated (and rejected) by Core, an absent one is optional.
    const body: Record<string, string> = { email: payload.email, password: payload.password }
    if (payload.display_name?.trim()) body.display_name = payload.display_name.trim()
    if (payload.invite_code?.trim()) body.invite_code = payload.invite_code.trim()
    return apiFetch<{ message: string }>('/auth/register', {
      method: 'POST',
      body: JSON.stringify(body),
    })
  },
  verifyEmail: (token: string) =>
    apiFetch<{ message: string }>('/auth/verify-email', {
      method: 'POST',
      body: JSON.stringify({ token }),
    }),
  logout: () => apiFetch<{ message: string }>('/auth/logout', { method: 'POST' }),
  forgotPassword: (email: string) =>
    apiFetch<{ message: string }>('/auth/password/forgot', {
      method: 'POST',
      body: JSON.stringify({ email }),
    }),
  resetPassword: (token: string, new_password: string) =>
    apiFetch<{ message: string }>('/auth/password/reset', {
      method: 'POST',
      body: JSON.stringify({ token, new_password }),
    }),
  listSessions: async (): Promise<ActiveSessionItem[]> => {
    const raw = await apiFetch<unknown>('/auth/sessions')
    return itemsOf(raw).map((r) => ({
      id: str(r.id),
      user_agent: typeof r.user_agent === 'string' ? r.user_agent : null,
      ip_prefix: typeof r.ip_prefix === 'string' ? r.ip_prefix : null,
      created_at: str(r.created_at),
      expires_at: str(r.expires_at) || undefined,
      is_current: r.is_current === true,
    }))
  },
  revokeSession: (sessionId: string) =>
    apiFetch<void>(`/auth/sessions/${encodeURIComponent(sessionId)}`, { method: 'DELETE' }),

  // Usage
  getUsage: async (): Promise<UsageSummary> => {
    const r = asRecord(await apiFetch<unknown>('/usage'))
    return {
      aliases_used: num(r.aliases_used),
      aliases_limit: num(r.aliases_limit),
      temp_inboxes_used: num(r.temp_inboxes_used),
      temp_inboxes_limit: num(r.temp_inboxes_limit),
      storage_used_bytes: num(r.storage_used_bytes),
      storage_limit_bytes: num(r.storage_limit_bytes),
    }
  },

  // Aliases. Core GET /aliases returns permanent aliases only and accepts
  // only `limit`; temporary inboxes live at GET /temporary-inboxes and
  // there is no server-side `q`, so filter client-side.
  listAliases: async (params?: {
    kind?: 'permanent' | 'temporary'
    q?: string
  }): Promise<CursorPage<EmailAlias>> => {
    const path =
      params?.kind === 'temporary' ? '/temporary-inboxes' : '/aliases?limit=200'
    const raw = await apiFetch<unknown>(path)
    let items = itemsOf(raw).map(normalizeAlias)
    const q = params?.q?.trim().toLowerCase()
    if (q) {
      items = items.filter(
        (a) =>
          a.address.toLowerCase().includes(q) ||
          (a.notes ?? '').toLowerCase().includes(q),
      )
    }
    return { items, next_cursor: null, has_more: false }
  },
  createAlias: async (payload: {
    domain?: string | null
    local_part?: string | null
    notes?: string | null
  }): Promise<EmailAlias> =>
    normalizeAlias(
      await apiFetch<unknown>('/aliases', {
        method: 'POST',
        body: JSON.stringify(payload),
        idempotencyKey: crypto.randomUUID(),
      }),
    ),
  updateAlias: async (
    id: string,
    payload: { status?: 'active' | 'disabled'; notes?: string },
  ): Promise<EmailAlias> =>
    normalizeAlias(
      await apiFetch<unknown>(`/aliases/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: JSON.stringify(payload),
      }),
    ),
  burnAlias: async (
    id: string,
    replace = false,
    tombstone = true,
  ): Promise<{ burned: boolean; tombstoned: boolean; replacement: EmailAlias | null }> => {
    const r = asRecord(
      await apiFetch<unknown>(`/aliases/${encodeURIComponent(id)}/burn`, {
        method: 'POST',
        body: JSON.stringify({ replace, tombstone }),
      }),
    )
    return {
      burned: r.burned === true,
      tombstoned: r.tombstoned === true,
      replacement: r.replacement ? normalizeAlias(r.replacement) : null,
    }
  },
  listSenderRules: async (aliasId: string): Promise<SenderRule[]> => {
    const raw = await apiFetch<unknown>(
      `/aliases/${encodeURIComponent(aliasId)}/rules`,
    )
    return itemsOf(raw).map(normalizeSenderRule)
  },
  createSenderRule: async (
    aliasId: string,
    rule: { match_field: string; match_pattern: string; action: string; priority?: number },
  ): Promise<SenderRule> =>
    normalizeSenderRule(
      await apiFetch<unknown>(`/aliases/${encodeURIComponent(aliasId)}/rules`, {
        method: 'POST',
        body: JSON.stringify({
          match_field: rule.match_field,
          match_pattern: rule.match_pattern,
          action: rule.action,
          priority: rule.priority ?? 100,
        }),
      }),
    ),
  deleteSenderRule: (aliasId: string, ruleId: string) =>
    apiFetch<void>(
      `/aliases/${encodeURIComponent(aliasId)}/rules/${encodeURIComponent(ruleId)}`,
      { method: 'DELETE' },
    ),

  // Temp inboxes
  createTempInbox: async (ttlSeconds: number): Promise<EmailAlias> =>
    normalizeAlias(
      await apiFetch<unknown>('/temporary-inboxes', {
        method: 'POST',
        body: JSON.stringify({ ttl_seconds: ttlSeconds }),
        idempotencyKey: crypto.randomUUID(),
      }),
    ),
  deleteTempInbox: (id: string) =>
    apiFetch<void>(`/temporary-inboxes/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  waitForOtp: async (aliasId: string, timeoutSeconds = 30): Promise<OtpInfo | null> => {
    const qs = new URLSearchParams({ for: 'otp', timeout: String(timeoutSeconds) })
    const raw = await apiFetch<unknown>(
      `/temporary-inboxes/${encodeURIComponent(aliasId)}/wait?${qs.toString()}`,
    )
    // On timeout Core returns {detected:false, code:null, status:'none'}.
    return normalizeOtp(raw)
  },

  // Messages. `unread` is its own boolean query param in Core, not a folder.
  listMessages: async (params?: {
    folder?: MessageFolder | 'all' | 'unread'
    alias_id?: string
    q?: string
    cursor?: string
    limit?: number
  }): Promise<CursorPage<EmailMessageSummary>> => {
    const qs = new URLSearchParams()
    if (params?.folder === 'unread') qs.set('unread', 'true')
    else if (params?.folder && params.folder !== 'all') qs.set('folder', params.folder)
    if (params?.alias_id) qs.set('alias_id', params.alias_id)
    if (params?.q) qs.set('q', params.q.slice(0, 120))
    if (params?.cursor) qs.set('cursor', params.cursor)
    qs.set('limit', String(Math.min(100, Math.max(1, params?.limit ?? 50))))
    const raw = await apiFetch<unknown>(`/messages?${qs.toString()}`)
    return pageOf(raw, normalizeMessageSummary)
  },
  getMessage: async (id: string): Promise<EmailMessageDetail> => {
    const [detail, otp] = await Promise.allSettled([
      apiFetch<unknown>(`/messages/${encodeURIComponent(id)}`),
      apiFetch<unknown>(`/messages/${encodeURIComponent(id)}/otp`),
    ])
    if (detail.status === 'rejected') throw detail.reason
    return normalizeMessageDetail(
      detail.value,
      otp.status === 'fulfilled' ? otp.value : undefined,
    )
  },
  updateMessage: (
    id: string,
    payload: {
      folder?: string | null
      is_archived?: boolean | null
      is_read?: boolean | null
      is_spam?: boolean | null
      is_trash?: boolean | null
    },
  ) =>
    apiFetch<void>(`/messages/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteMessage: (id: string) =>
    apiFetch<void>(`/messages/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  bulkUpdateMessages: async (
    ids: string[],
    action: 'read' | 'unread' | 'archive' | 'spam' | 'trash' | 'restore' | 'delete',
  ): Promise<{ succeeded: number; failed: number }> => {
    const results = await Promise.allSettled(
      ids.map((id) => {
        if (action === 'delete') {
          return apiFetch<void>(`/messages/${encodeURIComponent(id)}`, { method: 'DELETE' })
        }
        const payload =
          action === 'read'
            ? { is_read: true }
            : action === 'unread'
              ? { is_read: false }
              : action === 'archive'
                ? { folder: 'archived', is_archived: true }
                : action === 'spam'
                  ? { folder: 'spam', is_spam: true }
                  : action === 'trash'
                    ? { folder: 'trash', is_trash: true }
                    : { folder: 'inbox', is_archived: false, is_spam: false, is_trash: false }
        return apiFetch<void>(`/messages/${encodeURIComponent(id)}`, {
          method: 'PATCH',
          body: JSON.stringify(payload),
        })
      }),
    )
    const failed = results.filter((r) => r.status === 'rejected').length
    return { succeeded: results.length - failed, failed }
  },

  // OTPs
  listOtps: async (
    status?: 'confirmed' | 'possible',
  ): Promise<CursorPage<OtpInfo>> => {
    const suffix = status ? `?status=${encodeURIComponent(status)}` : ''
    const raw = await apiFetch<unknown>(`/otps${suffix}`)
    const items = itemsOf(raw)
      .map(normalizeOtp)
      .filter((o): o is OtpInfo => o !== null)
    return { items, next_cursor: null, has_more: false }
  },

  // API keys
  listApiKeys: async (): Promise<ApiKeyItem[]> => {
    const raw = await apiFetch<unknown>('/api-keys')
    return itemsOf(raw).map(normalizeApiKey)
  },
  createApiKey: async (payload: {
    name: string
    scopes: string[]
    expires_in_days?: number
  }): Promise<CreatedApiKeyResponse> => {
    const raw = asRecord(
      await apiFetch<unknown>('/api-keys', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    )
    return {
      ...normalizeApiKey(raw),
      plaintext_key: str(raw.plaintext_key) || str(raw.key),
    }
  },
  revokeApiKey: (id: string) =>
    apiFetch<void>(`/api-keys/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // Webhooks
  listWebhooks: async (): Promise<WebhookItem[]> => {
    const raw = await apiFetch<unknown>('/webhooks')
    const hooks = itemsOf(raw).map(normalizeWebhook)
    const deliveries = await Promise.allSettled(
      hooks.map((hook) =>
        apiFetch<unknown>(`/webhooks/${encodeURIComponent(hook.id)}/deliveries`),
      ),
    )
    return hooks.map((hook, i) => ({
      ...hook,
      deliveries:
        deliveries[i].status === 'fulfilled'
          ? itemsOf((deliveries[i] as PromiseFulfilledResult<unknown>).value).map(
              normalizeWebhookDelivery,
            )
          : [],
    }))
  },
  createWebhook: async (payload: {
    url: string
    events: string[]
    include_otp: boolean
  }): Promise<CreatedWebhook> => {
    const raw = asRecord(
      await apiFetch<unknown>('/webhooks', {
        method: 'POST',
        body: JSON.stringify({
          url: payload.url,
          events: payload.events,
          include_otp: payload.include_otp,
        }),
      }),
    )
    return { ...normalizeWebhook(raw), signing_secret: str(raw.signing_secret) }
  },
  updateWebhook: async (
    id: string,
    payload: Partial<Pick<WebhookItem, 'enabled' | 'include_otp' | 'events'>>,
  ): Promise<WebhookItem> =>
    normalizeWebhook(
      await apiFetch<unknown>(`/webhooks/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: JSON.stringify(payload),
      }),
    ),
  rotateWebhookSecret: async (
    id: string,
  ): Promise<{ id: string; signing_secret: string; rotation_overlap_active: boolean }> => {
    const r = asRecord(
      await apiFetch<unknown>(`/webhooks/${encodeURIComponent(id)}/rotate-secret`, {
        method: 'POST',
      }),
    )
    return {
      id: str(r.id),
      signing_secret: str(r.signing_secret),
      rotation_overlap_active: r.rotation_overlap_active === true,
    }
  },
  redeliverWebhook: (id: string, deliveryId: string) =>
    apiFetch<void>(
      `/webhooks/${encodeURIComponent(id)}/deliveries/${encodeURIComponent(deliveryId)}/redeliver`,
      { method: 'POST' },
    ),
  deleteWebhook: (id: string) =>
    apiFetch<void>(`/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // Account export/delete (UI preferences persist locally in localStorage).
  exportAccountData: () => apiFetch<Record<string, unknown>>('/account/export', { method: 'POST' }),
  /**
   * Password re-authenticated account deletion. Sends the password as
   * {password} on DELETE /account (older Core ignores the body; newer Core
   * verifies it). Falls through only on route/field-shape rejections:
   * {current_password} variant, then POST /account/delete. A wrong-password
   * 401/403 is surfaced immediately, never retried.
   */
  deleteAccount: async (password: string): Promise<void> => {
    const attempts: Array<{ path: string; method: string; body: Record<string, string> }> = [
      { path: '/account', method: 'DELETE', body: { password } },
      { path: '/account', method: 'DELETE', body: { current_password: password } },
      { path: '/account/delete', method: 'POST', body: { password } },
    ]
    let lastError: unknown = null
    for (const attempt of attempts) {
      try {
        await apiFetch<void>(attempt.path, {
          method: attempt.method,
          body: JSON.stringify(attempt.body),
        })
        return
      } catch (err) {
        lastError = err
        if (!isRouteOrShapeError(err)) throw err
      }
    }
    throw lastError instanceof Error
      ? lastError
      : new ApiError({ title: 'Deletion failed', status: 501 })
  },

  /**
   * Download an attachment as a file (never rendered inline). Fetched with
   * credentials so a 501/404 (content storage not enabled yet) surfaces as
   * an in-page error instead of navigating the tab to a JSON error page.
   */
  downloadAttachment: async (attachment: {
    download_url: string
    filename: string
  }): Promise<void> => {
    const response = await fetch(attachment.download_url, {
      credentials: 'include',
      headers: { Accept: 'application/octet-stream, application/problem+json' },
    })
    if (!response.ok) {
      const problem = await parseProblemResponse(response)
      if (response.status === 401) unauthorizedHandler?.()
      throw new ApiError(problem)
    }
    const blob = await response.blob()
    const filename =
      filenameFromContentDisposition(response.headers.get('content-disposition')) ||
      sanitizeDownloadFilename(attachment.filename)
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = filename
    anchor.rel = 'noopener'
    document.body.appendChild(anchor)
    anchor.click()
    anchor.remove()
    // Revoking synchronously can cancel the download in some browsers.
    setTimeout(() => URL.revokeObjectURL(url), 10_000)
  },

  // MFA (TOTP + recovery codes)
  getMfaStatus: async (): Promise<{
    totp_enabled: boolean
    passkey_count: number
    recovery_codes_remaining: number
    webauthn_available: boolean
  }> => {
    const r = asRecord(await apiFetch<unknown>('/mfa/status'))
    return {
      totp_enabled: r.totp_enabled === true,
      passkey_count: num(r.passkeys_count, num(r.passkey_count)),
      recovery_codes_remaining: num(r.recovery_codes_remaining),
      webauthn_available: r.webauthn_available === true,
    }
  },
  setupTotp: (label = 'Authenticator') =>
    apiFetch<{ id: string; secret: string; otpauth_uri: string }>('/mfa/totp/setup', {
      method: 'POST',
      body: JSON.stringify({ label }),
    }),
  verifyTotp: async (
    code: string,
  ): Promise<{ verified: boolean; recovery_codes: string[] }> => {
    const r = asRecord(
      await apiFetch<unknown>('/mfa/totp/verify', {
        method: 'POST',
        body: JSON.stringify({ code }),
      }),
    )
    return {
      verified: r.verified === true,
      // Recovery codes are only returned on first activation.
      recovery_codes: Array.isArray(r.recovery_codes)
        ? r.recovery_codes.map((c) => String(c))
        : [],
    }
  },
  disableTotp: (code: string) =>
    apiFetch<{ totp_enabled: boolean }>('/mfa/totp/disable', {
      method: 'POST',
      // Core checks `code` as TOTP first and only falls through to
      // `recovery_code` when `code` is absent.
      body: JSON.stringify(/^\d{6}$/.test(code.trim()) ? { code: code.trim() } : { recovery_code: code.trim() }),
    }),
  regenerateRecoveryCodes: (code: string) =>
    apiFetch<{ recovery_codes: string[] }>('/mfa/recovery-codes/regenerate', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  // Web Push (opt-in, metadata-only default)
  listPushSubscriptions: () =>
    apiFetch<{
      items: Array<{ id: string; endpoint: string; include_otp: boolean; enabled: boolean }>
    }>('/push/subscriptions'),
  createPushSubscription: (payload: {
    endpoint: string
    p256dh: string
    auth_secret: string
    include_otp?: boolean
  }) =>
    apiFetch<{ id: string; endpoint: string; include_otp: boolean; enabled: boolean }>(
      '/push/subscriptions',
      { method: 'POST', body: JSON.stringify(payload) },
    ),
  deletePushSubscription: (id: string) =>
    apiFetch<{ deleted: boolean }>(`/push/subscriptions/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Phase 10 custom domains
  listDomains: async (): Promise<{
    items: Array<{
      id: string
      domain: string
      status: string
      verification_token?: string
      dns_records: Array<Record<string, unknown>>
    }>
  }> => {
    const raw = await apiFetch<unknown>('/domains')
    return {
      items: itemsOf(raw).map((r) => ({
        id: str(r.id),
        domain: str(r.domain),
        status: str(r.status),
        verification_token:
          str(r.verification_token) || str(r.verification_txt) || undefined,
        dns_records: Array.isArray(r.dns_records)
          ? (r.dns_records as Array<Record<string, unknown>>)
          : [],
      })),
    }
  },
  createDomain: (domain: string) =>
    apiFetch<{ id: string; domain: string; status: string }>('/domains', {
      method: 'POST',
      body: JSON.stringify({ domain }),
    }),
  verifyDomain: (id: string) =>
    apiFetch<Record<string, unknown>>(`/domains/${encodeURIComponent(id)}/verify`, {
      method: 'POST',
    }),
  deleteDomain: (id: string) =>
    apiFetch<{ deleted: boolean }>(`/domains/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // Admin. Core splits this across /admin/overview, /admin/users,
  // /admin/abuse-reports and /admin/audit-logs.
  getAdminOverview: async (): Promise<AdminOverview> => {
    const [overview, users, abuse, audit] = await Promise.allSettled([
      apiFetch<unknown>('/admin/overview'),
      apiFetch<unknown>('/admin/users'),
      apiFetch<unknown>('/admin/abuse-reports'),
      apiFetch<unknown>('/admin/audit-logs'),
    ])
    if (overview.status === 'rejected') throw overview.reason
    const partialErrors: string[] = []
    if (users.status === 'rejected') partialErrors.push('users')
    if (abuse.status === 'rejected') partialErrors.push('abuse-reports')
    if (audit.status === 'rejected') partialErrors.push('audit-logs')
    const o = asRecord(overview.value)
    const ks = asRecord(o.kill_switches)
    return {
      users_count: num(o.users_count),
      aliases_count: num(o.aliases_count),
      tombstones_count: num(o.tombstones_count),
      open_abuse_reports: num(o.open_abuse_reports),
      kill_switches: {
        signups_paused: ks.signups_paused === true,
        temp_inboxes_paused: ks.temp_inboxes_paused === true,
        paused_domains: Array.isArray(ks.paused_domains)
          ? ks.paused_domains.map((d) => String(d))
          : [],
      },
      users:
        users.status === 'fulfilled'
          ? itemsOf(users.value).map((u) => ({
              id: str(u.id),
              email: str(u.email),
              status: u.is_active === false ? ('suspended' as const) : ('active' as const),
              is_admin: u.is_admin === true,
              is_verified: u.is_verified === true,
              display_name: typeof u.display_name === 'string' ? u.display_name : null,
            }))
          : [],
      abuse_reports:
        abuse.status === 'fulfilled'
          ? itemsOf(abuse.value).map((r) => ({
              id: str(r.id),
              target_address: str(r.reported_address) || str(r.target_address),
              reason: str(r.category) || str(r.reason),
              status: str(r.status, 'open'),
              created_at: str(r.created_at),
            }))
          : [],
      audit_logs:
        audit.status === 'fulfilled'
          ? itemsOf(audit.value).map((l) => ({
              id: str(l.id),
              actor: str(l.actor_type) || str(l.actor),
              action: str(l.action),
              target:
                [str(l.target_type), str(l.target_id)].filter(Boolean).join(':') ||
                str(l.target),
              created_at: str(l.created_at),
            }))
          : [],
      partial_errors: partialErrors,
    }
  },
  updateKillSwitches: async (payload: {
    signups_paused?: boolean | null
    temp_inboxes_paused?: boolean | null
    paused_domains?: string[] | null
  }): Promise<AdminOverview['kill_switches']> => {
    const ks = asRecord(
      await apiFetch<unknown>('/admin/kill-switches', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    )
    return {
      signups_paused: ks.signups_paused === true,
      temp_inboxes_paused: ks.temp_inboxes_paused === true,
      paused_domains: Array.isArray(ks.paused_domains)
        ? ks.paused_domains.map((d) => String(d))
        : [],
    }
  },
  setUserStatus: (userId: string, status: 'active' | 'suspended') =>
    apiFetch<void>(`/admin/users/${encodeURIComponent(userId)}/suspend`, {
      method: 'POST',
      body: JSON.stringify({ suspended: status === 'suspended' }),
    }),
}

export type SseStatus = 'connecting' | 'connected' | 'disconnected'

/** Exponential reconnect delay (ms), capped; attempt 0 = first retry. */
export function sseReconnectDelay(attempt: number): number {
  return Math.min(30_000, 1_000 * 2 ** Math.max(0, attempt))
}

export const SSE_MAX_RECONNECT_ATTEMPTS = 10

const SSE_EVENT_TYPES = [
  'connected',
  'heartbeat',
  'ping',
  'message.received',
  'message.created',
  'message.updated',
  'otp.detected',
  'alias.created',
  'alias.updated',
  'alias.burned',
  'temp_inbox.expired',
  'quota.warning',
  'quota.updated',
]

/** Events that carry no data change and must not trigger page refetches. */
export function isSseKeepalive(eventType: string): boolean {
  return eventType === 'connected' || eventType === 'heartbeat' || eventType === 'ping'
}

export function useMailForgeEvents(
  enabled: boolean,
  onEvent: (eventType: string, payload: unknown) => void,
): SseStatus {
  const [status, setStatus] = useState<SseStatus>(enabled ? 'connecting' : 'disconnected')
  const handlerRef = useRef(onEvent)
  handlerRef.current = onEvent

  useEffect(() => {
    if (!enabled || typeof EventSource === 'undefined') {
      setStatus('disconnected')
      return
    }
    let closed = false
    let source: EventSource | null = null
    let timer: ReturnType<typeof setTimeout> | null = null
    let attempt = 0

    const handleMessage = (event: MessageEvent) => {
      attempt = 0
      try {
        handlerRef.current(event.type, JSON.parse(event.data))
      } catch {
        handlerRef.current(event.type, event.data)
      }
    }

    const connect = () => {
      if (closed) return
      setStatus('connecting')
      source = new EventSource(`${getApiBaseUrl()}/events`, { withCredentials: true })
      source.onopen = () => {
        attempt = 0
        setStatus('connected')
      }
      source.onerror = () => {
        // Take over reconnection from EventSource's fixed ~3s retry: a
        // missing/501 /events endpoint (or a stream that ends after one
        // heartbeat) must not hammer the API forever. Back off
        // exponentially and give up after a bounded number of failures;
        // pages still work via manual refresh.
        source?.close()
        source = null
        if (closed) return
        if (attempt >= SSE_MAX_RECONNECT_ATTEMPTS) {
          setStatus('disconnected')
          return
        }
        setStatus('connecting')
        timer = setTimeout(connect, sseReconnectDelay(attempt))
        attempt += 1
      }
      for (const type of SSE_EVENT_TYPES) {
        source.addEventListener(type, handleMessage)
      }
    }

    connect()
    return () => {
      closed = true
      if (timer) clearTimeout(timer)
      if (source) {
        for (const type of SSE_EVENT_TYPES) {
          source.removeEventListener(type, handleMessage)
        }
        source.close()
      }
    }
  }, [enabled])

  return status
}
