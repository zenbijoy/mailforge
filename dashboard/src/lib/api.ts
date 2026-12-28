import { useEffect, useState } from 'react'
import type {
  ActiveSessionItem,
  AdminOverview,
  ApiKeyItem,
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
  WebhookItem,
} from '../types'

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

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

export function setCsrfToken(token: string | null): void {
  csrfToken = token
}

export function getCsrfToken(): string | null {
  return csrfToken
}

export function getApiBaseUrl(): string {
  const configured = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.trim()
  return configured ? configured.replace(/\/+$/, '') : '/api/v1'
}

export async function parseProblemResponse(response: Response): Promise<ProblemDetails> {
  const contentType = response.headers.get('content-type') || ''
  if (contentType.includes('application/problem+json') || contentType.includes('application/json')) {
    try {
      const body = (await response.json()) as Partial<ProblemDetails>
      return {
        type: body.type,
        title: body.title || response.statusText || `HTTP ${response.status}`,
        status: body.status ?? response.status,
        detail: body.detail,
        instance: body.instance,
        code: body.code,
        errors: body.errors,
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
  if (MUTATING_METHODS.has(method) && csrfToken) {
    headers['X-CSRF-Token'] = csrfToken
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
    throw new ApiError(await parseProblemResponse(response))
  }

  if (response.status === 204) {
    return undefined as T
  }
  return (await response.json()) as T
}

export const mailforgeApi = {
  // Auth
  me: () => apiFetch<UserSessionInfo>('/auth/me'),
  login: (email: string, password: string) =>
    apiFetch<UserSessionInfo>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  register: (payload: {
    email: string
    password: string
    display_name?: string | null
    invite_code?: string | null
  }) =>
    apiFetch<UserSessionInfo>('/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  logout: () => apiFetch<void>('/auth/logout', { method: 'POST' }),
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
  listSessions: () => apiFetch<ActiveSessionItem[]>('/auth/sessions'),
  revokeSession: (sessionId: string) =>
    apiFetch<void>(`/auth/sessions/${encodeURIComponent(sessionId)}`, { method: 'DELETE' }),

  // Usage
  getUsage: () => apiFetch<UsageSummary>('/usage'),

  // Aliases
  listAliases: (params?: { kind?: 'permanent' | 'temporary'; q?: string }) => {
    const qs = new URLSearchParams()
    if (params?.kind) qs.set('kind', params.kind)
    if (params?.q) qs.set('q', params.q)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return apiFetch<CursorPage<EmailAlias>>(`/aliases${suffix}`)
  },
  createAlias: (payload: { domain?: string | null; local_part?: string | null; notes?: string | null }) =>
    apiFetch<EmailAlias>('/aliases', {
      method: 'POST',
      body: JSON.stringify(payload),
      idempotencyKey: crypto.randomUUID(),
    }),
  updateAlias: (id: string, payload: { status?: 'active' | 'disabled'; notes?: string }) =>
    apiFetch<EmailAlias>(`/aliases/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  burnAlias: (id: string, replace = false, tombstone = true) =>
    apiFetch<{ burned: EmailAlias; replacement?: EmailAlias }>(
      `/aliases/${encodeURIComponent(id)}/burn`,
      {
        method: 'POST',
        body: JSON.stringify({ replace, tombstone }),
      },
    ),
  createSenderRule: (
    aliasId: string,
    rule: { match_field: string; match_pattern: string; action: string; priority?: number },
  ) =>
    apiFetch<SenderRule>(`/aliases/${encodeURIComponent(aliasId)}/rules`, {
      method: 'POST',
      body: JSON.stringify({
        match_field: rule.match_field,
        match_pattern: rule.match_pattern,
        action: rule.action,
        priority: rule.priority ?? 100,
      }),
    }),
  deleteSenderRule: (aliasId: string, ruleId: string) =>
    apiFetch<void>(
      `/aliases/${encodeURIComponent(aliasId)}/rules/${encodeURIComponent(ruleId)}`,
      { method: 'DELETE' },
    ),

  // Temp inboxes
  createTempInbox: (ttlSeconds: number) =>
    apiFetch<EmailAlias>('/temporary-inboxes', {
      method: 'POST',
      body: JSON.stringify({ ttl_seconds: ttlSeconds }),
      idempotencyKey: crypto.randomUUID(),
    }),
  deleteTempInbox: (id: string) =>
    apiFetch<void>(`/temporary-inboxes/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  waitForOtp: (aliasId: string, timeoutSeconds = 30) => {
    const qs = new URLSearchParams({ for: 'otp', timeout: String(timeoutSeconds) })
    return apiFetch<OtpInfo | null>(
      `/temporary-inboxes/${encodeURIComponent(aliasId)}/wait?${qs.toString()}`,
    )
  },

  // Messages
  listMessages: (params?: {
    folder?: MessageFolder | 'all' | 'unread'
    alias_id?: string
    q?: string
  }) => {
    const qs = new URLSearchParams()
    if (params?.folder && params.folder !== 'all') qs.set('folder', params.folder)
    if (params?.alias_id) qs.set('alias_id', params.alias_id)
    if (params?.q) qs.set('q', params.q)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return apiFetch<CursorPage<EmailMessageSummary>>(`/messages${suffix}`)
  },
  getMessage: (id: string) =>
    apiFetch<EmailMessageDetail>(`/messages/${encodeURIComponent(id)}`),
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
  bulkUpdateMessages: (
    ids: string[],
    action: 'read' | 'unread' | 'archive' | 'spam' | 'trash' | 'restore' | 'delete',
  ) =>
    Promise.all(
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
    ).then(() => undefined),

  // OTPs
  listOtps: (status?: 'confirmed' | 'possible') => {
    const suffix = status ? `?status=${encodeURIComponent(status)}` : ''
    return apiFetch<CursorPage<OtpInfo>>(`/otps${suffix}`)
  },

  // API keys
  listApiKeys: () => apiFetch<ApiKeyItem[]>('/api-keys'),
  createApiKey: (payload: { name: string; scopes: string[]; expires_in_days?: number }) =>
    apiFetch<CreatedApiKeyResponse>('/api-keys', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  revokeApiKey: (id: string) =>
    apiFetch<void>(`/api-keys/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // Webhooks
  listWebhooks: () => apiFetch<WebhookItem[]>('/webhooks'),
  createWebhook: (payload: {
    url: string
    events: string[]
    include_otp: boolean
  }) =>
    apiFetch<WebhookItem>('/webhooks', {
      method: 'POST',
      body: JSON.stringify({
        url: payload.url,
        events: payload.events,
        include_otp: payload.include_otp,
      }),
    }),
  updateWebhook: (id: string, payload: Partial<Pick<WebhookItem, 'enabled' | 'include_otp' | 'events'>>) =>
    apiFetch<WebhookItem>(`/webhooks/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  rotateWebhookSecret: (id: string) =>
    apiFetch<{ secret_prefix: string; signing_secret: string }>(
      `/webhooks/${encodeURIComponent(id)}/rotate-secret`,
      { method: 'POST' },
    ),
  redeliverWebhook: (id: string, deliveryId: string) =>
    apiFetch<void>(
      `/webhooks/${encodeURIComponent(id)}/deliveries/${encodeURIComponent(deliveryId)}/redeliver`,
      { method: 'POST' },
    ),
  deleteWebhook: (id: string) =>
    apiFetch<void>(`/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // Account export/delete (UI preferences persist locally in localStorage)
  exportAccountData: () => apiFetch<Record<string, unknown>>('/account/export', { method: 'POST' }),
  deleteAccount: (password: string) =>
    apiFetch<void>('/account', {
      method: 'DELETE',
      body: JSON.stringify({ password }),
    }),

  // MFA (TOTP + recovery codes)
  getMfaStatus: () =>
    apiFetch<{
      totp_enabled: boolean
      passkey_count: number
      recovery_codes_remaining: number
      webauthn_available: boolean
    }>('/mfa/status'),
  setupTotp: (label = 'Authenticator') =>
    apiFetch<{ id: string; secret: string; otpauth_uri: string }>('/mfa/totp/setup', {
      method: 'POST',
      body: JSON.stringify({ label }),
    }),
  verifyTotp: (code: string) =>
    apiFetch<{ verified: boolean; recovery_codes: string[] }>('/mfa/totp/verify', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),
  disableTotp: (code: string) =>
    apiFetch<{ disabled: boolean }>('/mfa/totp/disable', {
      method: 'POST',
      body: JSON.stringify({ code }),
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
  listDomains: () =>
    apiFetch<{
      items: Array<{
        id: string
        domain: string
        status: string
        verification_token?: string
      }>
    }>('/domains'),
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

  // Admin
  getAdminOverview: () => apiFetch<AdminOverview>('/admin/overview'),
  updateKillSwitches: (payload: {
    signups_paused?: boolean | null
    temp_inboxes_paused?: boolean | null
    paused_domains?: string[] | null
  }) =>
    apiFetch<AdminOverview['kill_switches']>('/admin/kill-switches', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  setUserStatus: (userId: string, status: 'active' | 'suspended') =>
    apiFetch<void>(`/admin/users/${encodeURIComponent(userId)}/suspend`, {
      method: 'POST',
      body: JSON.stringify({ suspended: status === 'suspended' }),
    }),
}

export type SseStatus = 'connecting' | 'connected' | 'disconnected'

export function useMailForgeEvents(
  enabled: boolean,
  onEvent: (eventType: string, payload: unknown) => void,
): SseStatus {
  const [status, setStatus] = useState<SseStatus>(enabled ? 'connecting' : 'disconnected')

  useEffect(() => {
    if (!enabled || typeof EventSource === 'undefined') {
      setStatus('disconnected')
      return
    }
    setStatus('connecting')
    const source = new EventSource(`${getApiBaseUrl()}/events`, { withCredentials: true })

    source.onopen = () => setStatus('connected')
    source.onerror = () => setStatus('disconnected')

    const handleMessage = (event: MessageEvent) => {
      try {
        onEvent(event.type, JSON.parse(event.data))
      } catch {
        onEvent(event.type, event.data)
      }
    }

    const types = ['message.received', 'otp.detected', 'alias.updated', 'quota.warning']
    for (const type of types) {
      source.addEventListener(type, handleMessage)
    }

    return () => {
      for (const type of types) {
        source.removeEventListener(type, handleMessage)
      }
      source.close()
    }
  }, [enabled, onEvent])

  return status
}
