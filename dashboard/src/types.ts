export type Locale = 'en' | 'bn'
export type Theme = 'light' | 'dark'

export type PageId =
  | 'overview'
  | 'inbox'
  | 'message'
  | 'otp'
  | 'aliases'
  | 'temp'
  | 'apikeys'
  | 'webhooks'
  | 'docs'
  | 'usage'
  | 'settings'
  | 'admin'

export interface ProblemDetails {
  type?: string
  title: string
  status: number
  detail?: string
  instance?: string
  code?: string
  errors?: Record<string, string[]>
}

export interface UserSessionInfo {
  id: string
  email: string
  display_name?: string | null
  recovery_email?: string | null
  is_admin: boolean
  csrf_token: string
  locale?: Locale
  privacy_shield_enabled?: boolean
  ai_fallback_enabled?: boolean
  totp_enabled?: boolean
  passkey_count?: number
  created_at: string
}

export interface ActiveSessionItem {
  id: string
  user_agent?: string | null
  device?: string
  ip_prefix?: string | null
  created_at: string
  expires_at?: string
  last_active_at?: string
  is_current?: boolean
  current?: boolean
}

export type AliasKind = 'permanent' | 'temporary'
export type AliasStatus = 'active' | 'disabled' | 'expired' | 'burned'

export interface SenderRule {
  id: string
  alias_id?: string
  match_field: 'sender_domain' | 'sender_email' | 'subject'
  match_pattern: string
  action: 'archive' | 'spam' | 'notify' | 'webhook' | 'allow' | 'block'
  priority: number
}

export interface EmailAlias {
  id: string
  address: string
  local_part: string
  domain: string
  kind: AliasKind
  status: AliasStatus
  notes: string | null
  first_sender_domain: string | null
  leak_flagged: boolean
  expires_at: string | null
  message_count: number
  created_at: string
  rules?: SenderRule[]
}

export type AuthVerdict = 'pass' | 'fail' | 'softfail' | 'none' | 'unknown'
export type OtpConfidenceStatus = 'confirmed' | 'possible' | 'none'
export type MessageFolder = 'inbox' | 'archived' | 'spam' | 'trash'

export interface OtpInfo {
  id: string
  message_id: string
  alias_address: string
  code: string
  sender: string
  subject: string
  confidence: number
  status: OtpConfidenceStatus
  signals: string[]
  received_at: string
}

export interface AttachmentItem {
  id: string
  filename: string
  content_type: string
  size_bytes: number
  sha256: string
  download_url: string
}

export interface TrustSignals {
  spf: AuthVerdict
  dkim: AuthVerdict
  dmarc: AuthVerdict
  punycode_flagged: boolean
  homograph_flagged: boolean
  reply_to_mismatch: boolean
  link_mismatch_count: number
  warnings: string[]
}

export interface EmailMessageSummary {
  id: string
  alias_id: string
  alias_address: string
  sender: string
  sender_domain: string
  subject: string
  snippet: string
  folder: MessageFolder
  is_read: boolean
  leak_flagged: boolean
  trust_status: 'verified' | 'warning' | 'danger' | 'unknown'
  has_attachments: boolean
  otp_status: OtpConfidenceStatus
  received_at: string
}

export interface EmailMessageDetail extends EmailMessageSummary {
  text_plain: string | null
  html_body: string | null
  reply_to?: string | null
  attachments: AttachmentItem[]
  otp: OtpInfo | null
  trust: TrustSignals
  blocked_remote_images_count?: number
  stripped_tracking_params_count?: number
}

export interface ApiKeyItem {
  id: string
  name: string
  prefix: string
  scopes: string[]
  expires_at: string | null
  last_used_at: string | null
  revoked_at: string | null
  created_at: string
}

export interface CreatedApiKeyResponse extends ApiKeyItem {
  plaintext_key: string
}

export interface WebhookDeliveryItem {
  id: string
  event_type: string
  status_code: number | null
  attempt: number
  delivered: boolean
  error: string | null
  created_at: string
}

export interface WebhookItem {
  id: string
  url: string
  description: string | null
  events: string[]
  include_otp: boolean
  enabled: boolean
  secret_prefix: string
  last_delivery_at: string | null
  created_at: string
  deliveries?: WebhookDeliveryItem[]
}

export interface UsageSummary {
  aliases_used: number
  aliases_limit: number
  temp_inboxes_used: number
  temp_inboxes_limit: number
  storage_used_bytes: number
  storage_limit_bytes: number
  otps_today: number
  daily_api_requests: number
  daily_api_limit: number
  daily_inbound_count: number
  daily_inbound_limit: number
}

export interface AdminOverview {
  workers_req_pct: number
  d1_storage_pct: number
  db_storage_pct: number
  pending_buffer_depth: number
  canary_healthy: boolean
  canary_last_at: string | null
  kill_switches: {
    signups_paused: boolean
    temp_inboxes_paused: boolean
    paused_domains: string[]
  }
  users: Array<{
    id: string
    email: string
    status: 'active' | 'suspended'
    alias_count: number
    storage_bytes: number
    created_at: string
  }>
  abuse_reports: Array<{
    id: string
    reporter: string
    target_address: string
    reason: string
    status: 'open' | 'resolved'
    created_at: string
  }>
  audit_logs: Array<{
    id: string
    actor: string
    action: string
    target: string
    created_at: string
  }>
}

export interface CursorPage<T> {
  items: T[]
  next_cursor: string | null
  has_more: boolean
}

export interface ToastMessage {
  id: string
  tone: 'success' | 'error' | 'info' | 'warning'
  title: string
  detail?: string
}
