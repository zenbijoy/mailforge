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
  errors?: string[]
  /** MFA login challenge signalling (Core round-2 contract, feature-detected). */
  mfa_required?: boolean
  challenge_token?: string
}

export interface UserSessionInfo {
  id: string
  email: string
  display_name?: string | null
  is_admin: boolean
  is_verified?: boolean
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
export type AliasStatus = 'active' | 'disabled' | 'expired' | 'burned' | 'deleted'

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
  message_count: number | null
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
  status: string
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
}

export interface AdminOverview {
  users_count: number
  aliases_count: number
  tombstones_count: number
  open_abuse_reports: number
  kill_switches: {
    signups_paused: boolean
    temp_inboxes_paused: boolean
    paused_domains: string[]
  }
  users: Array<{
    id: string
    email: string
    status: 'active' | 'suspended'
    is_admin: boolean
    is_verified: boolean
    display_name: string | null
  }>
  abuse_reports: Array<{
    id: string
    target_address: string
    reason: string
    status: string
    created_at: string
  }>
  audit_logs: Array<{
    id: string
    actor: string
    action: string
    target: string
    created_at: string
  }>
  /** Sub-endpoints (users/abuse/audit) that failed; lists may be incomplete. */
  partial_errors?: string[]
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
