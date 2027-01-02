import { useEffect, useState } from 'react'
import {
  ArrowRight,
  Check,
  Clock,
  Copy,
  KeyRound,
  Lock,
  Plus,
  Shield,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import { mailforgeApi } from '../lib/api'
import { formatBytes, formatDateTime, pct } from '../lib/format'
import type { I18nKey } from '../lib/i18n'
import type { EmailMessageSummary, OtpInfo, PageId, UsageSummary } from '../types'
import { StatusBadge } from '../components/StatusBadge'
import { LoadError } from '../components/LoadError'

interface OverviewPageProps {
  t: (key: I18nKey) => string
  onNavigate: (page: PageId) => void
  onOpenMessage: (id: string) => void
  onToast: (tone: 'success' | 'error', title: string, detail?: string) => void
  refreshTick: number
}

function SegmentedMeter({ percent }: { percent: number }) {
  const segments = 20
  const filled = Math.round((Math.min(100, Math.max(0, percent)) / 100) * segments)
  const tone =
    percent >= 85 ? 'bg-red-500' : percent >= 70 ? 'bg-amber-500' : 'bg-[var(--mf-accent)]'
  return (
    <div className="flex items-center gap-[3px] mt-3" aria-hidden="true">
      {Array.from({ length: segments }).map((_, i) => (
        <span
          key={i}
          className={`h-2 flex-1 rounded-[1px] transition-colors ${
            i < filled ? tone : 'bg-[var(--mf-surface-muted)] border border-[var(--mf-border)]'
          }`}
        />
      ))}
    </div>
  )
}

export function OverviewPage({
  t,
  onNavigate,
  onOpenMessage,
  onToast,
  refreshTick,
}: OverviewPageProps) {
  const [usage, setUsage] = useState<UsageSummary | null>(null)
  const [recent, setRecent] = useState<EmailMessageSummary[]>([])
  const [otps, setOtps] = useState<OtpInfo[]>([])
  const [otpTotal, setOtpTotal] = useState(0)
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState(false)
  const [reloadTick, setReloadTick] = useState(0)
  const [busy, setBusy] = useState(false)
  const [partialError, setPartialError] = useState(false)

  useEffect(() => {
    let active = true
    setLoading(true)
    setLoadError(false)
    setPartialError(false)
    Promise.allSettled([
      mailforgeApi.getUsage(),
      mailforgeApi.listMessages({ folder: 'inbox' }),
      mailforgeApi.listOtps(),
    ])
      .then(([u, m, o]) => {
        if (!active) return
        if (u.status === 'fulfilled') setUsage(u.value)
        if (m.status === 'fulfilled') setRecent(m.value.items.slice(0, 6))
        if (o.status === 'fulfilled') { setOtps(o.value.items.slice(0, 4)); setOtpTotal(o.value.items.length) }
        const rejected = [u, m, o].filter((r) => r.status === 'rejected').length
        if (rejected === 3) {
          setLoadError(true)
        } else if (rejected > 0) {
          setPartialError(true)
        }
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [refreshTick, reloadTick])

  const handleQuickAlias = async () => {
    setBusy(true)
    try {
      const alias = await mailforgeApi.createAlias({})
      onToast('success', 'Alias minted', alias.address)
      onNavigate('aliases')
    } catch (err) {
      onToast('error', 'Failed to create alias', err instanceof Error ? err.message : undefined)
    } finally {
      setBusy(false)
    }
  }

  const handleQuickTemp = async () => {
    setBusy(true)
    try {
      const inbox = await mailforgeApi.createTempInbox(24 * 3600)
      onToast('success', 'Temp inbox ready', inbox.address)
      onNavigate('temp')
    } catch (err) {
      onToast('error', 'Failed to create temp inbox', err instanceof Error ? err.message : undefined)
    } finally {
      setBusy(false)
    }
  }

  const handleCopyOtp = async (otp: OtpInfo) => {
    try {
      await navigator.clipboard.writeText(otp.code)
      setCopiedId(otp.message_id)
      onToast('success', t('copied'))
      setTimeout(() => setCopiedId((prev) => (prev === otp.message_id ? null : prev)), 1500)
    } catch {
      onToast('error', 'Clipboard unavailable')
    }
  }

  const pipelineNodes = [
    { step: '01', label: 'MX EDGE', sub: 'Cloudflare Routing' },
    { step: '02', label: 'HMAC SIGN', sub: 'SHA-256 · 300s' },
    { step: '03', label: 'SANITIZE', sub: 'nh3 · No Scripts' },
    { step: '04', label: 'OTP ENGINE', sub: 'EN / বাংলা' },
    { step: '05', label: 'VAULT', sub: 'AES-256-GCM' },
  ]

  return (
    <div className="space-y-6">
      {/* Editorial masthead */}
      <div className="flex flex-wrap items-end justify-between gap-4 pb-5 border-b border-[var(--mf-border)]">
        <div>
          <p className="mf-mono text-[11px] uppercase tracking-[0.16em] text-[var(--mf-accent)] mb-1.5 inline-flex items-center gap-1.5">
            <Sparkles className="h-3 w-3" /> Signal Desk · Postal Observatory
          </p>
          <h1 className="text-2xl sm:text-3xl font-semibold mf-display">{t('navOverview')}</h1>
          <p className="text-sm text-[var(--mf-text-muted)] mt-1">{t('appTagline')}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={handleQuickAlias}
            className="mf-btn-primary inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-semibold mf-mono uppercase tracking-wider disabled:opacity-60"
          >
            <Plus className="h-3.5 w-3.5" />
            {t('quickCreateAlias')}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={handleQuickTemp}
            className="mf-btn-secondary inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-semibold mf-mono uppercase tracking-wider disabled:opacity-60"
          >
            <Clock className="h-3.5 w-3.5" />
            {t('quickCreateTemp')}
          </button>
        </div>
      </div>

      {loadError && (
        <LoadError
          message={t('loadFailed')}
          retryLabel={t('retry')}
          onRetry={() => setReloadTick((v) => v + 1)}
        />
      )}
      {partialError && !loadError && (
        <p role="alert" className="text-xs text-amber-700 dark:text-amber-300">
          {t('partialLoadWarning')}
        </p>
      )}

      {/* Signature live architecture pipeline strip */}
      <section className="mf-card p-4 overflow-x-auto" aria-label="Inbound security pipeline">
        <div className="flex items-center justify-between gap-2 mb-3">
          <span className="mf-mono text-[10px] uppercase tracking-[0.14em] text-[var(--mf-text-muted)]">
            Active Receive-Only Pipeline
          </span>
          <span className="mf-mono text-[10px] inline-flex items-center gap-1.5 text-[var(--mf-ok)]">
            <Lock className="h-3 w-3" /> Zero Outbound · Zero Snooping
          </span>
        </div>
        <div className="grid grid-cols-5 min-w-[600px] gap-2">
          {pipelineNodes.map((node, idx) => (
            <div key={node.step} className="flex items-center gap-2">
              <div className="flex-1 rounded border border-[var(--mf-border)] bg-[var(--mf-surface-muted)]/60 px-3 py-2">
                <div className="flex items-center justify-between text-[10px] mf-mono text-[var(--mf-text-muted)]">
                  <span>{node.step}</span>
                  <span className="h-1.5 w-1.5 rounded-full bg-[var(--mf-accent)]" />
                </div>
                <p className="text-xs font-semibold mf-mono mt-0.5">{node.label}</p>
                <p className="text-[10px] text-[var(--mf-text-muted)] truncate">{node.sub}</p>
              </div>
              {idx < pipelineNodes.length - 1 && (
                <ArrowRight className="h-3.5 w-3.5 text-[var(--mf-border-strong)] shrink-0" />
              )}
            </div>
          ))}
        </div>
      </section>

      {/* Live OTP Postal Stamp Vault */}
      <section className="space-y-2.5">
        <div className="flex items-center justify-between">
          <h2 className="mf-mono text-[11px] uppercase tracking-[0.14em] font-semibold flex items-center gap-1.5">
            <ShieldCheck className="h-3.5 w-3.5 text-[var(--mf-stamp)]" />
            Live OTP Stamp Vault
          </h2>
          <button
            type="button"
            onClick={() => onNavigate('otp')}
            className="mf-mono text-[11px] text-[var(--mf-accent)] hover:underline inline-flex items-center gap-1"
          >
            Open vault <ArrowRight className="h-3 w-3" />
          </button>
        </div>

        {otps.length === 0 ? (
          <div className="mf-stamp px-4 py-4 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-[var(--mf-text-muted)]">
              No active verification codes yet — incoming EN / বাংলা OTPs stamp here automatically.
            </span>
            <button
              type="button"
              onClick={() => onNavigate('temp')}
              className="mf-mono text-[11px] font-semibold text-[var(--mf-stamp)] hover:underline"
            >
              Drop temp inbox →
            </button>
          </div>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {otps.map((otp) => (
              <button
                key={otp.message_id}
                type="button"
                onClick={() => void handleCopyOtp(otp)}
                className="mf-stamp p-3.5 text-left hover:brightness-95 transition-all group"
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <span className="mf-mono text-[10px] uppercase tracking-wider text-[var(--mf-stamp)] font-semibold">
                    {otp.confidence >= 0.85 ? 'Confirmed' : 'Possible'} · {Math.round(otp.confidence * 100)}%
                  </span>
                  {copiedId === otp.message_id ? (
                    <Check className="h-3.5 w-3.5 text-[var(--mf-ok)]" />
                  ) : (
                    <Copy className="h-3.5 w-3.5 text-[var(--mf-stamp)] opacity-70 group-hover:opacity-100" />
                  )}
                </div>
                <div className="mf-mono text-2xl font-bold tracking-[0.14em] text-[var(--mf-text)]">
                  {otp.code}
                </div>
                <p className="text-[11px] text-[var(--mf-text-muted)] truncate mt-1">
                  {otp.sender}
                </p>
              </button>
            ))}
          </div>
        )}
      </section>

      {/* Architectural 4-column Telemetry Strip with 20-segment LED meters */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="mf-panel-accent p-4 pl-5">
          <p className="mf-mono text-[10px] uppercase tracking-wider text-[var(--mf-text-muted)]">
            {t('kpiAliases')}
          </p>
          <p className="text-xl font-semibold mf-mono mt-1">
            {usage ? `${usage.aliases_used} / ${usage.aliases_limit}` : '—'}
          </p>
          <SegmentedMeter percent={usage ? pct(usage.aliases_used, usage.aliases_limit) : 0} />
        </div>

        <div className="mf-panel-accent p-4 pl-5">
          <p className="mf-mono text-[10px] uppercase tracking-wider text-[var(--mf-text-muted)]">
            {t('kpiTempInboxes')}
          </p>
          <p className="text-xl font-semibold mf-mono mt-1">
            {usage ? `${usage.temp_inboxes_used} / ${usage.temp_inboxes_limit}` : '—'}
          </p>
          <SegmentedMeter
            percent={usage ? pct(usage.temp_inboxes_used, usage.temp_inboxes_limit) : 0}
          />
        </div>

        <div className="mf-panel-accent p-4 pl-5">
          <p className="mf-mono text-[10px] uppercase tracking-wider text-[var(--mf-text-muted)]">
            {t('kpiStorage')}
          </p>
          <p className="text-xl font-semibold mf-mono mt-1">
            {usage
              ? `${formatBytes(usage.storage_used_bytes)} / ${formatBytes(usage.storage_limit_bytes)}`
              : '—'}
          </p>
          <SegmentedMeter
            percent={usage ? pct(usage.storage_used_bytes, usage.storage_limit_bytes) : 0}
          />
        </div>

        <div className="mf-card p-4 flex flex-col justify-between">
          <div>
            <p className="mf-mono text-[10px] uppercase tracking-wider text-[var(--mf-text-muted)]">
              {t('kpiOtpsToday')}
            </p>
            <p className="text-2xl font-bold mf-mono mt-1 text-[var(--mf-stamp)]">
              {loading ? '—' : String(otpTotal)}
            </p>
          </div>
          <div className="flex items-center justify-between pt-2 mt-2 border-t border-[var(--mf-border)]">
            <button
              type="button"
              onClick={() => onNavigate('apikeys')}
              className="mf-mono text-[10px] text-[var(--mf-text-muted)] hover:text-[var(--mf-accent)] inline-flex items-center gap-1"
            >
              <KeyRound className="h-3 w-3" /> API Keys
            </button>
            <button
              type="button"
              onClick={() => onNavigate('settings')}
              className="mf-mono text-[10px] text-[var(--mf-text-muted)] hover:text-[var(--mf-accent)] inline-flex items-center gap-1"
            >
              <Shield className="h-3 w-3" /> 2FA
            </button>
          </div>
        </div>
      </div>

      {/* Editorial Dispatch Feed */}
      <section className="mf-card overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-[var(--mf-border)] bg-[var(--mf-surface-muted)]/40">
          <h2 className="mf-mono text-[11px] uppercase tracking-[0.14em] font-semibold">
            {t('recentActivity')}
          </h2>
          <button
            type="button"
            onClick={() => onNavigate('inbox')}
            className="mf-mono inline-flex items-center gap-1 text-[11px] text-[var(--mf-accent)] hover:underline"
          >
            {t('navInbox')}
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
        {loading ? (
          <div className="p-6 text-sm text-[var(--mf-text-muted)]">{t('loading')}</div>
        ) : recent.length === 0 ? (
          <div className="p-10 text-center space-y-2">
            <p className="text-sm text-[var(--mf-text-muted)]">{t('noActivity')}</p>
          </div>
        ) : (
          <ul className="divide-y divide-[var(--mf-border)]">
            {recent.map((msg) => (
              <li key={msg.id}>
                <button
                  type="button"
                  onClick={() => onOpenMessage(msg.id)}
                  className="w-full text-left px-4 py-3 hover:bg-[var(--mf-surface-muted)] transition-colors flex flex-wrap items-center justify-between gap-2"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      {!msg.is_read && (
                        <span className="h-2 w-2 rounded-full bg-[var(--mf-accent)] shrink-0" />
                      )}
                      <span className="text-sm font-medium truncate">
                        {msg.subject || '(No subject)'}
                      </span>
                      {msg.otp_status === 'confirmed' && <StatusBadge label="OTP" tone="accent" />}
                      {msg.leak_flagged && <StatusBadge label={t('leakBadge')} tone="danger" />}
                    </div>
                    <p className="text-xs text-[var(--mf-text-muted)] truncate mt-0.5 mf-mono">
                      {msg.sender} → {msg.alias_address}
                    </p>
                  </div>
                  <span className="text-[11px] text-[var(--mf-text-muted)] mf-mono shrink-0">
                    {formatDateTime(msg.received_at)}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  )
}
