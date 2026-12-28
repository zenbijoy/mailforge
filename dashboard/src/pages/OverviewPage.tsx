import { useEffect, useState } from 'react'
import { AtSign, Clock, HardDrive, Plus, ShieldCheck, ArrowRight } from 'lucide-react'
import { mailforgeApi } from '../lib/api'
import { formatBytes, formatDateTime, pct } from '../lib/format'
import type { I18nKey } from '../lib/i18n'
import type { EmailMessageSummary, PageId, UsageSummary } from '../types'
import { StatusBadge } from '../components/StatusBadge'

interface OverviewPageProps {
  t: (key: I18nKey) => string
  onNavigate: (page: PageId) => void
  onOpenMessage: (id: string) => void
  onToast: (tone: 'success' | 'error', title: string, detail?: string) => void
  refreshTick: number
}

export function OverviewPage({ t, onNavigate, onOpenMessage, onToast, refreshTick }: OverviewPageProps) {
  const [usage, setUsage] = useState<UsageSummary | null>(null)
  const [recent, setRecent] = useState<EmailMessageSummary[]>([])
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let active = true
    setLoading(true)
    Promise.all([mailforgeApi.getUsage(), mailforgeApi.listMessages({ folder: 'inbox' })])
      .then(([u, m]) => {
        if (!active) return
        setUsage(u)
        setRecent(m.items.slice(0, 6))
      })
      .catch(() => {
        // Offline banner handles connection errors honestly
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [refreshTick])

  const handleQuickAlias = async () => {
    setBusy(true)
    try {
      const alias = await mailforgeApi.createAlias({})
      onToast('success', 'Alias created', alias.address)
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
      onToast('success', 'Temp inbox created', inbox.address)
      onNavigate('temp')
    } catch (err) {
      onToast('error', 'Failed to create temp inbox', err instanceof Error ? err.message : undefined)
    } finally {
      setBusy(false)
    }
  }

  const kpis = [
    {
      label: t('kpiAliases'),
      value: usage ? `${usage.aliases_used} / ${usage.aliases_limit}` : '—',
      percent: usage ? pct(usage.aliases_used, usage.aliases_limit) : 0,
      icon: AtSign,
    },
    {
      label: t('kpiTempInboxes'),
      value: usage ? `${usage.temp_inboxes_used} / ${usage.temp_inboxes_limit}` : '—',
      percent: usage ? pct(usage.temp_inboxes_used, usage.temp_inboxes_limit) : 0,
      icon: Clock,
    },
    {
      label: t('kpiStorage'),
      value: usage ? `${formatBytes(usage.storage_used_bytes)} / ${formatBytes(usage.storage_limit_bytes)}` : '—',
      percent: usage ? pct(usage.storage_used_bytes, usage.storage_limit_bytes) : 0,
      icon: HardDrive,
    },
    {
      label: t('kpiOtpsToday'),
      value: usage ? String(usage.otps_today) : '—',
      percent: null,
      icon: ShieldCheck,
    },
  ]

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{t('navOverview')}</h1>
          <p className="text-sm text-[var(--mf-text-muted)]">{t('appTagline')}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={handleQuickAlias}
            className="mf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-sm font-medium disabled:opacity-60"
          >
            <Plus className="h-4 w-4" />
            {t('quickCreateAlias')}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={handleQuickTemp}
            className="mf-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-sm font-medium disabled:opacity-60"
          >
            <Clock className="h-4 w-4" />
            {t('quickCreateTemp')}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {kpis.map((kpi) => {
          const Icon = kpi.icon
          return (
            <div key={kpi.label} className="mf-card p-4">
              <div className="flex items-center justify-between text-[var(--mf-text-muted)] mb-2">
                <span className="text-xs font-medium">{kpi.label}</span>
                <Icon className="h-4 w-4" />
              </div>
              <div className="text-xl font-semibold mf-mono">{kpi.value}</div>
              {kpi.percent !== null && (
                <div className="mt-3 h-1.5 w-full rounded-full bg-[var(--mf-surface-muted)] overflow-hidden">
                  <div
                    className={`h-full rounded-full ${
                      kpi.percent >= 85 ? 'bg-red-500' : kpi.percent >= 70 ? 'bg-amber-500' : 'bg-[var(--mf-accent)]'
                    }`}
                    style={{ width: `${kpi.percent}%` }}
                  />
                </div>
              )}
            </div>
          )
        })}
      </div>

      <section className="mf-card overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-[var(--mf-border)]">
          <h2 className="text-sm font-semibold">{t('recentActivity')}</h2>
          <button
            type="button"
            onClick={() => onNavigate('inbox')}
            className="inline-flex items-center gap-1 text-xs text-[var(--mf-accent)] hover:underline"
          >
            {t('navInbox')}
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
        {loading ? (
          <div className="p-6 text-sm text-[var(--mf-text-muted)]">{t('loading')}</div>
        ) : recent.length === 0 ? (
          <div className="p-8 text-center text-sm text-[var(--mf-text-muted)]">{t('noActivity')}</div>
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
                      {!msg.is_read && <span className="h-2 w-2 rounded-full bg-[var(--mf-accent)] shrink-0" />}
                      <span className="text-sm font-medium truncate">{msg.subject || '(No subject)'}</span>
                      {msg.otp_status === 'confirmed' && <StatusBadge label="OTP" tone="accent" />}
                      {msg.leak_flagged && <StatusBadge label={t('leakBadge')} tone="danger" />}
                    </div>
                    <p className="text-xs text-[var(--mf-text-muted)] truncate mt-0.5">
                      {msg.sender} → <span className="mf-mono">{msg.alias_address}</span>
                    </p>
                  </div>
                  <span className="text-xs text-[var(--mf-text-muted)] mf-mono shrink-0">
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
