import { useEffect, useState } from 'react'
import { BarChart3, Info } from 'lucide-react'
import { mailforgeApi } from '../lib/api'
import { formatBytes, pct } from '../lib/format'
import type { I18nKey } from '../lib/i18n'
import type { UsageSummary } from '../types'
import { LoadError } from '../components/LoadError'

interface UsagePageProps {
  t: (key: I18nKey) => string
}

export function UsagePage({ t }: UsagePageProps) {
  const [usage, setUsage] = useState<UsageSummary | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState(false)
  const [reloadTick, setReloadTick] = useState(0)

  useEffect(() => {
    let active = true
    setLoading(true)
    setLoadError(false)
    mailforgeApi
      .getUsage()
      .then((u) => { if (active) setUsage(u) })
      .catch(() => { if (active) setLoadError(true) })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [reloadTick])

  const rows = usage
    ? [
        { label: t('kpiAliases'), used: usage.aliases_used, limit: usage.aliases_limit, text: `${usage.aliases_used} / ${usage.aliases_limit}` },
        { label: t('kpiTempInboxes'), used: usage.temp_inboxes_used, limit: usage.temp_inboxes_limit, text: `${usage.temp_inboxes_used} / ${usage.temp_inboxes_limit}` },
        { label: t('kpiStorage'), used: usage.storage_used_bytes, limit: usage.storage_limit_bytes, text: `${formatBytes(usage.storage_used_bytes)} / ${formatBytes(usage.storage_limit_bytes)}` },
      ]
    : []

  return (
    <div className="space-y-5">
      <h1 className="text-xl font-semibold tracking-tight flex items-center gap-2">
        <BarChart3 className="h-5 w-5 text-[var(--mf-accent)]" />
        {t('usageTitle')}
      </h1>

      <div className="mf-card p-4 border-teal-500/30 bg-teal-500/10 flex items-start gap-2.5 text-xs">
        <Info className="h-4 w-4 text-[var(--mf-accent)] shrink-0 mt-0.5" />
        <p>{t('usageTransparencyNote')}</p>
      </div>

      {loadError && !loading ? (
        <LoadError message={t('loadFailed')} retryLabel={t('retry')} onRetry={() => setReloadTick((v) => v + 1)} />
      ) : (
      <div className="mf-card p-5 space-y-5">
        {loading ? (
          <p className="text-sm text-[var(--mf-text-muted)]">{t('loading')}</p>
        ) : rows.length === 0 ? (
          <p className="text-sm text-[var(--mf-text-muted)]">Quota data unavailable while offline.</p>
        ) : (
          rows.map((row) => {
            const p = pct(row.used, row.limit)
            return (
              <div key={row.label} className="space-y-1.5">
                <div className="flex items-center justify-between text-sm">
                  <span className="font-medium">{row.label}</span>
                  <span className="mf-mono text-xs text-[var(--mf-text-muted)]">{row.text} ({p}%)</span>
                </div>
                <div
                  className="h-2.5 rounded-full bg-[var(--mf-surface-muted)] overflow-hidden"
                  role="progressbar"
                  aria-label={row.label}
                  aria-valuenow={p}
                  aria-valuemin={0}
                  aria-valuemax={100}
                >
                  <div
                    className={`h-full rounded-full transition-all ${
                      p >= 85 ? 'bg-red-500' : p >= 70 ? 'bg-amber-500' : 'bg-[var(--mf-accent)]'
                    }`}
                    style={{ width: `${p}%` }}
                  />
                </div>
              </div>
            )
          })
        )}
      </div>
      )}
    </div>
  )
}
