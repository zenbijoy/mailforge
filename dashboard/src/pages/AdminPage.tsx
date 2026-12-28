import { useEffect, useState } from 'react'
import { Activity, AlertTriangle, ShieldAlert, ShieldCheck } from 'lucide-react'
import { mailforgeApi } from '../lib/api'
import { formatBytes, formatDateTime } from '../lib/format'
import type { I18nKey } from '../lib/i18n'
import type { AdminOverview } from '../types'
import { StatusBadge } from '../components/StatusBadge'

interface AdminPageProps {
  t: (key: I18nKey) => string
  onToast: (tone: 'success' | 'error', title: string, detail?: string) => void
}

export function AdminPage({ t, onToast }: AdminPageProps) {
  const [data, setData] = useState<AdminOverview | null>(null)
  const [loading, setLoading] = useState(true)

  const load = async () => {
    setLoading(true)
    try {
      setData(await mailforgeApi.getAdminOverview())
    } catch {
      // Offline banner shows connectivity
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void load()
  }, [])

  const toggleKillSwitch = async (key: 'signups_paused' | 'temp_inboxes_paused', value: boolean) => {
    if (!data) return
    try {
      const updated = await mailforgeApi.updateKillSwitches({ [key]: value })
      setData({ ...data, kill_switches: updated })
      onToast('success', 'Kill switch updated')
    } catch (err) {
      onToast('error', 'Failed to update kill switch', err instanceof Error ? err.message : undefined)
    }
  }

  const toggleUserStatus = async (userId: string, current: 'active' | 'suspended') => {
    const next = current === 'active' ? 'suspended' : 'active'
    try {
      await mailforgeApi.setUserStatus(userId, next)
      onToast('success', `User ${next}`)
      await load()
    } catch (err) {
      onToast('error', 'Update failed', err instanceof Error ? err.message : undefined)
    }
  }

  const gaugeColor = (p: number) => (p >= 85 ? 'bg-red-500' : p >= 70 ? 'bg-amber-500' : 'bg-emerald-500')

  return (
    <div className="space-y-5">
      <h1 className="text-xl font-semibold tracking-tight flex items-center gap-2">
        <ShieldAlert className="h-5 w-5 text-amber-500" />
        {t('adminTitle')}
      </h1>

      <div className="mf-card p-4 border-teal-500/35 bg-teal-500/10 flex items-start gap-2.5 text-sm">
        <ShieldCheck className="h-5 w-5 text-[var(--mf-accent)] shrink-0 mt-0.5" />
        <p className="font-medium">{t('adminNoMailBanner')}</p>
      </div>

      {loading ? (
        <div className="mf-card p-8 text-center text-sm text-[var(--mf-text-muted)]">{t('loading')}</div>
      ) : !data ? (
        <div className="mf-card p-8 text-center text-sm text-[var(--mf-text-muted)]">Admin telemetry unavailable while offline.</div>
      ) : (
        <>
          {/* Free-tier gauges */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {[
              { label: 'Workers req/day', value: data.workers_req_pct },
              { label: 'D1 buffer storage', value: data.d1_storage_pct },
              { label: 'Core DB storage', value: data.db_storage_pct },
            ].map((g) => (
              <div key={g.label} className="mf-card p-4 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium">{g.label}</span>
                  <span className="mf-mono font-semibold">{g.value}%</span>
                </div>
                <div className="h-2.5 rounded-full bg-[var(--mf-surface-muted)] overflow-hidden">
                  <div className={`h-full rounded-full ${gaugeColor(g.value)}`} style={{ width: `${Math.min(100, g.value)}%` }} />
                </div>
                <p className="text-[11px] text-[var(--mf-text-muted)]">70% alert · 85% auto-pause signups</p>
              </div>
            ))}
          </div>

          {/* Kill switches & Queue/Canary */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <section className="mf-card p-5 space-y-3">
              <h2 className="text-sm font-semibold flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-amber-500" /> {t('adminKillSwitches')}
              </h2>
              <label className="flex items-center justify-between text-sm cursor-pointer">
                <span>{t('adminSignupsPaused')}</span>
                <input
                  type="checkbox"
                  checked={data.kill_switches.signups_paused}
                  onChange={(e) => toggleKillSwitch('signups_paused', e.target.checked)}
                  className="h-4 w-4 accent-red-500"
                />
              </label>
              <label className="flex items-center justify-between text-sm cursor-pointer">
                <span>{t('adminTempPaused')}</span>
                <input
                  type="checkbox"
                  checked={data.kill_switches.temp_inboxes_paused}
                  onChange={(e) => toggleKillSwitch('temp_inboxes_paused', e.target.checked)}
                  className="h-4 w-4 accent-red-500"
                />
              </label>
              <p className="text-xs text-[var(--mf-text-muted)]">
                {t('adminDisabledDomains')}: {data.kill_switches.paused_domains.join(', ') || 'None'}
              </p>
            </section>

            <section className="mf-card p-5 space-y-2">
              <h2 className="text-sm font-semibold flex items-center gap-2">
                <Activity className="h-4 w-4 text-[var(--mf-accent)]" /> Queue & Canary Health
              </h2>
              <div className="flex items-center gap-2">
                <StatusBadge label={data.canary_healthy ? 'Canary OK' : 'Canary Alert'} tone={data.canary_healthy ? 'success' : 'danger'} />
                <StatusBadge label={`Buffer depth: ${data.pending_buffer_depth}`} tone={data.pending_buffer_depth > 0 ? 'warning' : 'neutral'} mono />
              </div>
              <p className="text-xs text-[var(--mf-text-muted)] mf-mono">Last canary: {formatDateTime(data.canary_last_at)}</p>
            </section>
          </div>

          {/* Users */}
          <section className="mf-card overflow-hidden">
            <h2 className="text-sm font-semibold px-4 py-3 border-b border-[var(--mf-border)]">{t('adminUsers')}</h2>
            <ul className="divide-y divide-[var(--mf-border)]">
              {data.users.map((u) => (
                <li key={u.id} className="px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-sm">
                  <div>
                    <span className="font-medium">{u.email}</span>{' '}
                    <StatusBadge label={u.status} tone={u.status === 'active' ? 'success' : 'danger'} />
                    <p className="text-xs text-[var(--mf-text-muted)] mf-mono">
                      {u.alias_count} aliases · {formatBytes(u.storage_bytes)}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => toggleUserStatus(u.id, u.status)}
                    className="mf-btn-secondary px-2.5 py-1 rounded text-xs"
                  >
                    {u.status === 'active' ? t('adminSuspendBtn') : t('adminActivateBtn')}
                  </button>
                </li>
              ))}
            </ul>
          </section>

          {/* Abuse Reports & Audit Logs */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <section className="mf-card overflow-hidden">
              <h2 className="text-sm font-semibold px-4 py-3 border-b border-[var(--mf-border)]">{t('adminAbuseReports')}</h2>
              <ul className="divide-y divide-[var(--mf-border)] text-xs">
                {data.abuse_reports.length === 0 ? (
                  <li className="p-4 text-[var(--mf-text-muted)]">No open abuse reports.</li>
                ) : (
                  data.abuse_reports.map((r) => (
                    <li key={r.id} className="p-3 space-y-0.5">
                      <div className="flex justify-between">
                        <span className="mf-mono font-medium">{r.target_address}</span>
                        <StatusBadge label={r.status} tone={r.status === 'open' ? 'warning' : 'success'} />
                      </div>
                      <p className="text-[var(--mf-text-muted)]">{r.reason}</p>
                    </li>
                  ))
                )}
              </ul>
            </section>

            <section className="mf-card overflow-hidden">
              <h2 className="text-sm font-semibold px-4 py-3 border-b border-[var(--mf-border)]">{t('adminAuditLogs')}</h2>
              <ul className="divide-y divide-[var(--mf-border)] text-xs">
                {data.audit_logs.map((l) => (
                  <li key={l.id} className="p-3 flex justify-between gap-2">
                    <span className="truncate"><strong className="mf-mono">{l.action}</strong> · {l.target} ({l.actor})</span>
                    <span className="mf-mono text-[var(--mf-text-muted)] shrink-0">{formatDateTime(l.created_at)}</span>
                  </li>
                ))}
              </ul>
            </section>
          </div>
        </>
      )}
    </div>
  )
}
