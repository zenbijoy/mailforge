import { useEffect, useState } from 'react'
import { Activity, AlertTriangle, Lock, Power, ShieldAlert, ShieldCheck } from 'lucide-react'
import { mailforgeApi } from '../lib/api'
import { formatDateTime } from '../lib/format'
import type { I18nKey } from '../lib/i18n'
import type { AdminOverview } from '../types'
import { StatusBadge } from '../components/StatusBadge'
import { LoadError } from '../components/LoadError'

interface AdminPageProps {
  t: (key: I18nKey) => string
  onToast: (tone: 'success' | 'error', title: string, detail?: string) => void
}

export function AdminPage({ t, onToast }: AdminPageProps) {
  const [data, setData] = useState<AdminOverview | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState(false)

  const load = async () => {
    setLoading(true)
    setLoadError(false)
    try {
      setData(await mailforgeApi.getAdminOverview())
    } catch {
      setLoadError(true)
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

  return (
    <div className="space-y-6">
      {/* Control Tower Masthead */}
      <div className="flex flex-wrap items-end justify-between gap-3 pb-4 border-b border-[var(--mf-border)]">
        <div>
          <p className="mf-mono text-[10px] uppercase tracking-[0.16em] text-[var(--mf-stamp)] mb-1">
            Operations Room · Role-Gated Telemetry
          </p>
          <h1 className="text-2xl font-semibold mf-display flex items-center gap-2">
            <ShieldAlert className="h-5 w-5 text-[var(--mf-stamp)]" />
            {t('adminTitle')}
          </h1>
        </div>
        <span className="mf-stamp-seal px-3 py-1.5 inline-flex items-center gap-1.5 mf-mono text-[11px] font-semibold text-[var(--mf-accent)]">
          <Lock className="h-3.5 w-3.5" /> SEALED MAIL · NO BODY ACCESS
        </span>
      </div>

      <div className="mf-panel-accent p-4 pl-5 flex items-start gap-2.5 text-sm">
        <ShieldCheck className="h-5 w-5 text-[var(--mf-accent)] shrink-0 mt-0.5" />
        <p className="font-medium">{t('adminNoMailBanner')}</p>
      </div>

      {data && data.partial_errors && data.partial_errors.length > 0 && (
        <p role="alert" className="text-xs text-amber-700 dark:text-amber-300">
          {t('partialLoadWarning')} ({data.partial_errors.join(', ')})
        </p>
      )}

      {loading ? (
        <div className="mf-card p-8 text-center text-sm text-[var(--mf-text-muted)]">{t('loading')}</div>
      ) : loadError || !data ? (
        <LoadError message={t('loadFailed')} retryLabel={t('retry')} onRetry={() => void load()} />
      ) : (
        <>
          {/* Real Core counts (no fabricated free-tier percentages) */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {[
              { label: t('adminUsers'), value: data.users_count },
              { label: t('navAliases'), value: data.aliases_count },
              { label: 'Tombstoned addresses', value: data.tombstones_count },
              { label: t('adminAbuseReports'), value: data.open_abuse_reports },
            ].map((stat) => (
              <div key={stat.label} className="mf-panel-accent p-4 pl-5">
                <p className="mf-mono text-[10px] uppercase tracking-wider text-[var(--mf-text-muted)]">
                  {stat.label}
                </p>
                <p className="text-2xl font-semibold mf-mono mt-1">{stat.value}</p>
              </div>
            ))}
          </div>

          {/* Hardware circuit-breaker kill switches & Canary desk */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <section className="mf-card p-5 space-y-3">
              <h2 className="mf-mono text-[11px] uppercase tracking-[0.14em] font-semibold flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-[var(--mf-stamp)]" /> {t('adminKillSwitches')}
              </h2>

              <button
                type="button"
                aria-pressed={data.kill_switches.signups_paused}
                onClick={() => toggleKillSwitch('signups_paused', !data.kill_switches.signups_paused)}
                className={`w-full flex items-center justify-between px-3.5 py-3 rounded border transition-colors ${
                  data.kill_switches.signups_paused
                    ? 'border-red-500/50 bg-red-500/10'
                    : 'border-[var(--mf-border)] bg-[var(--mf-surface-muted)]/50 hover:border-[var(--mf-border-strong)]'
                }`}
              >
                <span className="flex items-center gap-2.5 text-sm font-medium">
                  <Power className={`h-4 w-4 ${data.kill_switches.signups_paused ? 'text-red-500' : 'text-emerald-500'}`} />
                  {t('adminSignupsPaused')}
                </span>
                <span
                  className={`mf-mono text-[10px] font-bold px-2 py-0.5 rounded ${
                    data.kill_switches.signups_paused
                      ? 'bg-red-500 text-white'
                      : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                  }`}
                >
                  {data.kill_switches.signups_paused ? 'TRIPPED' : 'ARMED'}
                </span>
              </button>

              <button
                type="button"
                aria-pressed={data.kill_switches.temp_inboxes_paused}
                onClick={() =>
                  toggleKillSwitch('temp_inboxes_paused', !data.kill_switches.temp_inboxes_paused)
                }
                className={`w-full flex items-center justify-between px-3.5 py-3 rounded border transition-colors ${
                  data.kill_switches.temp_inboxes_paused
                    ? 'border-red-500/50 bg-red-500/10'
                    : 'border-[var(--mf-border)] bg-[var(--mf-surface-muted)]/50 hover:border-[var(--mf-border-strong)]'
                }`}
              >
                <span className="flex items-center gap-2.5 text-sm font-medium">
                  <Power className={`h-4 w-4 ${data.kill_switches.temp_inboxes_paused ? 'text-red-500' : 'text-emerald-500'}`} />
                  {t('adminTempPaused')}
                </span>
                <span
                  className={`mf-mono text-[10px] font-bold px-2 py-0.5 rounded ${
                    data.kill_switches.temp_inboxes_paused
                      ? 'bg-red-500 text-white'
                      : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                  }`}
                >
                  {data.kill_switches.temp_inboxes_paused ? 'TRIPPED' : 'ARMED'}
                </span>
              </button>

              <p className="text-xs text-[var(--mf-text-muted)] mf-mono">
                {t('adminDisabledDomains')}: {data.kill_switches.paused_domains.join(', ') || 'None'}
              </p>
            </section>

            <section className="mf-card p-5 space-y-3 flex flex-col justify-between">
              <div>
                <h2 className="mf-mono text-[11px] uppercase tracking-[0.14em] font-semibold flex items-center gap-2 mb-3">
                  <Activity className="h-4 w-4 text-[var(--mf-accent)]" /> {t('adminAbuseReports')}
                </h2>
                <StatusBadge
                  label={
                    data.open_abuse_reports > 0
                      ? `${data.open_abuse_reports} open`
                      : 'No open reports'
                  }
                  tone={data.open_abuse_reports > 0 ? 'warning' : 'success'}
                />
              </div>
              <p className="text-xs text-[var(--mf-text-muted)] pt-3 border-t border-[var(--mf-border)]">
                {t('adminNoMailBanner')}
              </p>
            </section>
          </div>

          {/* Users roster */}
          <section className="mf-card overflow-hidden">
            <h2 className="mf-mono text-[11px] uppercase tracking-[0.14em] font-semibold px-4 py-3 border-b border-[var(--mf-border)] bg-[var(--mf-surface-muted)]/40">
              {t('adminUsers')}
            </h2>
            <ul className="divide-y divide-[var(--mf-border)]">
              {data.users.length === 0 && (
                <li className="px-4 py-4 text-xs text-[var(--mf-text-muted)]">No users returned.</li>
              )}
              {data.users.map((u) => (
                <li key={u.id} className="px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-sm">
                  <div>
                    <span className="font-medium">{u.email}</span>{' '}
                    <StatusBadge label={u.status} tone={u.status === 'active' ? 'success' : 'danger'} />
                    <p className="text-xs text-[var(--mf-text-muted)] mf-mono">
                      {u.display_name ? `${u.display_name} · ` : ''}
                      {u.is_admin ? 'admin · ' : ''}
                      {u.is_verified ? 'verified' : 'unverified'}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => toggleUserStatus(u.id, u.status)}
                    className="mf-btn-secondary px-3 py-1 rounded text-xs mf-mono"
                  >
                    {u.status === 'active' ? t('adminSuspendBtn') : t('adminActivateBtn')}
                  </button>
                </li>
              ))}
            </ul>
          </section>

          {/* Abuse Reports & Audit Timeline */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <section className="mf-card overflow-hidden">
              <h2 className="mf-mono text-[11px] uppercase tracking-[0.14em] font-semibold px-4 py-3 border-b border-[var(--mf-border)] bg-[var(--mf-surface-muted)]/40">
                {t('adminAbuseReports')}
              </h2>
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
              <h2 className="mf-mono text-[11px] uppercase tracking-[0.14em] font-semibold px-4 py-3 border-b border-[var(--mf-border)] bg-[var(--mf-surface-muted)]/40">
                {t('adminAuditLogs')}
              </h2>
              <ul className="divide-y divide-[var(--mf-border)] text-xs">
                {data.audit_logs.length === 0 && (
                  <li className="p-4 text-[var(--mf-text-muted)]">No audit log entries.</li>
                )}
                {data.audit_logs.map((l) => (
                  <li key={l.id} className="p-3 flex justify-between gap-2">
                    <span className="truncate">
                      <strong className="mf-mono text-[var(--mf-accent)]">{l.action}</strong> · {l.target} ({l.actor})
                    </span>
                    <span className="mf-mono text-[var(--mf-text-muted)] shrink-0">
                      {formatDateTime(l.created_at)}
                    </span>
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
