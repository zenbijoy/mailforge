import { useEffect, useState } from 'react'
import { Activity, AlertTriangle, Lock, Power, ShieldAlert, ShieldCheck } from 'lucide-react'
import { mailforgeApi } from '../lib/api'
import { formatBytes, formatDateTime } from '../lib/format'
import type { I18nKey } from '../lib/i18n'
import type { AdminOverview } from '../types'
import { StatusBadge } from '../components/StatusBadge'

interface AdminPageProps {
  t: (key: I18nKey) => string
  onToast: (tone: 'success' | 'error', title: string, detail?: string) => void
}

function FuelGauge({ label, value }: { label: string; value: number }) {
  const clamped = Math.min(100, Math.max(0, value))
  const segments = 24
  const filled = Math.round((clamped / 100) * segments)
  const statusLabel = clamped >= 85 ? 'CRITICAL · PAUSE' : clamped >= 70 ? 'WARN · ALERT' : 'NOMINAL'
  const statusTone =
    clamped >= 85
      ? 'text-red-600 dark:text-red-400'
      : clamped >= 70
        ? 'text-amber-600 dark:text-amber-400'
        : 'text-[var(--mf-ok)]'

  return (
    <div className="mf-card p-4 space-y-2.5">
      <div className="flex items-center justify-between gap-2">
        <span className="mf-mono text-[11px] uppercase tracking-wider font-semibold">{label}</span>
        <span className={`mf-mono text-lg font-bold ${statusTone}`}>{clamped}%</span>
      </div>

      {/* 24-segment hardware meter with 70% & 85% markers */}
      <div className="relative">
        <div className="flex gap-[2px]" aria-hidden="true">
          {Array.from({ length: segments }).map((_, i) => {
            const pctAt = ((i + 1) / segments) * 100
            const color =
              pctAt >= 85
                ? 'bg-red-500'
                : pctAt >= 70
                  ? 'bg-amber-500'
                  : 'bg-emerald-500'
            return (
              <span
                key={i}
                className={`h-3 flex-1 rounded-[1px] ${
                  i < filled ? color : 'bg-[var(--mf-surface-muted)] border border-[var(--mf-border)]'
                }`}
              />
            )
          })}
        </div>
        <div className="flex justify-between mf-mono text-[9px] text-[var(--mf-text-muted)] mt-1">
          <span>0%</span>
          <span className="text-amber-600 dark:text-amber-400">70% WARN</span>
          <span className="text-red-600 dark:text-red-400">85% PAUSE</span>
        </div>
      </div>

      <p className={`mf-mono text-[10px] font-semibold tracking-wider ${statusTone}`}>
        {statusLabel}
      </p>
    </div>
  )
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

      {loading ? (
        <div className="mf-card p-8 text-center text-sm text-[var(--mf-text-muted)]">{t('loading')}</div>
      ) : !data ? (
        <div className="mf-card p-8 text-center text-sm text-[var(--mf-text-muted)]">
          Admin telemetry unavailable while offline.
        </div>
      ) : (
        <>
          {/* Free-tier segmented fuel gauges */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <FuelGauge label="Workers req/day" value={data.workers_req_pct} />
            <FuelGauge label="D1 buffer storage" value={data.d1_storage_pct} />
            <FuelGauge label="Core DB storage" value={data.db_storage_pct} />
          </div>

          {/* Hardware circuit-breaker kill switches & Canary desk */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <section className="mf-card p-5 space-y-3">
              <h2 className="mf-mono text-[11px] uppercase tracking-[0.14em] font-semibold flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-[var(--mf-stamp)]" /> {t('adminKillSwitches')}
              </h2>

              <button
                type="button"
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
                  <Activity className="h-4 w-4 text-[var(--mf-accent)]" /> Queue & Canary Pulse
                </h2>
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge
                    label={data.canary_healthy ? 'Canary OK (30m probe)' : 'Canary Alert'}
                    tone={data.canary_healthy ? 'success' : 'danger'}
                  />
                  <StatusBadge
                    label={`Buffer depth: ${data.pending_buffer_depth}`}
                    tone={data.pending_buffer_depth > 0 ? 'warning' : 'neutral'}
                    mono
                  />
                </div>
              </div>
              <div className="pt-3 border-t border-[var(--mf-border)] flex items-center justify-between text-xs mf-mono text-[var(--mf-text-muted)]">
                <span>Last canary</span>
                <span>{formatDateTime(data.canary_last_at)}</span>
              </div>
            </section>
          </div>

          {/* Users roster */}
          <section className="mf-card overflow-hidden">
            <h2 className="mf-mono text-[11px] uppercase tracking-[0.14em] font-semibold px-4 py-3 border-b border-[var(--mf-border)] bg-[var(--mf-surface-muted)]/40">
              {t('adminUsers')}
            </h2>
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
