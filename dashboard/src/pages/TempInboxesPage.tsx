import { useEffect, useState } from 'react'
import { Clock, Copy, Loader2, Plus, Trash2 } from 'lucide-react'
import { mailforgeApi } from '../lib/api'
import { formatCountdown } from '../lib/format'
import type { I18nKey } from '../lib/i18n'
import type { EmailAlias } from '../types'
import { StatusBadge } from '../components/StatusBadge'
import { LoadError } from '../components/LoadError'

interface TempInboxesPageProps {
  t: (key: I18nKey) => string
  refreshTick: number
  onToast: (tone: 'success' | 'error' | 'info', title: string, detail?: string) => void
}

const TTL_OPTIONS = [
  { label: '1 hour', seconds: 3600 },
  { label: '6 hours', seconds: 6 * 3600 },
  { label: '24 hours', seconds: 24 * 3600 },
  { label: '3 days', seconds: 3 * 24 * 3600 },
  { label: '7 days', seconds: 7 * 24 * 3600 },
]

export function TempInboxesPage({ t, refreshTick, onToast }: TempInboxesPageProps) {
  const [inboxes, setInboxes] = useState<EmailAlias[]>([])
  const [ttl, setTtl] = useState(24 * 3600)
  const [loading, setLoading] = useState(true)
  const [nowMs, setNowMs] = useState(() => Date.now())
  const [waitingId, setWaitingId] = useState<string | null>(null)
  const [loadError, setLoadError] = useState(false)
  const [creating, setCreating] = useState(false)

  const load = async () => {
    setLoading(true)
    setLoadError(false)
    try {
      const res = await mailforgeApi.listAliases({ kind: 'temporary' })
      setInboxes(res.items)
    } catch {
      setLoadError(true)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void load()
  }, [refreshTick])

  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), 1000)
    return () => clearInterval(id)
  }, [])

  const handleCreate = async () => {
    if (creating) return
    setCreating(true)
    try {
      const inbox = await mailforgeApi.createTempInbox(ttl)
      onToast('success', 'Temp inbox created', inbox.address)
      await load()
    } catch (err) {
      onToast('error', 'Failed to create temp inbox', err instanceof Error ? err.message : undefined)
    } finally {
      setCreating(false)
    }
  }

  const handleCopy = async (address: string) => {
    try {
      await navigator.clipboard.writeText(address)
      onToast('success', t('copied'), address)
    } catch {
      onToast('error', 'Clipboard copy failed')
    }
  }

  const handleWaitOtp = async (alias: EmailAlias) => {
    setWaitingId(alias.id)
    try {
      const otp = await mailforgeApi.waitForOtp(alias.id, 30)
      if (otp) {
        onToast('success', `${t('otpDetectedTitle')}: ${otp.code}`)
      } else {
        onToast('info', 'No OTP received within 30s')
      }
    } catch (err) {
      onToast('error', 'Wait failed', err instanceof Error ? err.message : undefined)
    } finally {
      setWaitingId(null)
    }
  }

  const handleDelete = async (alias: EmailAlias) => {
    if (!window.confirm(`Delete and permanently tombstone ${alias.address}?`)) return
    try {
      await mailforgeApi.deleteTempInbox(alias.id)
      onToast('success', 'Temp inbox deleted & tombstoned')
      await load()
    } catch (err) {
      onToast('error', 'Delete failed', err instanceof Error ? err.message : undefined)
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{t('tempTitle')}</h1>
          <p className="text-xs text-[var(--mf-text-muted)] mt-0.5">
            Isolated on <span className="mf-mono">temp.&lt;domain&gt;</span> · Expired addresses are permanently tombstoned.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            aria-label={t('tempTtlLabel')}
            value={ttl}
            onChange={(e) => setTtl(Number(e.target.value))}
            className="mf-input px-3 py-2 text-sm"
          >
            {TTL_OPTIONS.map((opt) => (
              <option key={opt.seconds} value={opt.seconds}>{opt.label}</option>
            ))}
          </select>
          <button
            type="button"
            disabled={creating}
            onClick={handleCreate}
            className="mf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-sm font-medium disabled:opacity-60"
          >
            <Plus className="h-4 w-4" /> {t('tempCreateBtn')}
          </button>
        </div>
      </div>

      {loadError && !loading ? (
        <LoadError message={t('loadFailed')} retryLabel={t('retry')} onRetry={() => void load()} />
      ) : loading ? (
        <div className="mf-card p-8 text-center text-sm text-[var(--mf-text-muted)]">{t('loading')}</div>
      ) : inboxes.length === 0 ? (
        <div className="mf-card p-10 text-center text-sm text-[var(--mf-text-muted)]">{t('tempEmpty')}</div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {inboxes.map((inbox) => {
            const countdown = formatCountdown(inbox.expires_at, nowMs)
            return (
              <div key={inbox.id} className="mf-card p-4 space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p className="mf-mono text-sm font-semibold break-all">{inbox.address}</p>
                    <p className="text-xs text-[var(--mf-text-muted)] flex items-center gap-1.5 mt-1 mf-mono">
                      <Clock className="h-3.5 w-3.5" /> {countdown}
                    </p>
                  </div>
                  <StatusBadge label={inbox.status} tone={inbox.status === 'active' ? 'accent' : 'neutral'} />
                </div>
                <div className="flex flex-wrap gap-2 pt-2 border-t border-[var(--mf-border)]">
                  <button
                    type="button"
                    onClick={() => handleCopy(inbox.address)}
                    className="mf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs"
                  >
                    <Copy className="h-3.5 w-3.5" /> Copy
                  </button>
                  <button
                    type="button"
                    disabled={waitingId === inbox.id || countdown === 'Expired'}
                    onClick={() => handleWaitOtp(inbox)}
                    className="mf-btn-primary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs disabled:opacity-60"
                  >
                    {waitingId === inbox.id && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                    {t('tempWaitOtpBtn')}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDelete(inbox)}
                    className="ml-auto inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs border border-red-500/40 text-red-600 dark:text-red-400 hover:bg-red-500/10"
                  >
                    <Trash2 className="h-3.5 w-3.5" /> {t('tempDeleteBtn')}
                  </button>
                </div>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
