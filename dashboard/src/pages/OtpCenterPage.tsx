import { useEffect, useState } from 'react'
import { Check, Copy, Loader2, ShieldCheck } from 'lucide-react'
import { mailforgeApi } from '../lib/api'
import { formatDateTime } from '../lib/format'
import type { I18nKey } from '../lib/i18n'
import type { EmailAlias, OtpInfo } from '../types'
import { StatusBadge } from '../components/StatusBadge'
import { LoadError } from '../components/LoadError'

interface OtpCenterPageProps {
  t: (key: I18nKey) => string
  refreshTick: number
  initialOtps?: OtpInfo[]
  onOpenMessage: (messageId: string) => void
  onToast: (tone: 'success' | 'error' | 'info', title: string, detail?: string) => void
}

export function OtpCenterPage({ t, refreshTick, initialOtps, onOpenMessage, onToast }: OtpCenterPageProps) {
  const [filter, setFilter] = useState<'all' | 'confirmed' | 'possible'>('all')
  const [otps, setOtps] = useState<OtpInfo[]>(initialOtps ?? [])
  const [tempInboxes, setTempInboxes] = useState<EmailAlias[]>([])
  const [selectedInboxId, setSelectedInboxId] = useState('')
  const [loading, setLoading] = useState(!initialOtps)
  const [waiting, setWaiting] = useState(false)
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const [loadError, setLoadError] = useState(false)
  const [reloadTick, setReloadTick] = useState(0)

  useEffect(() => {
    if (initialOtps) return
    let active = true
    setLoading(true)
    setLoadError(false)
    Promise.all([
      mailforgeApi.listOtps(filter === 'all' ? undefined : filter),
      mailforgeApi.listAliases({ kind: 'temporary' }),
    ])
      .then(([res, tempRes]) => {
        if (!active) return
        setOtps(res.items)
        setTempInboxes(tempRes.items)
        if (!selectedInboxId && tempRes.items.length > 0) {
          setSelectedInboxId(tempRes.items[0].id)
        }
      })
      .catch(() => { if (active) setLoadError(true) })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [filter, refreshTick, initialOtps, reloadTick])

  const handleCopy = async (otp: OtpInfo) => {
    try {
      await navigator.clipboard.writeText(otp.code)
      setCopiedId(otp.id)
      onToast('success', t('copied'))
      setTimeout(() => setCopiedId(null), 2000)
    } catch {
      onToast('error', 'Clipboard copy failed')
    }
  }

  const handleWait = async () => {
    if (!selectedInboxId) {
      onToast('info', 'Create a temporary inbox first to wait for a live OTP')
      return
    }
    setWaiting(true)
    try {
      const otp = await mailforgeApi.waitForOtp(selectedInboxId, 30)
      if (otp) {
        setOtps((prev) => [otp, ...prev.filter((item) => item.id !== otp.id)])
        onToast('success', t('otpDetectedTitle'))
      } else {
        onToast('info', 'No new verification code arrived within 30s')
      }
    } catch (err) {
      onToast('error', 'Wait failed', err instanceof Error ? err.message : undefined)
    } finally {
      setWaiting(false)
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-[var(--mf-accent)]" />
            {t('otpCenterTitle')}
          </h1>
          <p className="text-sm text-[var(--mf-text-muted)] mt-0.5">{t('otpCenterDesc')}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {tempInboxes.length > 0 && (
            <select
              aria-label="Target temporary inbox"
              value={selectedInboxId}
              onChange={(e) => setSelectedInboxId(e.target.value)}
              className="mf-input mf-mono px-2.5 py-2 text-xs max-w-[220px]"
            >
              {tempInboxes.map((inbox) => (
                <option key={inbox.id} value={inbox.id}>{inbox.address}</option>
              ))}
            </select>
          )}
          <button
            type="button"
            disabled={waiting || !selectedInboxId}
            onClick={handleWait}
            className="mf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-sm font-medium disabled:opacity-60"
          >
            {waiting && <Loader2 className="h-4 w-4 animate-spin" />}
            {waiting ? t('waiting') : t('waitForCodeBtn')}
          </button>
        </div>
      </div>

      <div className="flex gap-1.5">
        {(['all', 'confirmed', 'possible'] as const).map((status) => (
          <button
            key={status}
            type="button"
            onClick={() => setFilter(status)}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium border ${
              filter === status
                ? 'bg-[var(--mf-accent-soft)] border-[var(--mf-accent)] text-[var(--mf-accent)]'
                : 'border-[var(--mf-border)] text-[var(--mf-text-muted)]'
            }`}
          >
            {status === 'all' ? t('filterAll') : status === 'confirmed' ? t('otpConfirmed') : t('otpPossible')}
          </button>
        ))}
      </div>

      {loadError && !loading ? (
        <LoadError message={t('loadFailed')} retryLabel={t('retry')} onRetry={() => setReloadTick((v) => v + 1)} />
      ) : loading ? (
        <div className="mf-card p-8 text-center text-sm text-[var(--mf-text-muted)]">{t('loading')}</div>
      ) : otps.length === 0 ? (
        <div className="mf-card p-10 text-center text-sm text-[var(--mf-text-muted)]">{t('noOtpsYet')}</div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {otps.map((otp) => (
            <div key={otp.id} className="mf-card p-4 flex flex-col justify-between gap-3">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <p className="text-2xl font-bold tracking-widest mf-mono">{otp.code}</p>
                  <p className="text-xs text-[var(--mf-text-muted)] truncate mt-1">{otp.subject}</p>
                  <p className="text-xs text-[var(--mf-text-muted)] truncate">
                    {otp.sender}{otp.alias_address ? <> → <span className="mf-mono">{otp.alias_address}</span></> : null}
                  </p>
                </div>
                <StatusBadge
                  label={`${otp.status === 'confirmed' ? t('otpConfirmed') : t('otpPossible')} ${Math.round(otp.confidence * 100)}%`}
                  tone={otp.status === 'confirmed' ? 'accent' : 'warning'}
                />
              </div>

              <div className="flex items-center justify-between gap-2 pt-2 border-t border-[var(--mf-border)]">
                <button
                  type="button"
                  onClick={() => onOpenMessage(otp.message_id)}
                  className="text-xs text-[var(--mf-accent)] hover:underline"
                >
                  {formatDateTime(otp.received_at)}
                </button>
                <button
                  type="button"
                  onClick={() => handleCopy(otp)}
                  className="mf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium"
                >
                  {copiedId === otp.id ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedId === otp.id ? t('copied') : t('copyCode')}
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
