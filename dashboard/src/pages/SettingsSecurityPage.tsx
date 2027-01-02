import { useEffect, useState } from 'react'
import { Bell, Download, Fingerprint, Settings, ShieldCheck, Trash2 } from 'lucide-react'
import { ApiError, mailforgeApi } from '../lib/api'
import { formatDateTime } from '../lib/format'
import type { I18nKey } from '../lib/i18n'
import { isPushSupported, subscribeToWebPush, unsubscribeFromWebPush } from '../lib/push'
import type { ActiveSessionItem, Locale, Theme, UserSessionInfo } from '../types'
import { StatusBadge } from '../components/StatusBadge'

interface SettingsSecurityPageProps {
  t: (key: I18nKey) => string
  user: UserSessionInfo
  theme: Theme
  onToggleTheme: () => void
  locale: Locale
  onToggleLocale: () => void
  onDeleted: () => void
  onToast: (tone: 'success' | 'error' | 'info', title: string, detail?: string) => void
}

export function SettingsSecurityPage({
  t,
  user,
  theme,
  onToggleTheme,
  locale,
  onToggleLocale,
  onDeleted,
  onToast,
}: SettingsSecurityPageProps) {
  const [privacyShield, setPrivacyShield] = useState(() => {
    const saved = localStorage.getItem('mailforge_privacy_shield')
    return saved !== null ? saved === 'true' : (user.privacy_shield_enabled ?? true)
  })
  const [aiFallback, setAiFallback] = useState(() => {
    const saved = localStorage.getItem('mailforge_ai_fallback')
    return saved !== null ? saved === 'true' : (user.ai_fallback_enabled ?? false)
  })
  const [sessions, setSessions] = useState<ActiveSessionItem[]>([])
  const [deleteConfirm, setDeleteConfirm] = useState('')
  const [deletePassword, setDeletePassword] = useState('')
  const [deleting, setDeleting] = useState(false)
  // Per-section load state: a failed/unavailable endpoint must not render
  // as "not configured" / "no sessions" (false assurance).
  const [sectionState, setSectionState] = useState<
    Record<'sessions' | 'mfa' | 'push', 'ok' | 'error' | 'unavailable'>
  >({ sessions: 'ok', mfa: 'ok', push: 'ok' })

  // Live MFA state
  const [totpEnabled, setTotpEnabled] = useState(Boolean(user.totp_enabled))
  const [passkeyCount, setPasskeyCount] = useState(user.passkey_count ?? 0)
  const [recoveryRemaining, setRecoveryRemaining] = useState(0)
  const [webauthnAvailable, setWebauthnAvailable] = useState(false)
  const [setupData, setSetupData] = useState<{ secret: string; otpauth_uri: string } | null>(null)
  const [totpCode, setTotpCode] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null)

  // Live Web Push state
  const [pushSubs, setPushSubs] = useState<
    Array<{ id: string; endpoint: string; include_otp: boolean; enabled: boolean }>
  >([])
  const pushSupported = isPushSupported()

  useEffect(() => {
    const mark = (section: 'sessions' | 'mfa' | 'push') => (err: unknown) =>
      setSectionState((prev) => ({
        ...prev,
        [section]:
          err instanceof ApiError && (err.status === 404 || err.status === 501)
            ? 'unavailable'
            : 'error',
      }))
    mailforgeApi.listSessions().then(setSessions).catch(mark('sessions'))
    mailforgeApi
      .getMfaStatus()
      .then((s) => {
        setTotpEnabled(s.totp_enabled)
        setPasskeyCount(s.passkey_count)
        setRecoveryRemaining(s.recovery_codes_remaining)
        setWebauthnAvailable(s.webauthn_available)
      })
      .catch(mark('mfa'))
    mailforgeApi
      .listPushSubscriptions()
      .then((r) => setPushSubs(r.items))
      .catch(mark('push'))
  }, [])

  const handleSavePrefs = (nextPrivacy: boolean, nextAi: boolean) => {
    setPrivacyShield(nextPrivacy)
    setAiFallback(nextAi)
    localStorage.setItem('mailforge_privacy_shield', String(nextPrivacy))
    localStorage.setItem('mailforge_ai_fallback', String(nextAi))
    onToast('success', 'Preferences saved locally')
  }

  const handleSetupTotp = async () => {
    try {
      const data = await mailforgeApi.setupTotp('Authenticator')
      setSetupData({ secret: data.secret, otpauth_uri: data.otpauth_uri })
      setRecoveryCodes(null)
      onToast('info', 'Scan or enter the TOTP secret, then verify with a 6-digit code.')
    } catch (err) {
      onToast('error', 'TOTP setup failed', err instanceof Error ? err.message : undefined)
    }
  }

  const handleVerifyTotp = async () => {
    if (!totpCode.trim()) return
    try {
      const res = await mailforgeApi.verifyTotp(totpCode.trim())
      setTotpEnabled(true)
      setSetupData(null)
      setTotpCode('')
      setRecoveryCodes(res.recovery_codes.length > 0 ? res.recovery_codes : null)
      if (res.recovery_codes.length > 0) setRecoveryRemaining(res.recovery_codes.length)
      onToast('success', 'TOTP 2FA enabled — save your recovery codes offline.')
    } catch (err) {
      onToast('error', 'Verification failed', err instanceof Error ? err.message : undefined)
    }
  }

  const handleDisableTotp = async () => {
    if (!totpCode.trim()) {
      onToast('error', 'Enter a current TOTP or recovery code to disable 2FA')
      return
    }
    try {
      await mailforgeApi.disableTotp(totpCode.trim())
      setTotpEnabled(false)
      setTotpCode('')
      setRecoveryCodes(null)
      setRecoveryRemaining(0)
      onToast('info', 'TOTP 2FA disabled')
    } catch (err) {
      onToast('error', 'Disable failed', err instanceof Error ? err.message : undefined)
    }
  }

  const handleRegenRecovery = async () => {
    if (!totpCode.trim()) {
      onToast('error', 'Enter a current TOTP code to regenerate recovery codes')
      return
    }
    try {
      const res = await mailforgeApi.regenerateRecoveryCodes(totpCode.trim())
      setRecoveryCodes(res.recovery_codes)
      setRecoveryRemaining(res.recovery_codes.length)
      setTotpCode('')
      onToast('success', 'New recovery codes generated — old codes invalidated.')
    } catch (err) {
      onToast('error', 'Regeneration failed', err instanceof Error ? err.message : undefined)
    }
  }

  const handleDeletePushSub = async (id: string) => {
    try {
      await mailforgeApi.deletePushSubscription(id)
      await unsubscribeFromWebPush().catch(() => {})
      setPushSubs((prev) => prev.filter((p) => p.id !== id))
      onToast('info', 'Push subscription removed')
    } catch (err) {
      onToast('error', 'Remove failed', err instanceof Error ? err.message : undefined)
    }
  }

  const handleRevokeSession = async (id: string) => {
    try {
      await mailforgeApi.revokeSession(id)
      setSessions((prev) => prev.filter((s) => s.id !== id))
      onToast('success', 'Session revoked')
    } catch (err) {
      onToast('error', 'Revoke failed', err instanceof Error ? err.message : undefined)
    }
  }

  const handleExport = async () => {
    try {
      const data = await mailforgeApi.exportAccountData()
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `mailforge-export-${new Date().toISOString().slice(0, 10)}.json`
      document.body.appendChild(a)
      a.click()
      a.remove()
      setTimeout(() => URL.revokeObjectURL(url), 10_000)
      onToast('success', 'Data export downloaded')
    } catch (err) {
      onToast('error', 'Export failed', err instanceof Error ? err.message : undefined)
    }
  }

  const handleEnablePush = async () => {
    const vapidKey = (import.meta.env.VITE_VAPID_PUBLIC_KEY as string | undefined)?.trim()
    if (!vapidKey) {
      onToast('error', 'Web Push is not configured on this deployment (no VAPID key).')
      return
    }
    try {
      const sub = await subscribeToWebPush(vapidKey)
      await mailforgeApi.createPushSubscription({
        endpoint: sub.endpoint,
        p256dh: sub.keys.p256dh,
        auth_secret: sub.keys.auth,
        include_otp: false,
      })
      const refreshed = await mailforgeApi.listPushSubscriptions()
      setPushSubs(refreshed.items)
      onToast('success', 'Push alerts enabled for this browser')
    } catch (err) {
      if (err instanceof ApiError && (err.status === 404 || err.status === 501)) {
        onToast('error', t('featureUnavailable'))
      } else {
        onToast('error', 'Push setup failed', err instanceof Error ? err.message : undefined)
      }
    }
  }

  const handleDeleteAccount = async () => {
    if (deleteConfirm.trim() !== 'DELETE') {
      onToast('error', t('deleteConfirmLabel'))
      return
    }
    if (!deletePassword) {
      onToast('error', t('deletePasswordLabel'))
      document.getElementById('delete-password')?.focus()
      return
    }
    if (!window.confirm(t('settingsDeleteWarn'))) return
    setDeleting(true)
    try {
      await mailforgeApi.deleteAccount(deletePassword)
      setDeletePassword('')
      onToast('info', 'Account deleted')
      onDeleted()
    } catch (err) {
      onToast('error', 'Deletion failed', err instanceof Error ? err.message : undefined)
    } finally {
      setDeleting(false)
    }
  }

  return (
    <div className="space-y-5">
      <h1 className="text-xl font-semibold tracking-tight flex items-center gap-2">
        <Settings className="h-5 w-5 text-[var(--mf-accent)]" />
        {t('settingsTitle')}
      </h1>

      <section className="mf-card p-5 space-y-4">
        <div className="flex items-center justify-between gap-4">
          <span className="text-sm font-medium">{t('settingsLanguage')}</span>
          <button
            type="button"
            onClick={onToggleLocale}
            className="mf-btn-secondary px-3 py-1.5 rounded-lg text-xs font-medium"
          >
            {locale === 'en' ? 'English → বাংলা' : 'বাংলা → English'}
          </button>
        </div>
        <div className="flex items-center justify-between gap-4">
          <span className="text-sm font-medium">{t('settingsTheme')}</span>
          <button
            type="button"
            onClick={onToggleTheme}
            className="mf-btn-secondary px-3 py-1.5 rounded-lg text-xs font-medium"
          >
            {theme === 'dark' ? t('themeLight') : t('themeDark')}
          </button>
        </div>
        <label className="flex items-center justify-between gap-4 cursor-pointer">
          <span className="text-sm font-medium">{t('settingsPrivacyShield')}</span>
          <input
            type="checkbox"
            checked={privacyShield}
            onChange={(e) => handleSavePrefs(e.target.checked, aiFallback)}
            className="h-4 w-4 accent-[var(--mf-accent)]"
          />
        </label>
        <label className="flex items-center justify-between gap-4 cursor-pointer">
          <span className="text-sm font-medium">{t('settingsAiFallback')}</span>
          <input
            type="checkbox"
            checked={aiFallback}
            onChange={(e) => handleSavePrefs(privacyShield, e.target.checked)}
            className="h-4 w-4 accent-[var(--mf-accent)]"
          />
        </label>
      </section>

      <section className="mf-card p-5 space-y-3">
        <h2 className="text-base font-semibold flex items-center gap-2">
          <Fingerprint className="h-4 w-4 text-[var(--mf-accent)]" /> {t('settingsMfaTitle')}
        </h2>
        {sectionState.mfa !== 'ok' && (
          <p role="alert" className="text-xs text-amber-700 dark:text-amber-300">
            {sectionState.mfa === 'unavailable' ? t('featureUnavailable') : t('loadFailed')}
          </p>
        )}
        <div className="flex flex-wrap gap-2 text-xs">
          <StatusBadge
            label={`Passkeys: ${passkeyCount}${webauthnAvailable ? '' : ' (optional extra)'}`}
            tone={passkeyCount > 0 ? 'success' : 'neutral'}
          />
          <StatusBadge
            label={`TOTP 2FA: ${totpEnabled ? 'Enabled' : 'Not configured'}`}
            tone={totpEnabled ? 'success' : 'warning'}
          />
          {totpEnabled && (
            <StatusBadge label={`Recovery codes: ${recoveryRemaining}`} tone="neutral" />
          )}
        </div>

        {!totpEnabled && !setupData && (
          <button
            type="button"
            onClick={handleSetupTotp}
            className="mf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium"
          >
            <ShieldCheck className="h-4 w-4" /> Enable TOTP 2FA
          </button>
        )}

        {setupData && (
          <div className="rounded-lg border border-[var(--mf-border)] p-3 space-y-2 text-xs">
            <p className="font-medium">Add this secret to Google Authenticator / Bitwarden / Authy (shown once):</p>
            <p className="mf-mono break-all select-all p-2 rounded bg-black/5 dark:bg-white/5">
              {setupData.secret}
            </p>
            <p className="text-[var(--mf-text-muted)] mf-mono break-all">{setupData.otpauth_uri}</p>
            <div className="flex flex-wrap gap-2 pt-1">
              <input
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                aria-label="6-digit TOTP code"
                placeholder="6-digit code"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                className="mf-input px-3 py-1.5 text-sm mf-mono w-36"
              />
              <button
                type="button"
                onClick={handleVerifyTotp}
                className="mf-btn-primary px-3 py-1.5 rounded-lg text-xs font-medium"
              >
                Verify & Activate
              </button>
            </div>
          </div>
        )}

        {totpEnabled && (
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <input
              type="text"
              autoComplete="one-time-code"
              aria-label="TOTP or recovery code"
              placeholder="TOTP or recovery code"
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
              className="mf-input px-3 py-1.5 text-xs mf-mono w-48"
            />
            <button
              type="button"
              onClick={handleRegenRecovery}
              className="mf-btn-secondary px-3 py-1.5 rounded-lg text-xs font-medium"
            >
              Regenerate recovery codes
            </button>
            <button
              type="button"
              onClick={handleDisableTotp}
              className="mf-btn-secondary px-3 py-1.5 rounded-lg text-xs font-medium text-red-600 dark:text-red-400"
            >
              Disable 2FA
            </button>
          </div>
        )}

        {recoveryCodes && (
          <div className="rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 space-y-2 text-xs">
            <p className="font-semibold">Save these single-use recovery codes offline (shown once):</p>
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-1.5 mf-mono">
              {recoveryCodes.map((c) => (
                <span key={c} className="px-2 py-1 rounded bg-black/5 dark:bg-white/10 select-all">
                  {c}
                </span>
              ))}
            </div>
          </div>
        )}
      </section>

      <section className="mf-card p-5 space-y-3">
        <h2 className="text-base font-semibold flex items-center gap-2">
          <Bell className="h-4 w-4 text-[var(--mf-accent)]" /> Web Push Alerts (Metadata-only Default)
        </h2>
        {sectionState.push !== 'ok' && (
          <p role="alert" className="text-xs text-amber-700 dark:text-amber-300">
            {sectionState.push === 'unavailable' ? t('featureUnavailable') : t('loadFailed')}
          </p>
        )}
        <p className="text-xs text-[var(--mf-text-muted)]">
          Browser support: {pushSupported ? 'Available' : 'Not supported in this browser'}. Push alerts never include email bodies or OTP codes unless explicitly opted in.
        </p>
        {pushSupported && (
          <button
            type="button"
            onClick={() => void handleEnablePush()}
            className="mf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium"
          >
            <Bell className="h-3.5 w-3.5" /> Enable push alerts on this browser
          </button>
        )}
        {pushSubs.length === 0 ? (
          <p className="text-xs text-[var(--mf-text-muted)]">No active push subscriptions registered.</p>
        ) : (
          <ul className="divide-y divide-[var(--mf-border)]">
            {pushSubs.map((sub) => (
              <li key={sub.id} className="py-2 flex items-center justify-between gap-2 text-xs">
                <span className="mf-mono truncate max-w-md">{sub.endpoint}</span>
                <button
                  type="button"
                  onClick={() => handleDeletePushSub(sub.id)}
                  className="mf-btn-secondary px-2 py-1 rounded"
                >
                  Remove
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="mf-card p-5 space-y-3">
        <h2 className="text-base font-semibold">{t('settingsSessions')}</h2>
        {sectionState.sessions !== 'ok' && (
          <p role="alert" className="text-xs text-amber-700 dark:text-amber-300">
            {sectionState.sessions === 'unavailable' ? t('featureUnavailable') : t('loadFailed')}
          </p>
        )}
        {sessions.length === 0 ? (
          <p className="text-xs text-[var(--mf-text-muted)]">No additional sessions loaded.</p>
        ) : (
          <ul className="divide-y divide-[var(--mf-border)]">
            {sessions.map((s) => {
              const isCurrent = s.is_current ?? s.current ?? false
              return (
                <li
                  key={s.id}
                  className="py-2.5 flex flex-wrap items-center justify-between gap-2 text-sm"
                >
                  <div>
                    <span className="font-medium">
                      {s.user_agent || s.device || 'Browser session'}
                    </span>{' '}
                    {isCurrent && <StatusBadge label="Current" tone="accent" />}
                    <p className="text-xs text-[var(--mf-text-muted)] mf-mono">
                      {s.ip_prefix || '—'} · Created: {formatDateTime(s.created_at)}
                    </p>
                  </div>
                  {!isCurrent && (
                    <button
                      type="button"
                      onClick={() => handleRevokeSession(s.id)}
                      className="mf-btn-secondary px-2.5 py-1 rounded text-xs"
                    >
                      {t('settingsRevokeBtn')}
                    </button>
                  )}
                </li>
              )
            })}
          </ul>
        )}
      </section>

      <section className="mf-card p-5 space-y-4">
        <button
          type="button"
          onClick={handleExport}
          className="mf-btn-secondary inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-sm font-medium"
        >
          <Download className="h-4 w-4" /> {t('settingsExportBtn')}
        </button>

        <div className="pt-4 border-t border-red-500/30 space-y-2">
          <h2 className="text-sm font-semibold text-red-600 dark:text-red-400">
            {t('settingsDeleteAccountBtn')}
          </h2>
          <p className="text-xs text-[var(--mf-text-muted)]">{t('settingsDeleteWarn')}</p>
          <div>
            <label className="block text-xs font-medium mb-1" htmlFor="delete-password">
              {t('deletePasswordLabel')}
            </label>
            <input
              id="delete-password"
              type="password"
              autoComplete="current-password"
              value={deletePassword}
              onChange={(e) => setDeletePassword(e.target.value)}
              className="mf-input px-3 py-1.5 text-sm"
            />
            <p className="text-xs text-[var(--mf-text-muted)] mt-1">{t('deletePasswordHint')}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <label className="sr-only" htmlFor="delete-confirm">{t('deleteConfirmLabel')}</label>
            <input
              id="delete-confirm"
              type="text"
              autoComplete="off"
              placeholder={t('deleteConfirmLabel')}
              value={deleteConfirm}
              onChange={(e) => setDeleteConfirm(e.target.value)}
              className="mf-input mf-mono px-3 py-1.5 text-sm"
            />
            <button
              type="button"
              disabled={deleting}
              onClick={handleDeleteAccount}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg text-sm font-medium bg-red-600 text-white hover:bg-red-700 disabled:opacity-60"
            >
              <Trash2 className="h-4 w-4" /> {t('settingsDeleteAccountBtn')}
            </button>
          </div>
        </div>
      </section>
    </div>
  )
}
