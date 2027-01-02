import { useEffect, useState, type FormEvent } from 'react'
import { Lock, Moon, ShieldCheck, Sun } from 'lucide-react'
import { mailforgeApi } from '../lib/api'
import type { I18nKey } from '../lib/i18n'
import type { Locale, Theme, UserSessionInfo } from '../types'

type AuthMode = 'login' | 'mfa' | 'register' | 'forgot' | 'reset' | 'verify'

interface AuthPageProps {
  t: (key: I18nKey) => string
  theme: Theme
  onToggleTheme: () => void
  locale: Locale
  onToggleLocale: () => void
  onAuthenticated: (user: UserSessionInfo) => void
  onToast: (tone: 'success' | 'error' | 'info', title: string, detail?: string) => void
}

export function AuthPage({
  t,
  theme,
  onToggleTheme,
  onToggleLocale,
  onAuthenticated,
  onToast,
}: AuthPageProps) {
  const [mode, setMode] = useState<AuthMode>('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [inviteCode, setInviteCode] = useState('')
  const [resetToken, setResetToken] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [verifyToken, setVerifyToken] = useState('')
  const [mfaCode, setMfaCode] = useState('')
  const [mfaChallengeToken, setMfaChallengeToken] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [infoMsg, setInfoMsg] = useState<string | null>(null)

  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const verify = params.get('verify_token') ?? params.get('verification_token')
    const reset = params.get('reset_token')
    const invite = params.get('invite_code') ?? params.get('invite')
    if (invite) {
      setInviteCode(invite)
      setMode('register')
    }
    const modeParam = params.get('mode')
    if (verify) {
      setVerifyToken(verify)
      setMode('verify')
    } else if (reset) {
      setResetToken(reset)
      setMode('reset')
    } else if (modeParam === 'verify') {
      setMode('verify')
    }
    if (verify || reset || invite) {
      params.delete('verify_token')
      params.delete('verification_token')
      params.delete('reset_token')
      params.delete('invite_code')
      params.delete('invite')
      const qs = params.toString()
      window.history.replaceState(null, '', `${window.location.pathname}${qs ? `?${qs}` : ''}`)
    }
  }, [])

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    setInfoMsg(null)
    setSubmitting(true)
    try {
      if (mode === 'login') {
        const result = await mailforgeApi.login(email.trim(), password)
        if (result.kind === 'mfa') {
          // Password accepted; TOTP/recovery code still required. Keep the
          // password in memory only for the fallback login variant.
          setMfaChallengeToken(result.challengeToken)
          setMfaCode('')
          setMode('mfa')
        } else {
          setPassword('')
          onAuthenticated(result.user)
        }
      } else if (mode === 'mfa') {
        const user = await mailforgeApi.completeMfaLogin({
          email: email.trim(),
          password,
          code: mfaCode,
          challengeToken: mfaChallengeToken,
        })
        setPassword('')
        setMfaCode('')
        setMfaChallengeToken(null)
        onAuthenticated(user)
      } else if (mode === 'register') {
        // Core returns only {message}: no session until email verification.
        const res = await mailforgeApi.register({
          email: email.trim(),
          password,
          display_name: displayName.trim() || null,
          invite_code: inviteCode.trim() || null,
        })
        setPassword('')
        setInfoMsg(res.message || t('authVerifySent'))
        onToast('success', t('authRegisterBtn'))
        setMode('verify')
      } else if (mode === 'verify') {
        const res = await mailforgeApi.verifyEmail(verifyToken.trim())
        setVerifyToken('')
        setInfoMsg(res.message || t('authVerified'))
        onToast('success', t('authVerified'))
        setMode('login')
      } else if (mode === 'forgot') {
        const res = await mailforgeApi.forgotPassword(email.trim())
        setInfoMsg(res.message || 'If that account exists, reset instructions have been sent.')
      } else {
        const res = await mailforgeApi.resetPassword(resetToken.trim(), newPassword)
        setResetToken('')
        setNewPassword('')
        setInfoMsg(res.message || 'Password updated. You can now sign in.')
        setMode('login')
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Request failed'
      setError(message)
      if (mode === 'register' && /invite/i.test(message)) {
        document.getElementById('auth-invite')?.focus()
      }
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="min-h-screen grid lg:grid-cols-12 mf-canvas text-[var(--mf-text)]">
      {/* Left editorial Observatory manifesto panel */}
      <aside className="hidden lg:flex lg:col-span-5 flex-col justify-between p-10 border-r border-[var(--mf-border)] bg-[var(--mf-surface)]">
        <div className="flex items-center gap-2.5">
          <span className="h-8 w-8 rounded-md bg-[var(--mf-accent)] text-white dark:text-[#042423] grid place-items-center font-bold text-xs mf-mono">
            MF
          </span>
          <span className="font-semibold tracking-tight">{t('appName')}</span>
          <span className="mf-mono text-[10px] px-1.5 py-0.5 rounded border border-[var(--mf-border)] text-[var(--mf-text-muted)]">
            OBSERVATORY
          </span>
        </div>

        <div className="space-y-6 max-w-sm">
          <div className="mf-stamp inline-flex items-center gap-1.5 px-2.5 py-1 mf-mono text-[10px] font-semibold uppercase tracking-widest text-[var(--mf-stamp)]">
            <ShieldCheck className="h-3.5 w-3.5" /> Zero-Tracking Inbox Shield
          </div>
          <h2 className="text-3xl font-semibold mf-display">
            Every signup gets its own sealed postal slot.
          </h2>
          <p className="text-sm text-[var(--mf-text-muted)] leading-relaxed">
            Receive verification codes in English & বাংলা, spot leaked aliases immediately, and isolate untrusted HTML inside zero-script sandboxes.
          </p>

          <div className="space-y-2.5 pt-4 border-t border-[var(--mf-border)] mf-mono text-[11px] text-[var(--mf-text-muted)]">
            <div className="flex items-center justify-between">
              <span>TENANT ISOLATION</span>
              <span className="text-[var(--mf-accent)] font-semibold">FORCE RLS</span>
            </div>
            <div className="flex items-center justify-between">
              <span>AT-REST CIPHER</span>
              <span className="text-[var(--mf-accent)] font-semibold">AES-256-GCM</span>
            </div>
            <div className="flex items-center justify-between">
              <span>ADDRESS REUSE</span>
              <span className="text-[var(--mf-stamp)] font-semibold">TOMBSTONED</span>
            </div>
            <div className="flex items-center justify-between">
              <span>OUTBOUND SEND (v1)</span>
              <span className="font-semibold">DISABLED</span>
            </div>
          </div>
        </div>

        <p className="mf-mono text-[10px] text-[var(--mf-text-muted)] flex items-center gap-1.5">
          <Lock className="h-3 w-3 text-[var(--mf-accent)]" />
          Encryption at rest (server can read mail) · No ads · No trackers
        </p>
      </aside>

      {/* Right auth desk */}
      <div className="lg:col-span-7 flex flex-col">
        <div className="flex items-center justify-between px-4 sm:px-8 h-14 border-b border-[var(--mf-border)] lg:border-b-0">
          <div className="flex lg:hidden items-center gap-2">
            <span className="h-7 w-7 rounded-md bg-[var(--mf-accent)] text-white dark:text-[#042423] grid place-items-center font-bold text-xs mf-mono">
              MF
            </span>
            <span className="font-semibold tracking-tight">{t('appName')}</span>
          </div>
          <div className="ml-auto flex items-center gap-2">
            <button
              type="button"
              onClick={onToggleLocale}
              className="mf-btn-secondary px-2.5 py-1.5 rounded text-xs font-semibold"
            >
              {t('langToggle')}
            </button>
            <button
              type="button"
              onClick={onToggleTheme}
              className="mf-btn-secondary p-1.5 rounded"
              aria-label={theme === 'dark' ? t('themeLight') : t('themeDark')}
            >
              {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </div>

        <div className="flex-1 grid place-items-center p-4 sm:p-8">
          <div className="mf-panel-accent w-full max-w-md p-6 sm:p-8">
            <p className="mf-mono text-[10px] uppercase tracking-[0.16em] text-[var(--mf-accent)] mb-1.5">
              {mode === 'login' ? 'AUTH / SIGN IN' : mode === 'mfa' ? 'AUTH / TWO-FACTOR' : mode === 'register' ? 'AUTH / ONBOARD' : mode === 'verify' ? 'AUTH / VERIFY' : 'AUTH / RECOVERY'}
            </p>
            <h1 className="text-2xl font-semibold mf-display mb-5">
              {mode === 'login' && t('authSignInTitle')}
              {mode === 'mfa' && t('authMfaTitle')}
              {mode === 'register' && t('authRegisterTitle')}
              {mode === 'forgot' && t('authForgotTitle')}
              {mode === 'reset' && t('authResetTitle')}
              {mode === 'verify' && t('authVerifyTitle')}
            </h1>

            {error && (
              <div
                role="alert"
                className="mb-4 p-3 rounded border border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300 text-xs mf-mono"
              >
                {error}
              </div>
            )}
            {infoMsg && (
              <div
                role="status"
                className="mb-4 p-3 rounded border border-teal-500/40 bg-teal-500/10 text-teal-800 dark:text-teal-200 text-xs"
              >
                {infoMsg}
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              {(mode === 'login' || mode === 'register' || mode === 'forgot') && (
                <div>
                  <label htmlFor="auth-email" className="block text-xs font-medium mb-1">
                    {t('authEmail')}
                  </label>
                  <input
                    id="auth-email"
                    type="email"
                    required
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="mf-input w-full px-3 py-2 text-sm"
                  />
                </div>
              )}

              {(mode === 'login' || mode === 'register') && (
                <div>
                  <label htmlFor="auth-password" className="block text-xs font-medium mb-1">
                    {t('authPassword')}
                  </label>
                  <input
                    id="auth-password"
                    type="password"
                    required
                    minLength={mode === 'register' ? 12 : 1}
                    maxLength={128}
                    autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="mf-input w-full px-3 py-2 text-sm"
                  />
                </div>
              )}

              {mode === 'register' && (
                <>
                  <div>
                    <label htmlFor="auth-display-name" className="block text-xs font-medium mb-1">
                      {t('authDisplayName')}
                    </label>
                    <input
                      id="auth-display-name"
                      type="text"
                      maxLength={120}
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      className="mf-input w-full px-3 py-2 text-sm"
                    />
                    <p className="text-xs text-[var(--mf-text-muted)] mt-1">{t('authRecoveryHint')}</p>
                  </div>
                  <div>
                    <label htmlFor="auth-invite" className="block text-xs font-medium mb-1">
                      {t('authInviteCodeOptional')}
                    </label>
                    <input
                      id="auth-invite"
                      type="text"
                      autoComplete="off"
                      maxLength={128}
                      value={inviteCode}
                      onChange={(e) => setInviteCode(e.target.value)}
                      className="mf-input mf-mono w-full px-3 py-2 text-sm"
                    />
                    <p className="text-xs text-[var(--mf-text-muted)] mt-1">{t('authInviteHint')}</p>
                  </div>
                </>
              )}

              {mode === 'mfa' && (
                <div>
                  <label htmlFor="auth-mfa-code" className="block text-xs font-medium mb-1">
                    {t('authMfaCode')}
                  </label>
                  <input
                    id="auth-mfa-code"
                    type="text"
                    required
                    autoFocus
                    autoComplete="one-time-code"
                    maxLength={64}
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    className="mf-input mf-mono w-full px-3 py-2 text-sm tracking-widest"
                  />
                  <p className="text-xs text-[var(--mf-text-muted)] mt-1">{t('authMfaHint')}</p>
                </div>
              )}

              {mode === 'reset' && (
                <>
                  <div>
                    <label htmlFor="auth-token" className="block text-xs font-medium mb-1">
                      {t('authResetToken')}
                    </label>
                    <input
                      id="auth-token"
                      type="text"
                      required
                      value={resetToken}
                      onChange={(e) => setResetToken(e.target.value)}
                      className="mf-input mf-mono w-full px-3 py-2 text-sm"
                    />
                  </div>
                  <div>
                    <label htmlFor="auth-new-pass" className="block text-xs font-medium mb-1">
                      {t('authNewPassword')}
                    </label>
                    <input
                      id="auth-new-pass"
                      type="password"
                      required
                      minLength={12}
                      maxLength={128}
                      autoComplete="new-password"
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      className="mf-input w-full px-3 py-2 text-sm"
                    />
                  </div>
                </>
              )}

              {mode === 'verify' && (
                <div>
                  <label htmlFor="auth-verify-token" className="block text-xs font-medium mb-1">
                    {t('authVerifyToken')}
                  </label>
                  <input
                    id="auth-verify-token"
                    type="text"
                    required
                    autoComplete="one-time-code"
                    value={verifyToken}
                    onChange={(e) => setVerifyToken(e.target.value)}
                    className="mf-input mf-mono w-full px-3 py-2 text-sm"
                  />
                  <p className="text-xs text-[var(--mf-text-muted)] mt-1">{t('authVerifyHint')}</p>
                </div>
              )}

              <button
                type="submit"
                disabled={submitting}
                className="mf-btn-primary w-full py-2.5 rounded-md text-xs mf-mono uppercase tracking-widest font-semibold disabled:opacity-60"
              >
                {submitting
                  ? t('loading')
                  : mode === 'login'
                    ? t('authSignInBtn')
                    : mode === 'mfa'
                      ? t('authMfaBtn')
                    : mode === 'register'
                      ? t('authRegisterBtn')
                      : mode === 'forgot'
                        ? t('authForgotBtn')
                        : mode === 'verify'
                          ? t('authVerifyBtn')
                          : t('authResetBtn')}
              </button>
            </form>

            <div className="mt-5 pt-4 border-t border-[var(--mf-border)] flex flex-wrap gap-x-4 gap-y-2 text-xs">
              {mode !== 'login' && (
                <button
                  type="button"
                  onClick={() => {
                    setPassword('')
                    setMfaCode('')
                    setMfaChallengeToken(null)
                    setError(null)
                    setMode('login')
                  }}
                  className="text-[var(--mf-accent)] hover:underline"
                >
                  {t('authSwitchLogin')}
                </button>
              )}
              {mode === 'login' && (
                <>
                  <button
                    type="button"
                    onClick={() => setMode('register')}
                    className="text-[var(--mf-accent)] hover:underline"
                  >
                    {t('authSwitchRegister')}
                  </button>
                  <button
                    type="button"
                    onClick={() => setMode('forgot')}
                    className="text-[var(--mf-text-muted)] hover:underline"
                  >
                    {t('authSwitchForgot')}
                  </button>
                </>
              )}
              {mode !== 'verify' && (
                <button
                  type="button"
                  onClick={() => setMode('verify')}
                  className="text-[var(--mf-text-muted)] hover:underline"
                >
                  {t('authVerifyTitle')}
                </button>
              )}
              {mode === 'forgot' && (
                <button
                  type="button"
                  onClick={() => setMode('reset')}
                  className="text-[var(--mf-text-muted)] hover:underline"
                >
                  {t('authResetTitle')}
                </button>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
