import { useEffect, useMemo, useState } from 'react'
import { AlertTriangle, ArrowLeft, Check, Copy, Download, EyeOff, KeyRound, ShieldCheck } from 'lucide-react'
import { ApiError, mailforgeApi } from '../lib/api'
import { formatBytes, formatDateTime } from '../lib/format'
import type { I18nKey } from '../lib/i18n'
import { sanitizeEmailHtml } from '../lib/sanitize'
import type { AuthVerdict, EmailMessageDetail, Theme } from '../types'
import { SandboxedMailFrame } from '../components/SandboxedMailFrame'
import { StatusBadge } from '../components/StatusBadge'

interface MessageDetailPageProps {
  t: (key: I18nKey) => string
  messageId: string
  theme: Theme
  initialMessage?: EmailMessageDetail | null
  onBack: () => void
  onToast: (tone: 'success' | 'error', title: string, detail?: string) => void
}

function verdictTone(v: AuthVerdict): 'success' | 'danger' | 'warning' | 'neutral' {
  if (v === 'pass') return 'success'
  if (v === 'fail') return 'danger'
  if (v === 'softfail') return 'warning'
  return 'neutral'
}

export function MessageDetailPage({
  t,
  messageId,
  theme,
  initialMessage = null,
  onBack,
  onToast,
}: MessageDetailPageProps) {
  const [message, setMessage] = useState<EmailMessageDetail | null>(initialMessage)
  const [loading, setLoading] = useState(!initialMessage)
  const [allowRemoteImages, setAllowRemoteImages] = useState(false)
  const [showText, setShowText] = useState(false)
  const [copiedOtp, setCopiedOtp] = useState(false)
  const [downloadingId, setDownloadingId] = useState<string | null>(null)

  useEffect(() => {
    // Privacy Shield setting (Settings page) controls the default; the
    // per-message button below can still opt in for one message.
    setAllowRemoteImages(localStorage.getItem('mailforge_privacy_shield') === 'false')
    setShowText(false)
    setCopiedOtp(false)
    if (initialMessage && initialMessage.id === messageId) {
      setMessage(initialMessage)
      setLoading(false)
      return
    }
    let active = true
    setLoading(true)
    mailforgeApi
      .getMessage(messageId)
      .then((detail) => {
        if (!active) return
        setMessage(detail)
        if (!detail.is_read) {
          // Opening a message marks it read; failure is non-fatal.
          void mailforgeApi.updateMessage(detail.id, { is_read: true }).catch(() => {})
        }
      })
      .catch((err) => {
        if (active) onToast('error', 'Failed to load message', err instanceof Error ? err.message : undefined)
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [messageId, initialMessage])

  const scanStats = useMemo(() => {
    if (!message?.html_body) {
      return { blockedRemoteImages: 0, strippedTrackingParams: 0, linkMismatches: 0 }
    }
    return sanitizeEmailHtml(message.html_body, { allowRemoteImages: false })
  }, [message?.html_body])

  const handleCopyOtp = async (code: string) => {
    try {
      await navigator.clipboard.writeText(code)
      setCopiedOtp(true)
      onToast('success', t('copied'))
      setTimeout(() => setCopiedOtp(false), 2000)
    } catch {
      onToast('error', 'Clipboard copy failed')
    }
  }

  const handleDownload = async (att: { id: string; download_url: string; filename: string }) => {
    setDownloadingId(att.id)
    try {
      await mailforgeApi.downloadAttachment(att)
    } catch (err) {
      if (err instanceof ApiError && (err.status === 501 || err.status === 404)) {
        onToast('error', t('attachmentUnavailable'))
      } else {
        onToast('error', t('loadFailed'), err instanceof Error ? err.message : undefined)
      }
    } finally {
      setDownloadingId(null)
    }
  }

  if (loading) {
    return <div className="mf-card p-8 text-center text-sm text-[var(--mf-text-muted)]">{t('loading')}</div>
  }

  if (!message) {
    return (
      <div className="space-y-4">
        <button type="button" onClick={onBack} className="mf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-sm">
          <ArrowLeft className="h-4 w-4" /> {t('backToInbox')}
        </button>
        <div className="mf-card p-8 text-center text-sm text-[var(--mf-text-muted)]">Message not found.</div>
      </div>
    )
  }

  const totalBlocked = message.blocked_remote_images_count ?? scanStats.blockedRemoteImages
  const totalStripped = message.stripped_tracking_params_count ?? scanStats.strippedTrackingParams
  const linkMismatch = message.trust.link_mismatch_count > 0 || scanStats.linkMismatches > 0

  return (
    <div className="space-y-4">
      <button type="button" onClick={onBack} className="mf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-sm">
        <ArrowLeft className="h-4 w-4" /> {t('backToInbox')}
      </button>

      {/* OTP Banner */}
      {message.otp && message.otp.status !== 'none' && (
        <div className="mf-card p-4 border-[var(--mf-accent)] bg-[var(--mf-accent-soft)] flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <KeyRound className="h-5 w-5 text-[var(--mf-accent)] shrink-0" />
            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-medium">{t('otpDetectedTitle')}</span>
                <StatusBadge
                  label={message.otp.status === 'confirmed' ? t('otpConfirmed') : t('otpPossible')}
                  tone={message.otp.status === 'confirmed' ? 'accent' : 'warning'}
                />
              </div>
              <p className="text-2xl font-bold tracking-widest mf-mono mt-0.5">{message.otp.code}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => handleCopyOtp(message.otp!.code)}
            className="mf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-sm font-medium"
          >
            {copiedOtp ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
            {copiedOtp ? t('copied') : t('copyCode')}
          </button>
        </div>
      )}

      {/* Header + Metadata */}
      <div className="mf-card p-5 space-y-4">
        <div>
          <h1 className="text-xl font-semibold break-words">{message.subject || '(No subject)'}</h1>
          <div className="mt-2 space-y-1 text-sm text-[var(--mf-text-muted)]">
            <p><strong className="text-[var(--mf-text)]">From:</strong> {message.sender}</p>
            <p><strong className="text-[var(--mf-text)]">To:</strong> <span className="mf-mono">{message.alias_address}</span></p>
            <p><strong className="text-[var(--mf-text)]">Received:</strong> <span className="mf-mono">{formatDateTime(message.received_at)}</span></p>
          </div>
        </div>

        {/* Privacy Shield */}
        <div className="p-3 rounded-lg border border-[var(--mf-border)] bg-[var(--mf-surface-muted)] flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2">
            <EyeOff className="h-4 w-4 text-[var(--mf-accent)] shrink-0" />
            <span>
              <strong>{t('privacyShieldTitle')}:</strong> {totalBlocked} {t('remoteImagesBlocked')} · {totalStripped} {t('trackingParamsStripped')}
            </span>
          </div>
          {!allowRemoteImages && totalBlocked > 0 && (
            <button
              type="button"
              onClick={() => setAllowRemoteImages(true)}
              className="text-[var(--mf-accent)] hover:underline font-medium"
            >
              {t('loadRemoteImages')}
            </button>
          )}
        </div>

        {/* Trust Signals */}
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <ShieldCheck className="h-4 w-4 text-[var(--mf-text-muted)]" />
            <span className="font-medium">{t('trustSignalsTitle')}:</span>
            <StatusBadge label={`SPF: ${message.trust.spf.toUpperCase()}`} tone={verdictTone(message.trust.spf)} mono />
            <StatusBadge label={`DKIM: ${message.trust.dkim.toUpperCase()}`} tone={verdictTone(message.trust.dkim)} mono />
            <StatusBadge label={`DMARC: ${message.trust.dmarc.toUpperCase()}`} tone={verdictTone(message.trust.dmarc)} mono />
          </div>
          {message.trust.warnings.length > 0 && (
            <div className="p-3 rounded-lg border border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-200 text-xs space-y-1">
              {message.trust.warnings.map((warning) => (
                <p key={warning} className="flex items-center gap-1.5">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" /> {warning}
                </p>
              ))}
            </div>
          )}
          {(message.trust.punycode_flagged || message.trust.homograph_flagged || message.trust.reply_to_mismatch || linkMismatch) && (
            <div className="p-3 rounded-lg border border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-200 text-xs space-y-1">
              {(message.trust.punycode_flagged || message.trust.homograph_flagged) && (
                <p className="flex items-center gap-1.5"><AlertTriangle className="h-3.5 w-3.5" /> {t('lookalikeWarn')}</p>
              )}
              {linkMismatch && (
                <p className="flex items-center gap-1.5"><AlertTriangle className="h-3.5 w-3.5" /> {t('linkMismatchWarn')}</p>
              )}
              {message.trust.reply_to_mismatch && (
                <p className="flex items-center gap-1.5"><AlertTriangle className="h-3.5 w-3.5" /> {t('replyToMismatchWarn')}</p>
              )}
            </div>
          )}
        </div>

        {/* Sandboxed Mail Body */}
        {message.html_body && message.text_plain && (
          <div className="flex gap-1.5" role="group" aria-label="Message body view">
            <button
              type="button"
              aria-pressed={!showText}
              onClick={() => setShowText(false)}
              className={`px-2.5 py-1 rounded-lg text-xs font-medium border ${!showText ? 'bg-[var(--mf-accent-soft)] border-[var(--mf-accent)] text-[var(--mf-accent)]' : 'border-[var(--mf-border)] text-[var(--mf-text-muted)]'}`}
            >
              {t('htmlView')}
            </button>
            <button
              type="button"
              aria-pressed={showText}
              onClick={() => setShowText(true)}
              className={`px-2.5 py-1 rounded-lg text-xs font-medium border ${showText ? 'bg-[var(--mf-accent-soft)] border-[var(--mf-accent)] text-[var(--mf-accent)]' : 'border-[var(--mf-border)] text-[var(--mf-text-muted)]'}`}
            >
              {t('textView')}
            </button>
          </div>
        )}
        <SandboxedMailFrame
          html={showText ? null : message.html_body}
          textPlain={message.text_plain}
          allowRemoteImages={allowRemoteImages}
          dark={theme === 'dark'}
          title={message.subject || 'Email content'}
        />

        {/* Download-only Attachments */}
        <div className="pt-3 border-t border-[var(--mf-border)]">
          <h2 className="text-sm font-semibold">{t('attachmentsTitle')}</h2>
          <p className="text-xs text-[var(--mf-text-muted)] mb-3">{t('attachmentsOriginNote')}</p>
          {message.attachments.length === 0 ? (
            <p className="text-xs text-[var(--mf-text-muted)]">{t('noAttachments')}</p>
          ) : (
            <ul className="space-y-2">
              {message.attachments.map((att) => (
                <li
                  key={att.id}
                  className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-lg border border-[var(--mf-border)] bg-[var(--mf-surface-muted)]"
                >
                  <div className="min-w-0">
                    <p className="text-sm font-medium truncate">{att.filename}</p>
                    <p className="text-xs text-[var(--mf-text-muted)] mf-mono">
                      {formatBytes(att.size_bytes)}{att.sha256 ? ` · SHA-256: ${att.sha256.slice(0, 16)}…` : ''}
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={downloadingId === att.id}
                    onClick={() => void handleDownload(att)}
                    aria-label={`${t('download')} ${att.filename}`}
                    className="mf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium disabled:opacity-60"
                  >
                    <Download className="h-3.5 w-3.5" /> {t('download')}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  )
}
