import { useEffect, useState, type FormEvent } from 'react'
import { Plus, RefreshCw, RotateCcw, Trash2, Webhook as WebhookIcon } from 'lucide-react'
import { mailforgeApi } from '../lib/api'
import { formatDateTime } from '../lib/format'
import type { I18nKey } from '../lib/i18n'
import type { WebhookItem } from '../types'
import { StatusBadge } from '../components/StatusBadge'
import { LoadError } from '../components/LoadError'

interface WebhooksPageProps {
  t: (key: I18nKey) => string
  onToast: (tone: 'success' | 'error' | 'info', title: string, detail?: string) => void
}

// Core VALID_WEBHOOK_EVENTS: only these two are accepted; offering others
// guaranteed a 400 on create.
const EVENTS = ['message.received', 'otp.detected']

export function WebhooksPage({ t, onToast }: WebhooksPageProps) {
  const [hooks, setHooks] = useState<WebhookItem[]>([])
  const [url, setUrl] = useState('')
  const [events, setEvents] = useState<string[]>(['message.received', 'otp.detected'])
  const [includeOtp, setIncludeOtp] = useState(false) // explicit opt-in, OFF by default
  const [loading, setLoading] = useState(true)
  const [rotatedSecret, setRotatedSecret] = useState<string | null>(null)
  const [loadError, setLoadError] = useState(false)
  const [creating, setCreating] = useState(false)

  const load = async () => {
    setLoading(true)
    setLoadError(false)
    try {
      setHooks(await mailforgeApi.listWebhooks())
    } catch {
      setLoadError(true)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void load()
  }, [])

  const toggleEvent = (evt: string) => {
    setEvents((prev) => (prev.includes(evt) ? prev.filter((e) => e !== evt) : [...prev, evt]))
  }

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault()
    if (!url.trim().startsWith('https://')) {
      onToast('error', 'Webhook URL must use HTTPS (port 443)')
      return
    }
    if (events.length === 0) {
      onToast('error', 'Select at least one event')
      return
    }
    if (creating) return
    setCreating(true)
    try {
      const created = await mailforgeApi.createWebhook({
        url: url.trim(),
        events,
        include_otp: includeOtp,
      })
      // Signing secret is returned only at creation; surface it once.
      if (created.signing_secret) setRotatedSecret(created.signing_secret)
      setUrl('')
      setIncludeOtp(false)
      onToast('success', 'Webhook created')
      await load()
    } catch (err) {
      onToast('error', 'Create failed', err instanceof Error ? err.message : undefined)
    } finally {
      setCreating(false)
    }
  }

  const handleRotate = async (hook: WebhookItem) => {
    try {
      const res = await mailforgeApi.rotateWebhookSecret(hook.id)
      setRotatedSecret(res.signing_secret)
      onToast('success', 'Signing secret rotated')
      await load()
    } catch (err) {
      onToast('error', 'Rotate failed', err instanceof Error ? err.message : undefined)
    }
  }

  const handleRedeliver = async (hookId: string, deliveryId: string) => {
    try {
      await mailforgeApi.redeliverWebhook(hookId, deliveryId)
      onToast('info', 'Redelivery queued')
    } catch (err) {
      onToast('error', 'Redelivery failed', err instanceof Error ? err.message : undefined)
    }
  }

  const handleToggleEnabled = async (hook: WebhookItem) => {
    try {
      await mailforgeApi.updateWebhook(hook.id, { enabled: !hook.enabled })
      await load()
    } catch (err) {
      onToast('error', 'Update failed', err instanceof Error ? err.message : undefined)
    }
  }

  const handleDelete = async (hook: WebhookItem) => {
    if (!window.confirm(`Delete webhook ${hook.url}?`)) return
    try {
      await mailforgeApi.deleteWebhook(hook.id)
      await load()
    } catch (err) {
      onToast('error', 'Delete failed', err instanceof Error ? err.message : undefined)
    }
  }

  return (
    <div className="space-y-5">
      <h1 className="text-xl font-semibold tracking-tight flex items-center gap-2">
        <WebhookIcon className="h-5 w-5 text-[var(--mf-accent)]" />
        {t('webhooksTitle')}
      </h1>

      <form onSubmit={handleCreate} className="mf-card p-5 space-y-4">
        <div>
          <label htmlFor="wh-url" className="block text-xs font-medium mb-1">HTTPS Endpoint URL</label>
          <input
            id="wh-url"
            type="url"
            required
            placeholder="https://example.com/webhooks/mailforge"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            className="mf-input mf-mono w-full px-3 py-2 text-sm"
          />
        </div>

        <div className="flex flex-wrap gap-2">
          {EVENTS.map((evt) => (
            <label key={evt} className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg border border-[var(--mf-border)] cursor-pointer">
              <input
                type="checkbox"
                checked={events.includes(evt)}
                onChange={() => toggleEvent(evt)}
                className="accent-[var(--mf-accent)]"
              />
              <span className="mf-mono">{evt}</span>
            </label>
          ))}
        </div>

        <label className="flex items-center gap-2 text-xs cursor-pointer">
          <input
            type="checkbox"
            checked={includeOtp}
            onChange={(e) => setIncludeOtp(e.target.checked)}
            className="accent-[var(--mf-accent)]"
          />
          <span>{t('webhookIncludeOtp')}</span>
        </label>

        <button type="submit" disabled={creating} className="mf-btn-primary inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-sm font-medium disabled:opacity-60">
          <Plus className="h-4 w-4" /> {t('webhookCreateBtn')}
        </button>
      </form>

      {rotatedSecret && (
        <div className="mf-card p-4 border-amber-500/40 bg-amber-500/10 space-y-2">
          <p className="text-xs font-medium">{t('webhookSecretOnce')}:</p>
          <code className="block mf-mono text-xs break-all p-2 rounded bg-black/10">{rotatedSecret}</code>
          <button type="button" onClick={() => setRotatedSecret(null)} className="mf-btn-secondary px-3 py-1 rounded text-xs">
            {t('close')}
          </button>
        </div>
      )}

      {loadError && !loading ? (
        <LoadError message={t('loadFailed')} retryLabel={t('retry')} onRetry={() => void load()} />
      ) : (
      <div className="space-y-4">
        {loading ? (
          <div className="mf-card p-8 text-center text-sm text-[var(--mf-text-muted)]">{t('loading')}</div>
        ) : hooks.length === 0 ? (
          <div className="mf-card p-8 text-center text-sm text-[var(--mf-text-muted)]">{t('webhookEmpty')}</div>
        ) : (
          hooks.map((hook) => (
            <div key={hook.id} className="mf-card p-4 space-y-3">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="mf-mono text-sm font-medium break-all">{hook.url}</span>
                    <StatusBadge label={hook.enabled ? 'Enabled' : 'Paused'} tone={hook.enabled ? 'success' : 'neutral'} />
                    {hook.include_otp && <StatusBadge label="OTP payload ON" tone="warning" />}
                  </div>
                  <p className="text-xs text-[var(--mf-text-muted)] mt-1">
                    Events: <span className="mf-mono">{hook.events.join(', ') || '—'}</span>
                    {hook.created_at ? <> · Created: {formatDateTime(hook.created_at)}</> : null}
                  </p>
                </div>
                <div className="flex gap-1.5">
                  <button type="button" onClick={() => void handleToggleEnabled(hook)} className="mf-btn-secondary px-2.5 py-1.5 rounded-lg text-xs">
                    {hook.enabled ? t('pause') : t('enable')}
                  </button>
                  <button type="button" onClick={() => handleRotate(hook)} className="mf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs">
                    <RefreshCw className="h-3.5 w-3.5" /> {t('webhookRotateBtn')}
                  </button>
                  <button type="button" onClick={() => handleDelete(hook)} className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs border border-red-500/40 text-red-600 dark:text-red-400">
                    <Trash2 className="h-3.5 w-3.5" /> {t('delete')}
                  </button>
                </div>
              </div>

              {hook.deliveries && hook.deliveries.length > 0 && (
                <div className="pt-2 border-t border-[var(--mf-border)]">
                  <p className="text-xs font-medium mb-2">Recent deliveries</p>
                  <ul className="space-y-1.5">
                    {hook.deliveries.slice(0, 5).map((d) => (
                      <li key={d.id} className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <span className="mf-mono">
                          <StatusBadge label={d.delivered ? `${d.status_code ?? 200}` : `${d.status || 'failed'}${d.status_code ? ` ${d.status_code}` : ''}`} tone={d.delivered ? 'success' : d.status === 'pending' ? 'warning' : 'danger'} mono />{' '}
                          {d.event_type} · attempt {d.attempt}{d.created_at ? ` · ${formatDateTime(d.created_at)}` : ''}{d.error ? ` · ${d.error}` : ''}
                        </span>
                        {!d.delivered && d.status !== 'pending' && (
                          <button type="button" onClick={() => handleRedeliver(hook.id, d.id)} className="text-[var(--mf-accent)] hover:underline inline-flex items-center gap-1">
                            <RotateCcw className="h-3 w-3" /> {t('webhookRedeliverBtn')}
                          </button>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          ))
        )}
      </div>
      )}
    </div>
  )
}
