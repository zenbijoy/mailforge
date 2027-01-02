import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Check, Copy, KeyRound, Plus, Trash2 } from 'lucide-react'
import { mailforgeApi } from '../lib/api'
import { formatDateTime } from '../lib/format'
import type { I18nKey } from '../lib/i18n'
import type { ApiKeyItem, CreatedApiKeyResponse } from '../types'
import { StatusBadge } from '../components/StatusBadge'
import { LoadError } from '../components/LoadError'

interface ApiKeysPageProps {
  t: (key: I18nKey) => string
  onToast: (tone: 'success' | 'error', title: string, detail?: string) => void
}

const AVAILABLE_SCOPES = [
  'aliases:read',
  'aliases:write',
  'messages:read',
  'messages:write',
  'otp:read',
  'inboxes:write',
  'webhooks:write',
]

export function ApiKeysPage({ t, onToast }: ApiKeysPageProps) {
  const [keys, setKeys] = useState<ApiKeyItem[]>([])
  const [name, setName] = useState('')
  const [scopes, setScopes] = useState<string[]>(['aliases:read', 'messages:read', 'otp:read', 'inboxes:write'])
  const [expiresDays, setExpiresDays] = useState(90)
  const [loading, setLoading] = useState(true)
  const [createdKey, setCreatedKey] = useState<CreatedApiKeyResponse | null>(null)
  const [copied, setCopied] = useState(false)
  const [loadError, setLoadError] = useState(false)
  const [creating, setCreating] = useState(false)
  const closeCreatedRef = useRef<HTMLButtonElement>(null)

  const load = async () => {
    setLoading(true)
    setLoadError(false)
    try {
      setKeys(await mailforgeApi.listApiKeys())
    } catch {
      setLoadError(true)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void load()
  }, [])

  useEffect(() => {
    if (!createdKey) return
    closeCreatedRef.current?.focus()
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setCreatedKey(null)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [createdKey])

  const toggleScope = (scope: string) => {
    setScopes((prev) => (prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]))
  }

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault()
    if (!name.trim() || scopes.length === 0 || creating) return
    setCreating(true)
    try {
      const created = await mailforgeApi.createApiKey({
        name: name.trim(),
        scopes,
        expires_in_days: Number.isFinite(expiresDays) ? Math.min(365, Math.max(1, Math.round(expiresDays))) : 90,
      })
      setCreatedKey(created)
      setCopied(false)
      setName('')
      await load()
    } catch (err) {
      onToast('error', 'Failed to create API key', err instanceof Error ? err.message : undefined)
    } finally {
      setCreating(false)
    }
  }

  const handleCopyOnce = async () => {
    if (!createdKey) return
    try {
      await navigator.clipboard.writeText(createdKey.plaintext_key)
      setCopied(true)
      onToast('success', t('copied'))
    } catch {
      onToast('error', 'Clipboard copy failed')
    }
  }

  const handleRevoke = async (key: ApiKeyItem) => {
    if (!window.confirm(`Revoke API key "${key.name}" immediately?`)) return
    try {
      await mailforgeApi.revokeApiKey(key.id)
      onToast('success', 'API key revoked')
      await load()
    } catch (err) {
      onToast('error', 'Revoke failed', err instanceof Error ? err.message : undefined)
    }
  }

  return (
    <div className="space-y-5">
      <h1 className="text-xl font-semibold tracking-tight flex items-center gap-2">
        <KeyRound className="h-5 w-5 text-[var(--mf-accent)]" />
        {t('apiKeysTitle')}
      </h1>

      <form onSubmit={handleCreate} className="mf-card p-5 space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="sm:col-span-2">
            <label htmlFor="key-name" className="block text-xs font-medium mb-1">Key name</label>
            <input
              id="key-name"
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="CI smoke tests"
              className="mf-input w-full px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label htmlFor="key-exp" className="block text-xs font-medium mb-1">Expires in (days)</label>
            <input
              id="key-exp"
              type="number"
              min={1}
              max={365}
              value={expiresDays}
              onChange={(e) => setExpiresDays(Number(e.target.value))}
              className="mf-input mf-mono w-full px-3 py-2 text-sm"
            />
          </div>
        </div>

        <div>
          <span className="block text-xs font-medium mb-2">Scopes</span>
          <div className="flex flex-wrap gap-2">
            {AVAILABLE_SCOPES.map((scope) => (
              <label key={scope} className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg border border-[var(--mf-border)] cursor-pointer">
                <input
                  type="checkbox"
                  checked={scopes.includes(scope)}
                  onChange={() => toggleScope(scope)}
                  className="accent-[var(--mf-accent)]"
                />
                <span className="mf-mono">{scope}</span>
              </label>
            ))}
          </div>
        </div>

        <button type="submit" disabled={scopes.length === 0 || creating} className="mf-btn-primary inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-sm font-medium disabled:opacity-60">
          <Plus className="h-4 w-4" /> {t('apiKeyCreateBtn')}
        </button>
      </form>

      {loadError && !loading ? (
        <LoadError message={t('loadFailed')} retryLabel={t('retry')} onRetry={() => void load()} />
      ) : (
      <div className="mf-card overflow-hidden">
        {loading ? (
          <div className="p-8 text-center text-sm text-[var(--mf-text-muted)]">{t('loading')}</div>
        ) : keys.length === 0 ? (
          <div className="p-8 text-center text-sm text-[var(--mf-text-muted)]">{t('apiKeysEmpty')}</div>
        ) : (
          <ul className="divide-y divide-[var(--mf-border)]">
            {keys.map((key) => (
              <li key={key.id} className="p-4 flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium">{key.name}</span>
                    <StatusBadge label={key.prefix} tone="neutral" mono />
                    {key.revoked_at && <StatusBadge label="Revoked" tone="danger" />}
                  </div>
                  <p className="text-xs text-[var(--mf-text-muted)] mt-1">
                    Scopes: <span className="mf-mono">{key.scopes.join(', ')}</span> · Last used: {formatDateTime(key.last_used_at)} · Expires: {formatDateTime(key.expires_at)}
                  </p>
                </div>
                {!key.revoked_at && (
                  <button
                    type="button"
                    onClick={() => handleRevoke(key)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs border border-red-500/40 text-red-600 dark:text-red-400 hover:bg-red-500/10"
                  >
                    <Trash2 className="h-3.5 w-3.5" /> {t('apiKeyRevokeBtn')}
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>
      )}

      {/* Show-once modal */}
      {createdKey && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60" role="dialog" aria-modal="true" aria-labelledby="created-key-title">
          <div className="mf-card w-full max-w-lg p-6 space-y-4">
            <h2 id="created-key-title" className="text-lg font-semibold">{t('apiKeyShowOnceTitle')}</h2>
            <p className="text-xs text-amber-700 dark:text-amber-300 bg-amber-500/10 border border-amber-500/30 p-3 rounded-lg">
              {t('apiKeyShowOnceWarn')}
            </p>
            <div className="flex items-center gap-2">
              <code className="mf-mono text-xs flex-1 p-2.5 rounded-lg bg-[var(--mf-surface-muted)] border border-[var(--mf-border)] break-all">
                {createdKey.plaintext_key}
              </code>
              <button type="button" onClick={handleCopyOnce} className="mf-btn-primary px-3 py-2 rounded-lg text-xs inline-flex items-center gap-1">
                {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? t('copied') : 'Copy'}
              </button>
            </div>
            <div className="flex justify-end">
              <button ref={closeCreatedRef} type="button" onClick={() => setCreatedKey(null)} className="mf-btn-secondary px-4 py-2 rounded-lg text-sm">
                {t('close')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
