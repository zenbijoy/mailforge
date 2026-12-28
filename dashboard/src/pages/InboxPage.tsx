import { useEffect, useState } from 'react'
import { Archive, CheckCheck, Paperclip, RotateCcw, ShieldAlert, ShieldCheck, Trash2, AlertTriangle } from 'lucide-react'
import { mailforgeApi } from '../lib/api'
import { formatDateTime } from '../lib/format'
import type { I18nKey } from '../lib/i18n'
import type { EmailAlias, EmailMessageSummary, MessageFolder } from '../types'
import { StatusBadge } from '../components/StatusBadge'

interface InboxPageProps {
  t: (key: I18nKey) => string
  searchQuery: string
  refreshTick: number
  onOpenMessage: (id: string) => void
  onToast: (tone: 'success' | 'error', title: string, detail?: string) => void
}

type FolderFilter = 'all' | 'unread' | MessageFolder

export function InboxPage({ t, searchQuery, refreshTick, onOpenMessage, onToast }: InboxPageProps) {
  const [folder, setFolder] = useState<FolderFilter>('all')
  const [aliasFilter, setAliasFilter] = useState('')
  const [messages, setMessages] = useState<EmailMessageSummary[]>([])
  const [aliases, setAliases] = useState<EmailAlias[]>([])
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [loading, setLoading] = useState(true)

  const load = async () => {
    setLoading(true)
    try {
      const [msgPage, aliasPage] = await Promise.all([
        mailforgeApi.listMessages({
          folder,
          alias_id: aliasFilter || undefined,
          q: searchQuery.trim() || undefined,
        }),
        mailforgeApi.listAliases(),
      ])
      setMessages(msgPage.items)
      setAliases(aliasPage.items)
      setSelected(new Set())
    } catch {
      // Offline banner shows connectivity state
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void load()
  }, [folder, aliasFilter, searchQuery, refreshTick])

  const toggleSelect = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const runBulk = async (action: 'read' | 'archive' | 'spam' | 'trash' | 'restore' | 'delete') => {
    if (selected.size === 0) return
    try {
      await mailforgeApi.bulkUpdateMessages(Array.from(selected), action)
      onToast('success', `Updated ${selected.size} message(s)`)
      await load()
    } catch (err) {
      onToast('error', 'Bulk update failed', err instanceof Error ? err.message : undefined)
    }
  }

  const filters: Array<{ id: FolderFilter; label: I18nKey }> = [
    { id: 'all', label: 'filterAll' },
    { id: 'unread', label: 'filterUnread' },
    { id: 'archived', label: 'filterArchived' },
    { id: 'spam', label: 'filterSpam' },
    { id: 'trash', label: 'filterTrash' },
  ]

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-xl font-semibold tracking-tight">{t('inboxTitle')}</h1>
        <select
          aria-label={t('filterByAlias')}
          value={aliasFilter}
          onChange={(e) => setAliasFilter(e.target.value)}
          className="mf-input px-3 py-1.5 text-sm max-w-xs"
        >
          <option value="">{t('filterByAlias')}: {t('filterAll')}</option>
          {aliases.map((a) => (
            <option key={a.id} value={a.id}>{a.address}</option>
          ))}
        </select>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-1.5">
          {filters.map((f) => (
            <button
              key={f.id}
              type="button"
              onClick={() => setFolder(f.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
                folder === f.id
                  ? 'bg-[var(--mf-accent-soft)] border-[var(--mf-accent)] text-[var(--mf-accent)]'
                  : 'border-[var(--mf-border)] text-[var(--mf-text-muted)] hover:text-[var(--mf-text)]'
              }`}
            >
              {t(f.label)}
            </button>
          ))}
        </div>

        {selected.size > 0 && (
          <div className="flex flex-wrap gap-1.5">
            <button type="button" onClick={() => runBulk('read')} className="mf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs">
              <CheckCheck className="h-3.5 w-3.5" /> {t('bulkMarkRead')}
            </button>
            <button type="button" onClick={() => runBulk('archive')} className="mf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs">
              <Archive className="h-3.5 w-3.5" /> {t('bulkArchive')}
            </button>
            <button type="button" onClick={() => runBulk('spam')} className="mf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs">
              <AlertTriangle className="h-3.5 w-3.5" /> {t('bulkSpam')}
            </button>
            {folder === 'trash' || folder === 'spam' || folder === 'archived' ? (
              <button type="button" onClick={() => runBulk('restore')} className="mf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs">
                <RotateCcw className="h-3.5 w-3.5" /> {t('bulkRestore')}
              </button>
            ) : (
              <button type="button" onClick={() => runBulk('trash')} className="mf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs">
                <Trash2 className="h-3.5 w-3.5" /> {t('bulkTrash')}
              </button>
            )}
            <button type="button" onClick={() => runBulk('delete')} className="px-2.5 py-1.5 rounded-lg text-xs border border-red-500/40 text-red-600 dark:text-red-400 hover:bg-red-500/10">
              {t('bulkDelete')}
            </button>
          </div>
        )}
      </div>

      <div className="mf-card overflow-hidden">
        {loading ? (
          <div className="p-8 text-center text-sm text-[var(--mf-text-muted)]">{t('loading')}</div>
        ) : messages.length === 0 ? (
          <div className="p-10 text-center text-sm text-[var(--mf-text-muted)]">{t('emptyInbox')}</div>
        ) : (
          <ul className="divide-y divide-[var(--mf-border)]">
            {messages.map((msg) => (
              <li key={msg.id} className="flex items-start gap-3 px-4 py-3 hover:bg-[var(--mf-surface-muted)] transition-colors">
                <input
                  type="checkbox"
                  checked={selected.has(msg.id)}
                  onChange={() => toggleSelect(msg.id)}
                  aria-label={`Select ${msg.subject}`}
                  className="mt-1 h-4 w-4 accent-[var(--mf-accent)]"
                />
                <button
                  type="button"
                  onClick={() => onOpenMessage(msg.id)}
                  className="flex-1 min-w-0 text-left"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    {!msg.is_read && <span className="h-2 w-2 rounded-full bg-[var(--mf-accent)] shrink-0" />}
                    <span className={`text-sm truncate ${msg.is_read ? 'font-normal' : 'font-semibold'}`}>
                      {msg.subject || '(No subject)'}
                    </span>
                    {msg.otp_status === 'confirmed' && <StatusBadge label="OTP" tone="accent" />}
                    {msg.otp_status === 'possible' && <StatusBadge label="OTP?" tone="warning" />}
                    {msg.leak_flagged && (
                      <span className="inline-flex items-center gap-1 text-xs text-red-600 dark:text-red-400">
                        <ShieldAlert className="h-3.5 w-3.5" /> {t('leakBadge')}
                      </span>
                    )}
                    {msg.trust_status === 'verified' && <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" aria-label="Verified sender" />}
                    {msg.trust_status === 'danger' && <AlertTriangle className="h-3.5 w-3.5 text-red-500" aria-label="Trust warning" />}
                    {msg.has_attachments && <Paperclip className="h-3.5 w-3.5 text-[var(--mf-text-muted)]" aria-label="Has attachments" />}
                  </div>
                  <p className="text-xs text-[var(--mf-text-muted)] truncate mt-0.5">
                    {msg.sender} → <span className="mf-mono">{msg.alias_address}</span>
                  </p>
                  {msg.snippet && (
                    <p className="text-xs text-[var(--mf-text-muted)] truncate mt-1 opacity-80">{msg.snippet}</p>
                  )}
                </button>
                <span className="text-xs text-[var(--mf-text-muted)] mf-mono shrink-0">
                  {formatDateTime(msg.received_at)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}
