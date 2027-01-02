import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Flame, Plus, ShieldAlert, SlidersHorizontal, Trash2, X } from 'lucide-react'
import { mailforgeApi } from '../lib/api'
import type { I18nKey } from '../lib/i18n'
import type { EmailAlias, SenderRule } from '../types'
import { StatusBadge } from '../components/StatusBadge'
import { LoadError } from '../components/LoadError'

interface AliasesPageProps {
  t: (key: I18nKey) => string
  refreshTick: number
  onToast: (tone: 'success' | 'error', title: string, detail?: string) => void
}

export function AliasesPage({ t, refreshTick, onToast }: AliasesPageProps) {
  const [aliases, setAliases] = useState<EmailAlias[]>([])
  const [search, setSearch] = useState('')
  const [mode, setMode] = useState<'random' | 'custom'>('random')
  const [localPart, setLocalPart] = useState('')
  const [notes, setNotes] = useState('')
  const [loading, setLoading] = useState(true)
  const [rulesAlias, setRulesAlias] = useState<EmailAlias | null>(null)
  const [ruleMatchField, setRuleMatchField] = useState<'sender_domain' | 'sender_email' | 'subject'>('sender_domain')
  const [rulePattern, setRulePattern] = useState('')
  const [ruleAction, setRuleAction] = useState<SenderRule['action']>('spam')
  const [rulePriority, setRulePriority] = useState(100)
  const [loadError, setLoadError] = useState(false)
  const [rulesLoading, setRulesLoading] = useState(false)
  const closeRulesRef = useRef<HTMLButtonElement>(null)
  const loadSeq = useRef(0)
  const [creating, setCreating] = useState(false)

  const load = async () => {
    const seq = ++loadSeq.current
    setLoading(true)
    setLoadError(false)
    try {
      const res = await mailforgeApi.listAliases({ kind: 'permanent', q: search.trim() || undefined })
      if (seq !== loadSeq.current) return
      setAliases(res.items)
    } catch {
      if (seq === loadSeq.current) setLoadError(true)
    } finally {
      if (seq === loadSeq.current) setLoading(false)
    }
  }

  const openRules = async (alias: EmailAlias) => {
    setRulesAlias({ ...alias, rules: alias.rules ?? [] })
    setRulesLoading(true)
    try {
      const rules = await mailforgeApi.listSenderRules(alias.id)
      setRulesAlias((prev) => (prev && prev.id === alias.id ? { ...prev, rules } : prev))
    } catch (err) {
      onToast('error', 'Failed to load sender rules', err instanceof Error ? err.message : undefined)
    } finally {
      setRulesLoading(false)
    }
  }

  useEffect(() => {
    if (!rulesAlias) return
    closeRulesRef.current?.focus()
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setRulesAlias(null)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [rulesAlias?.id])

  useEffect(() => {
    const id = setTimeout(() => void load(), search ? 300 : 0)
    return () => clearTimeout(id)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search, refreshTick])

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault()
    if (creating) return
    setCreating(true)
    try {
      const created = await mailforgeApi.createAlias({
        local_part: mode === 'custom' ? localPart.trim() : undefined,
        notes: notes.trim() || undefined,
      })
      onToast('success', 'Alias created', created.address)
      setLocalPart('')
      setNotes('')
      await load()
    } catch (err) {
      onToast('error', 'Failed to create alias', err instanceof Error ? err.message : undefined)
    } finally {
      setCreating(false)
    }
  }

  const handleToggle = async (alias: EmailAlias) => {
    try {
      const nextStatus = alias.status === 'active' ? 'disabled' : 'active'
      await mailforgeApi.updateAlias(alias.id, { status: nextStatus })
      await load()
    } catch (err) {
      onToast('error', 'Update failed', err instanceof Error ? err.message : undefined)
    }
  }

  const handleBurn = async (alias: EmailAlias) => {
    if (!window.confirm(t('aliasBurnConfirm'))) return
    try {
      const res = await mailforgeApi.burnAlias(alias.id, true)
      onToast('success', 'Alias burned & tombstoned', res.replacement ? `Replacement: ${res.replacement.address}` : alias.address)
      await load()
    } catch (err) {
      onToast('error', 'Burn failed', err instanceof Error ? err.message : undefined)
    }
  }

  const handleAddRule = async (e: FormEvent) => {
    e.preventDefault()
    if (!rulesAlias || !rulePattern.trim()) return
    try {
      const created = await mailforgeApi.createSenderRule(rulesAlias.id, {
        match_field: ruleMatchField,
        match_pattern: rulePattern.trim(),
        action: ruleAction,
        priority: rulePriority,
      })
      const updated = { ...rulesAlias, rules: [...(rulesAlias.rules ?? []), created] }
      setRulesAlias(updated)
      setRulePattern('')
      onToast('success', 'Rule added')
    } catch (err) {
      onToast('error', 'Failed to add rule', err instanceof Error ? err.message : undefined)
    }
  }

  const handleDeleteRule = async (rule: SenderRule) => {
    if (!rulesAlias) return
    try {
      await mailforgeApi.deleteSenderRule(rulesAlias.id, rule.id)
      setRulesAlias({ ...rulesAlias, rules: (rulesAlias.rules ?? []).filter((r) => r.id !== rule.id) })
    } catch (err) {
      onToast('error', 'Delete failed', err instanceof Error ? err.message : undefined)
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-xl font-semibold tracking-tight">{t('aliasesTitle')}</h1>
        <input
          type="search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Filter aliases…"
          aria-label="Filter aliases"
          className="mf-input px-3 py-1.5 text-sm"
        />
      </div>

      <form onSubmit={handleCreate} className="mf-card p-4 grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
        <div className="md:col-span-3">
          <label htmlFor="alias-mode" className="block text-xs font-medium mb-1">Mode</label>
          <select
            id="alias-mode"
            value={mode}
            onChange={(e) => setMode(e.target.value as 'random' | 'custom')}
            className="mf-input w-full px-3 py-2 text-sm"
          >
            <option value="random">{t('aliasRandomMode')}</option>
            <option value="custom">{t('aliasCustomMode')}</option>
          </select>
        </div>
        {mode === 'custom' && (
          <div className="md:col-span-3">
            <label htmlFor="alias-local-part" className="block text-xs font-medium mb-1">Local-part</label>
            <input
              id="alias-local-part"
              type="text"
              required
              pattern="[a-zA-Z0-9._-]+"
              value={localPart}
              onChange={(e) => setLocalPart(e.target.value)}
              placeholder="shopping"
              className="mf-input mf-mono w-full px-3 py-2 text-sm"
            />
          </div>
        )}
        <div className={mode === 'custom' ? 'md:col-span-4' : 'md:col-span-7'}>
          <label htmlFor="alias-notes" className="block text-xs font-medium mb-1">{t('aliasNotes')}</label>
          <input
            id="alias-notes"
            type="text"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="e.g. Banking alerts"
            className="mf-input w-full px-3 py-2 text-sm"
          />
        </div>
        <div className="md:col-span-2">
          <button type="submit" disabled={creating} className="mf-btn-primary w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-sm font-medium disabled:opacity-60">
            <Plus className="h-4 w-4" /> {t('createAliasBtn')}
          </button>
        </div>
      </form>

      {loadError && !loading ? (
        <LoadError message={t('loadFailed')} retryLabel={t('retry')} onRetry={() => void load()} />
      ) : (
      <div className="mf-card overflow-hidden">
        {loading ? (
          <div className="p-8 text-center text-sm text-[var(--mf-text-muted)]">{t('loading')}</div>
        ) : aliases.length === 0 ? (
          <div className="p-8 text-center text-sm text-[var(--mf-text-muted)]">No permanent aliases yet.</div>
        ) : (
          <ul className="divide-y divide-[var(--mf-border)]">
            {aliases.map((alias) => (
              <li key={alias.id} className="p-4 flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="mf-mono text-sm font-medium">{alias.address}</span>
                    <StatusBadge
                      label={alias.status}
                      tone={alias.status === 'active' ? 'success' : alias.status === 'burned' ? 'danger' : 'neutral'}
                    />
                    {alias.leak_flagged && (
                      <span className="inline-flex items-center gap-1 text-xs text-red-600 dark:text-red-400">
                        <ShieldAlert className="h-3.5 w-3.5" /> {t('leakBadge')}
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-[var(--mf-text-muted)] mt-1">
                    {alias.notes || 'No notes'}
                    {alias.message_count !== null ? ` · ${alias.message_count} messages` : ''}
                    {alias.first_sender_domain ? ` · first sender: ${alias.first_sender_domain}` : ''}
                  </p>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    onClick={() => void openRules(alias)}
                    className="mf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs"
                  >
                    <SlidersHorizontal className="h-3.5 w-3.5" /> {t('aliasRulesBtn')}
                  </button>
                  {alias.status !== 'burned' && (
                    <>
                      <button
                        type="button"
                        onClick={() => handleToggle(alias)}
                        className="mf-btn-secondary px-2.5 py-1.5 rounded-lg text-xs"
                      >
                        {alias.status === 'active' ? t('aliasDisable') : t('aliasEnable')}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleBurn(alias)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs border border-red-500/40 text-red-600 dark:text-red-400 hover:bg-red-500/10"
                      >
                        <Flame className="h-3.5 w-3.5" /> {t('aliasBurnBtn')}
                      </button>
                    </>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
      )}

      {/* Sender Rules Modal */}
      {rulesAlias && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/50" role="dialog" aria-modal="true" aria-labelledby="rules-title" onClick={() => setRulesAlias(null)}>
          <div className="mf-card w-full max-w-lg p-5 space-y-4" onClick={(e) => e.stopPropagation()}>
            <div className="flex items-center justify-between">
              <div>
                <h2 id="rules-title" className="text-base font-semibold">{t('aliasRulesBtn')}</h2>
                <p className="text-xs mf-mono text-[var(--mf-text-muted)]">{rulesAlias.address}</p>
              </div>
              <button ref={closeRulesRef} type="button" onClick={() => setRulesAlias(null)} aria-label={t('close')}>
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleAddRule} className="grid grid-cols-2 gap-2">
              <select
                aria-label="Match field"
                value={ruleMatchField}
                onChange={(e) => setRuleMatchField(e.target.value as SenderRule['match_field'])}
                className="mf-input px-2.5 py-1.5 text-xs"
              >
                <option value="sender_domain">Sender domain</option>
                <option value="sender_email">Sender email</option>
                <option value="subject">Subject</option>
              </select>
              <input
                type="number"
                min={1}
                max={1000}
                aria-label="Priority"
                value={rulePriority}
                onChange={(e) => setRulePriority(Number(e.target.value))}
                className="mf-input mf-mono px-2.5 py-1.5 text-xs"
              />
              <input
                type="text"
                required
                value={rulePattern}
                onChange={(e) => setRulePattern(e.target.value)}
                placeholder="spammer.example"
                className="mf-input col-span-2 px-2.5 py-1.5 text-xs mf-mono"
              />
              <select
                aria-label="Action"
                value={ruleAction}
                onChange={(e) => setRuleAction(e.target.value as SenderRule['action'])}
                className="mf-input px-2.5 py-1.5 text-xs"
              >
                <option value="spam">Move to Spam</option>
                <option value="archive">Archive</option>
                <option value="notify">Notify</option>
                <option value="webhook">Webhook</option>
                <option value="allow">Allow</option>
                <option value="block">Block</option>
              </select>
              <button type="submit" className="mf-btn-primary px-3 py-1.5 rounded-lg text-xs font-medium">Add rule</button>
            </form>

            <ul className="divide-y divide-[var(--mf-border)] max-h-52 overflow-y-auto">
              {rulesLoading ? (
                <li className="py-4 text-xs text-center text-[var(--mf-text-muted)]">{t('loading')}</li>
              ) : (rulesAlias.rules ?? []).length === 0 ? (
                <li className="py-4 text-xs text-center text-[var(--mf-text-muted)]">No sender rules configured.</li>
              ) : (
                (rulesAlias.rules ?? []).map((r) => (
                  <li key={r.id} className="py-2 flex items-center justify-between text-xs gap-2">
                    <span className="truncate">
                      <StatusBadge label={`#${r.priority}`} tone="neutral" mono />{' '}
                      <span className="mf-mono">{r.match_field}: {r.match_pattern}</span> → {r.action}
                    </span>
                    <button type="button" onClick={() => handleDeleteRule(r)} aria-label={t('delete')} className="text-red-500 hover:opacity-80">
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </li>
                ))
              )}
            </ul>
          </div>
        </div>
      )}
    </div>
  )
}
