import { useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  AtSign,
  BarChart3,
  BookOpen,
  Clock,
  Inbox,
  KeyRound,
  Languages,
  LogOut,
  Moon,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Webhook,
} from 'lucide-react'
import type { I18nKey } from '../lib/i18n'
import type { PageId, Theme } from '../types'

interface CommandPaletteProps {
  open: boolean
  onClose: () => void
  onNavigate: (page: PageId) => void
  isAdmin: boolean
  theme: Theme
  onToggleTheme: () => void
  onToggleLocale: () => void
  onLogout: () => void
  t: (key: I18nKey) => string
}

interface CommandItem {
  id: string
  label: string
  group: string
  icon: typeof Inbox
  run: () => void
}

export function CommandPalette({
  open,
  onClose,
  onNavigate,
  isAdmin,
  theme,
  onToggleTheme,
  onToggleLocale,
  onLogout,
  t,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('')
  const [index, setIndex] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)

  const items = useMemo<CommandItem[]>(() => {
    const nav: CommandItem[] = [
      { id: 'overview', label: t('navOverview'), group: 'Navigate', icon: Activity, run: () => onNavigate('overview') },
      { id: 'inbox', label: t('navInbox'), group: 'Navigate', icon: Inbox, run: () => onNavigate('inbox') },
      { id: 'otp', label: t('navOtp'), group: 'Navigate', icon: ShieldCheck, run: () => onNavigate('otp') },
      { id: 'aliases', label: t('navAliases'), group: 'Navigate', icon: AtSign, run: () => onNavigate('aliases') },
      { id: 'temp', label: t('navTemp'), group: 'Navigate', icon: Clock, run: () => onNavigate('temp') },
      { id: 'apikeys', label: t('navApiKeys'), group: 'Developer', icon: KeyRound, run: () => onNavigate('apikeys') },
      { id: 'webhooks', label: t('navWebhooks'), group: 'Developer', icon: Webhook, run: () => onNavigate('webhooks') },
      { id: 'docs', label: t('navDocs'), group: 'Developer', icon: BookOpen, run: () => onNavigate('docs') },
      { id: 'usage', label: t('navUsage'), group: 'System', icon: BarChart3, run: () => onNavigate('usage') },
      { id: 'settings', label: t('navSettings'), group: 'System', icon: Settings, run: () => onNavigate('settings') },
    ]
    if (isAdmin) {
      nav.push({ id: 'admin', label: t('navAdmin'), group: 'System', icon: ShieldAlert, run: () => onNavigate('admin') })
    }
    nav.push(
      {
        id: 'theme',
        label: theme === 'dark' ? t('themeLight') : t('themeDark'),
        group: 'Actions',
        icon: theme === 'dark' ? Sun : Moon,
        run: onToggleTheme,
      },
      { id: 'locale', label: `Switch language (${t('langToggle')})`, group: 'Actions', icon: Languages, run: onToggleLocale },
      { id: 'logout', label: t('signOut'), group: 'Actions', icon: LogOut, run: onLogout },
    )
    return nav
  }, [isAdmin, onLogout, onNavigate, onToggleLocale, onToggleTheme, t, theme])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return items
    return items.filter((i) => i.label.toLowerCase().includes(q) || i.group.toLowerCase().includes(q))
  }, [items, query])

  const previouslyFocused = useRef<Element | null>(null)

  useEffect(() => {
    if (open) {
      previouslyFocused.current = document.activeElement
      setQuery('')
      setIndex(0)
      setTimeout(() => inputRef.current?.focus(), 0)
    } else if (previouslyFocused.current instanceof HTMLElement) {
      previouslyFocused.current.focus()
      previouslyFocused.current = null
    }
  }, [open])

  useEffect(() => {
    if (!open) return
    document
      .getElementById(`mf-command-${index}`)
      ?.scrollIntoView({ block: 'nearest' })
  }, [index, open])

  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        onClose()
      } else if (e.key === 'ArrowDown') {
        e.preventDefault()
        setIndex((i) => (filtered.length ? (i + 1) % filtered.length : 0))
      } else if (e.key === 'ArrowUp') {
        e.preventDefault()
        setIndex((i) => (filtered.length ? (i - 1 + filtered.length) % filtered.length : 0))
      } else if (e.key === 'Tab') {
        // Keep focus inside the modal palette.
        e.preventDefault()
        inputRef.current?.focus()
      } else if (e.key === 'Enter' && filtered[index]) {
        e.preventDefault()
        filtered[index].run()
        onClose()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [filtered, index, onClose, open])

  if (!open) return null

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-[14vh] px-4 bg-black/55 backdrop-blur-[2px]"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div
        className="w-full max-w-lg mf-card overflow-hidden shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 px-4 py-3 border-b border-[var(--mf-border)]">
          <Search className="h-4 w-4 text-[var(--mf-accent)] shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              setIndex(0)
            }}
            placeholder="Jump to a desk, switch theme, or run an action…"
            aria-label="Command palette search"
            role="combobox"
            aria-expanded="true"
            aria-controls="mf-command-list"
            aria-activedescendant={filtered[index] ? `mf-command-${index}` : undefined}
            className="flex-1 bg-transparent text-sm outline-none placeholder:text-[var(--mf-text-muted)]"
          />
          <kbd className="mf-mono text-[10px] px-1.5 py-0.5 border border-[var(--mf-border)] rounded text-[var(--mf-text-muted)]">
            ESC
          </kbd>
        </div>
        <ul id="mf-command-list" role="listbox" aria-label="Commands" className="max-h-72 overflow-y-auto p-1.5">
          {filtered.length === 0 ? (
            <li className="px-3 py-6 text-center text-xs text-[var(--mf-text-muted)]">No matching command.</li>
          ) : (
            filtered.map((item, i) => {
              const Icon = item.icon
              const active = i === index
              return (
                <li key={item.id} role="presentation">
                  <button
                    id={`mf-command-${i}`}
                    role="option"
                    aria-selected={active}
                    tabIndex={-1}
                    type="button"
                    onMouseEnter={() => setIndex(i)}
                    onClick={() => {
                      item.run()
                      onClose()
                    }}
                    className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded text-sm text-left transition-colors ${
                      active
                        ? 'bg-[var(--mf-accent-soft)] text-[var(--mf-accent)]'
                        : 'text-[var(--mf-text)] hover:bg-[var(--mf-surface-muted)]'
                    }`}
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon className="h-4 w-4 shrink-0" />
                      <span className="font-medium">{item.label}</span>
                    </span>
                    <span className="mf-mono text-[10px] uppercase tracking-wider text-[var(--mf-text-muted)]">
                      {item.group}
                    </span>
                  </button>
                </li>
              )
            })
          )}
        </ul>
      </div>
    </div>
  )
}
