import { useEffect, useState, type ReactNode } from 'react'
import {
  Activity,
  AtSign,
  BarChart3,
  BookOpen,
  Clock,
  Command,
  Inbox,
  KeyRound,
  Lock,
  LogOut,
  Menu,
  Moon,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Webhook,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react'
import type { I18nKey } from '../lib/i18n'
import type { SseStatus } from '../lib/api'
import type { Locale, PageId, Theme, UserSessionInfo } from '../types'
import { CommandPalette } from './CommandPalette'

interface LayoutProps {
  activePage: PageId
  onNavigate: (page: PageId) => void
  user: UserSessionInfo
  theme: Theme
  onToggleTheme: () => void
  locale: Locale
  onToggleLocale: () => void
  t: (key: I18nKey) => string
  sseStatus: SseStatus
  offline: boolean
  demoMode: boolean
  globalSearch: string
  onGlobalSearchChange: (val: string) => void
  onLogout: () => void
  children: ReactNode
}

const primaryNav: Array<{ id: PageId; label: I18nKey; icon: typeof Inbox }> = [
  { id: 'overview', label: 'navOverview', icon: Activity },
  { id: 'inbox', label: 'navInbox', icon: Inbox },
  { id: 'otp', label: 'navOtp', icon: ShieldCheck },
  { id: 'aliases', label: 'navAliases', icon: AtSign },
  { id: 'temp', label: 'navTemp', icon: Clock },
]

const devNav: Array<{ id: PageId; label: I18nKey; icon: typeof Inbox }> = [
  { id: 'apikeys', label: 'navApiKeys', icon: KeyRound },
  { id: 'webhooks', label: 'navWebhooks', icon: Webhook },
  { id: 'docs', label: 'navDocs', icon: BookOpen },
  { id: 'usage', label: 'navUsage', icon: BarChart3 },
  { id: 'settings', label: 'navSettings', icon: Settings },
]

const pageLabels: Record<PageId, string> = {
  overview: 'OBSERVATORY',
  inbox: 'SIGNAL INBOX',
  message: 'DISPATCH VIEW',
  otp: 'OTP VAULT',
  aliases: 'ALIAS DOSSIER',
  temp: 'TEMP DROPS',
  apikeys: 'API KEYS',
  webhooks: 'WEBHOOK RELAY',
  docs: 'DEV REFERENCE',
  usage: 'QUOTA LEDGER',
  settings: 'SECURITY DESK',
  admin: 'CONTROL TOWER',
}

export function Layout({
  activePage,
  onNavigate,
  user,
  theme,
  onToggleTheme,
  onToggleLocale,
  t,
  sseStatus,
  offline,
  demoMode,
  globalSearch,
  onGlobalSearchChange,
  onLogout,
  children,
}: LayoutProps) {
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [paletteOpen, setPaletteOpen] = useState(false)

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setDrawerOpen(false)
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setPaletteOpen((v) => !v)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const handleNav = (id: PageId) => {
    onNavigate(id)
    setDrawerOpen(false)
  }

  const userInitial = (user.email || 'M').slice(0, 1).toUpperCase()

  const drawerContent = (
    <div className="flex flex-col h-full bg-[var(--mf-surface)]">
      <div className="flex items-center justify-between px-4 h-14 border-b border-[var(--mf-border)]">
        <button type="button" onClick={() => handleNav('overview')} className="flex items-center gap-2.5 text-left">
          <span className="h-7 w-7 rounded-md bg-[var(--mf-accent)] text-white dark:text-[#042423] grid place-items-center font-bold text-xs mf-mono">
            MF
          </span>
          <span className="font-semibold tracking-tight">{t('appName')}</span>
        </button>
        <button
          type="button"
          onClick={() => setDrawerOpen(false)}
          className="p-1 rounded hover:bg-[var(--mf-surface-muted)]"
          aria-label="Close navigation menu"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto p-3 space-y-5" aria-label="Primary navigation">
        <div className="space-y-1">
          {primaryNav.map((item) => {
            const Icon = item.icon
            const active = activePage === item.id || (item.id === 'inbox' && activePage === 'message')
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNav(item.id)}
                aria-current={active ? 'page' : undefined}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded text-sm font-medium transition-colors ${
                  active
                    ? 'bg-[var(--mf-accent-soft)] text-[var(--mf-accent)] border-l-2 border-[var(--mf-accent)]'
                    : 'text-[var(--mf-text-muted)] hover:text-[var(--mf-text)] hover:bg-[var(--mf-surface-muted)]'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{t(item.label)}</span>
              </button>
            )
          })}
        </div>

        <div className="pt-3 border-t border-[var(--mf-border)] space-y-1">
          {devNav.map((item) => {
            const Icon = item.icon
            const active = activePage === item.id
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNav(item.id)}
                aria-current={active ? 'page' : undefined}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded text-sm font-medium transition-colors ${
                  active
                    ? 'bg-[var(--mf-accent-soft)] text-[var(--mf-accent)] border-l-2 border-[var(--mf-accent)]'
                    : 'text-[var(--mf-text-muted)] hover:text-[var(--mf-text)] hover:bg-[var(--mf-surface-muted)]'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{t(item.label)}</span>
              </button>
            )
          })}
          {user.is_admin && (
            <button
              type="button"
              onClick={() => handleNav('admin')}
              className={`w-full flex items-center gap-2.5 px-3 py-2 rounded text-sm font-medium transition-colors ${
                activePage === 'admin'
                  ? 'bg-[var(--mf-stamp-soft)] text-[var(--mf-stamp)] border-l-2 border-[var(--mf-stamp)]'
                  : 'text-[var(--mf-text-muted)] hover:text-[var(--mf-text)] hover:bg-[var(--mf-surface-muted)]'
              }`}
            >
              <ShieldAlert className="h-4 w-4 shrink-0" />
              <span>{t('navAdmin')}</span>
            </button>
          )}
        </div>
      </nav>

      <div className="p-3 border-t border-[var(--mf-border)]">
        <p className="px-2 py-1 text-xs mf-mono text-[var(--mf-text-muted)] truncate">{user.email}</p>
        <button
          type="button"
          onClick={onLogout}
          className="w-full flex items-center gap-2 px-3 py-2 rounded text-sm text-[var(--mf-text-muted)] hover:text-red-600 dark:hover:text-red-400 hover:bg-[var(--mf-surface-muted)]"
        >
          <LogOut className="h-4 w-4" />
          <span>{t('signOut')}</span>
        </button>
      </div>
    </div>
  )

  return (
    <div className="min-h-screen flex mf-canvas text-[var(--mf-text)]">
      <a
        href="#mf-main"
        className="sr-only focus:not-sr-only focus:absolute focus:z-[60] focus:px-3 focus:py-2 focus:bg-[var(--mf-surface)] focus:text-[var(--mf-accent)] text-xs font-medium"
      >
        Skip to content
      </a>
      {/* Signature ultra-slim 64px desktop Instrument Rail */}
      <aside
        className="hidden lg:flex flex-col items-center w-16 shrink-0 border-r border-[var(--mf-border)] bg-[var(--mf-surface)] py-3 gap-2 sticky top-0 h-screen"
        aria-label="Primary navigation"
      >
        <button
          type="button"
          onClick={() => handleNav('overview')}
          title={t('appName')}
          aria-label={t('appName')}
          className="h-9 w-9 rounded-md bg-[var(--mf-accent)] text-white dark:text-[#042423] grid place-items-center font-bold text-xs mf-mono mb-2 hover:opacity-90 transition-opacity"
        >
          MF
        </button>

        <div className="flex flex-col items-center gap-1 flex-1 w-full px-2">
          {primaryNav.map((item) => {
            const Icon = item.icon
            const active = activePage === item.id || (item.id === 'inbox' && activePage === 'message')
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNav(item.id)}
                aria-current={active ? 'page' : undefined}
                title={t(item.label)}
                aria-label={t(item.label)}
                className={`relative w-full h-10 rounded-md grid place-items-center transition-colors ${
                  active
                    ? 'bg-[var(--mf-accent-soft)] text-[var(--mf-accent)]'
                    : 'text-[var(--mf-text-muted)] hover:text-[var(--mf-text)] hover:bg-[var(--mf-surface-muted)]'
                }`}
              >
                {active && (
                  <span className="absolute -left-2 top-2 bottom-2 w-0.5 rounded-r bg-[var(--mf-accent)]" />
                )}
                <Icon className="h-[18px] w-[18px]" />
              </button>
            )
          })}

          <div className="w-6 h-px bg-[var(--mf-border)] my-2" />

          {devNav.map((item) => {
            const Icon = item.icon
            const active = activePage === item.id
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNav(item.id)}
                aria-current={active ? 'page' : undefined}
                title={t(item.label)}
                aria-label={t(item.label)}
                className={`relative w-full h-9 rounded-md grid place-items-center transition-colors ${
                  active
                    ? 'bg-[var(--mf-accent-soft)] text-[var(--mf-accent)]'
                    : 'text-[var(--mf-text-muted)] hover:text-[var(--mf-text)] hover:bg-[var(--mf-surface-muted)]'
                }`}
              >
                {active && (
                  <span className="absolute -left-2 top-1.5 bottom-1.5 w-0.5 rounded-r bg-[var(--mf-accent)]" />
                )}
                <Icon className="h-[17px] w-[17px]" />
              </button>
            )
          })}

          {user.is_admin && (
            <button
              type="button"
              onClick={() => handleNav('admin')}
              title={t('navAdmin')}
              aria-label={t('navAdmin')}
              className={`relative w-full h-9 rounded-md grid place-items-center transition-colors mt-1 ${
                activePage === 'admin'
                  ? 'bg-[var(--mf-stamp-soft)] text-[var(--mf-stamp)]'
                  : 'text-[var(--mf-text-muted)] hover:text-[var(--mf-stamp)] hover:bg-[var(--mf-surface-muted)]'
              }`}
            >
              <ShieldAlert className="h-[17px] w-[17px]" />
            </button>
          )}
        </div>

        <div className="flex flex-col items-center gap-2 pt-2 border-t border-[var(--mf-border)] w-full px-2">
          <div
            title={user.email}
            className="h-8 w-8 rounded-md border border-[var(--mf-border-strong)] bg-[var(--mf-surface-muted)] grid place-items-center text-xs font-semibold mf-mono"
          >
            {userInitial}
          </div>
          <button
            type="button"
            onClick={onLogout}
            title={t('signOut')}
            aria-label={t('signOut')}
            className="w-full h-8 rounded-md grid place-items-center text-[var(--mf-text-muted)] hover:text-red-600 dark:hover:text-red-400 hover:bg-[var(--mf-surface-muted)]"
          >
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </aside>

      {/* Mobile drawer */}
      {drawerOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="fixed inset-0 bg-black/55" onClick={() => setDrawerOpen(false)} />
          <aside className="relative z-50 w-64 max-w-[82vw] border-r border-[var(--mf-border)] h-full">
            {drawerContent}
          </aside>
        </div>
      )}

      {/* Main observatory column */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-20 h-14 px-4 sm:px-6 border-b border-[var(--mf-border)] bg-[var(--mf-surface)]/92 backdrop-blur flex items-center gap-3">
          <button
            type="button"
            onClick={() => setDrawerOpen(true)}
            className="lg:hidden p-1.5 rounded hover:bg-[var(--mf-surface-muted)]"
            aria-label="Open navigation menu"
          >
            <Menu className="h-5 w-5" />
          </button>

          {/* Editorial breadcrumb */}
          <div className="hidden md:flex items-center gap-2 text-xs mf-mono tracking-wider shrink-0">
            <span className="font-semibold text-[var(--mf-text)]">{t('appName').toUpperCase()}</span>
            <span className="text-[var(--mf-border-strong)]">/</span>
            <span className="text-[var(--mf-accent)] font-medium">{pageLabels[activePage]}</span>
          </div>

          {/* Search & Cmd+K deck */}
          <div className="flex-1 flex items-center justify-center max-w-lg mx-auto gap-2">
            <div className="relative flex-1">
              <Search className="h-3.5 w-3.5 text-[var(--mf-text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={globalSearch}
                onChange={(e) => {
                  onGlobalSearchChange(e.target.value)
                  if (activePage !== 'inbox') onNavigate('inbox')
                }}
                placeholder={t('searchPlaceholder')}
                aria-label={t('searchPlaceholder')}
                className="mf-input w-full pl-8 pr-3 py-1.5 text-xs"
              />
            </div>
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="hidden sm:inline-flex items-center gap-1 mf-btn-secondary px-2 py-1.5 rounded text-[11px] mf-mono shrink-0"
              aria-label="Open command palette"
              title="Command palette (Ctrl+K)"
            >
              <Command className="h-3 w-3" />
              <span>K</span>
            </button>
          </div>

          {/* Right telemetry controls */}
          <div className="flex items-center gap-2 shrink-0">
            <span
              className={`hidden sm:inline-flex items-center gap-1.5 text-[11px] mf-mono uppercase px-2.5 py-1 rounded border ${
                sseStatus === 'connected'
                  ? 'border-emerald-600/35 text-emerald-800 dark:text-emerald-300 bg-emerald-500/10'
                  : 'border-[var(--mf-border)] text-[var(--mf-text-muted)] bg-[var(--mf-surface-muted)]'
              }`}
              title={sseStatus}
            >
              {sseStatus === 'connected' ? (
                <>
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 mf-pulse" />
                  <Wifi className="h-3 w-3" />
                </>
              ) : (
                <WifiOff className="h-3 w-3" />
              )}
              {sseStatus === 'connected' ? t('connected') : sseStatus === 'connecting' ? t('connecting') : t('disconnected')}
            </span>

            <button
              type="button"
              onClick={onToggleLocale}
              className="mf-btn-secondary px-2.5 py-1.5 rounded text-[11px] font-semibold"
              aria-label="Toggle language"
            >
              {t('langToggle')}
            </button>

            <button
              type="button"
              onClick={onToggleTheme}
              className="mf-btn-secondary p-1.5 rounded"
              aria-label={theme === 'dark' ? t('themeLight') : t('themeDark')}
            >
              {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            </button>
          </div>
        </header>

        {demoMode && (
          <div className="px-6 py-2 text-xs bg-amber-500/15 border-b border-amber-500/30 text-amber-800 dark:text-amber-200 mf-mono">
            {t('demoBanner')}
          </div>
        )}

        {offline && !demoMode && (
          <div className="px-6 py-2 text-xs bg-red-500/10 border-b border-red-500/30 text-red-700 dark:text-red-300 mf-mono">
            {t('offlineBanner')}
          </div>
        )}

        <main id="mf-main" className="flex-1 p-4 sm:p-6 lg:p-8 max-w-6xl w-full mx-auto">{children}</main>

        <footer className="hidden sm:flex items-center justify-between px-6 py-2.5 border-t border-[var(--mf-border)] bg-[var(--mf-surface)]/70 text-[10px] mf-mono uppercase tracking-wider text-[var(--mf-text-muted)]">
          <span className="inline-flex items-center gap-1.5">
            <Lock className="h-3 w-3 text-[var(--mf-accent)]" />
            AES-256-GCM at rest · Remote images blocked · Receive-only v1
          </span>
          <span>Ctrl+K Command Deck</span>
        </footer>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onNavigate={handleNav}
        isAdmin={Boolean(user.is_admin)}
        theme={theme}
        onToggleTheme={onToggleTheme}
        onToggleLocale={onToggleLocale}
        onLogout={onLogout}
        t={t}
      />
    </div>
  )
}
