import { useState, type ReactNode } from 'react'
import {
  Activity,
  AtSign,
  BarChart3,
  BookOpen,
  Clock,
  Inbox,
  KeyRound,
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

  const handleNav = (id: PageId) => {
    onNavigate(id)
    setDrawerOpen(false)
  }

  const sidebarContent = (
    <div className="flex flex-col h-full">
      <div className="flex items-center justify-between px-4 h-14 border-b border-[var(--mf-border)]">
        <button
          type="button"
          onClick={() => handleNav('overview')}
          className="flex items-center gap-2.5 text-left"
        >
          <span className="h-7 w-7 rounded-lg bg-[var(--mf-accent)] text-white dark:text-[#042f2e] grid place-items-center font-bold text-sm">
            M
          </span>
          <span className="font-semibold tracking-tight">{t('appName')}</span>
        </button>
        <button
          type="button"
          onClick={() => setDrawerOpen(false)}
          className="lg:hidden p-1 rounded hover:bg-[var(--mf-surface-muted)]"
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
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm font-medium transition-colors ${
                  active
                    ? 'bg-[var(--mf-accent-soft)] text-[var(--mf-accent)]'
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
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm font-medium transition-colors ${
                  active
                    ? 'bg-[var(--mf-accent-soft)] text-[var(--mf-accent)]'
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
              className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm font-medium transition-colors ${
                activePage === 'admin'
                  ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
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
        <div className="px-2 py-1.5 mb-1">
          <p className="text-xs font-medium truncate">{user.email}</p>
        </div>
        <button
          type="button"
          onClick={onLogout}
          className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-sm text-[var(--mf-text-muted)] hover:text-red-600 dark:hover:text-red-400 hover:bg-[var(--mf-surface-muted)]"
        >
          <LogOut className="h-4 w-4" />
          <span>{t('signOut')}</span>
        </button>
      </div>
    </div>
  )

  return (
    <div className="min-h-screen flex bg-[var(--mf-bg)] text-[var(--mf-text)]">
      {/* Desktop sidebar */}
      <aside className="hidden lg:block w-60 shrink-0 border-r border-[var(--mf-border)] bg-[var(--mf-surface)]">
        {sidebarContent}
      </aside>

      {/* Mobile drawer */}
      {drawerOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="fixed inset-0 bg-black/50" onClick={() => setDrawerOpen(false)} />
          <aside className="relative z-50 w-64 max-w-[82vw] bg-[var(--mf-surface)] border-r border-[var(--mf-border)] h-full">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main area */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-20 h-14 px-4 border-b border-[var(--mf-border)] bg-[var(--mf-surface)]/90 backdrop-blur flex items-center gap-3">
          <button
            type="button"
            onClick={() => setDrawerOpen(true)}
            className="lg:hidden p-1.5 rounded-lg hover:bg-[var(--mf-surface-muted)]"
            aria-label="Open navigation menu"
          >
            <Menu className="h-5 w-5" />
          </button>

          <div className="relative flex-1 max-w-md">
            <Search className="h-4 w-4 text-[var(--mf-text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="search"
              value={globalSearch}
              onChange={(e) => {
                onGlobalSearchChange(e.target.value)
                if (activePage !== 'inbox') onNavigate('inbox')
              }}
              placeholder={t('searchPlaceholder')}
              aria-label={t('searchPlaceholder')}
              className="mf-input w-full pl-9 pr-3 py-1.5 text-sm"
            />
          </div>

          <div className="ml-auto flex items-center gap-2">
            <span
              className={`hidden sm:inline-flex items-center gap-1.5 text-xs px-2 py-1 rounded-full border ${
                sseStatus === 'connected'
                  ? 'border-emerald-500/30 text-emerald-700 dark:text-emerald-300 bg-emerald-500/10'
                  : 'border-[var(--mf-border)] text-[var(--mf-text-muted)]'
              }`}
              title={sseStatus}
            >
              {sseStatus === 'connected' ? <Wifi className="h-3 w-3" /> : <WifiOff className="h-3 w-3" />}
              {sseStatus === 'connected' ? t('connected') : sseStatus === 'connecting' ? t('connecting') : t('disconnected')}
            </span>

            <button
              type="button"
              onClick={onToggleLocale}
              className="mf-btn-secondary px-2.5 py-1.5 rounded-lg text-xs font-medium"
              aria-label="Toggle language"
            >
              {t('langToggle')}
            </button>

            <button
              type="button"
              onClick={onToggleTheme}
              className="mf-btn-secondary p-1.5 rounded-lg"
              aria-label={theme === 'dark' ? t('themeLight') : t('themeDark')}
            >
              {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </header>

        {demoMode && (
          <div className="px-4 py-2 text-xs bg-amber-500/15 border-b border-amber-500/30 text-amber-800 dark:text-amber-200">
            {t('demoBanner')}
          </div>
        )}

        {offline && !demoMode && (
          <div className="px-4 py-2 text-xs bg-red-500/10 border-b border-red-500/30 text-red-700 dark:text-red-300">
            {t('offlineBanner')}
          </div>
        )}

        <main className="flex-1 p-4 sm:p-6 max-w-6xl w-full mx-auto">{children}</main>
      </div>
    </div>
  )
}
