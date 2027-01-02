import { useCallback, useEffect, useState } from 'react'
import { Layout } from './components/Layout'
import { ToastStack } from './components/Toast'
import { ApiError, isSseKeepalive, mailforgeApi, setUnauthorizedHandler, useMailForgeEvents } from './lib/api'
import { translate, type I18nKey } from './lib/i18n'
import { AdminPage } from './pages/AdminPage'
import { AliasesPage } from './pages/AliasesPage'
import { ApiDocsPage } from './pages/ApiDocsPage'
import { ApiKeysPage } from './pages/ApiKeysPage'
import { AuthPage } from './pages/AuthPage'
import { InboxPage } from './pages/InboxPage'
import { MessageDetailPage } from './pages/MessageDetailPage'
import { OtpCenterPage } from './pages/OtpCenterPage'
import { OverviewPage } from './pages/OverviewPage'
import { SettingsSecurityPage } from './pages/SettingsSecurityPage'
import { TempInboxesPage } from './pages/TempInboxesPage'
import { UsagePage } from './pages/UsagePage'
import { WebhooksPage } from './pages/WebhooksPage'
import type { Locale, PageId, Theme, ToastMessage, UserSessionInfo } from './types'

const STORAGE_THEME_KEY = 'mailforge_theme'
const STORAGE_LOCALE_KEY = 'mailforge_locale'

export function App() {
  const [theme, setTheme] = useState<Theme>(() => {
    const saved = localStorage.getItem(STORAGE_THEME_KEY)
    return saved === 'light' || saved === 'dark' ? saved : 'dark'
  })
  const [locale, setLocale] = useState<Locale>(() => {
    const saved = localStorage.getItem(STORAGE_LOCALE_KEY)
    return saved === 'en' || saved === 'bn' ? saved : 'en'
  })
  const [user, setUser] = useState<UserSessionInfo | null>(null)
  const [booting, setBooting] = useState(true)
  const [offline, setOffline] = useState(false)
  const [activePage, setActivePage] = useState<PageId>('overview')
  const [activeMessageId, setActiveMessageId] = useState<string | null>(null)
  const [globalSearch, setGlobalSearch] = useState('')
  const [refreshTick, setRefreshTick] = useState(0)
  const [toasts, setToasts] = useState<ToastMessage[]>([])

  const demoMode = import.meta.env.VITE_DEMO_MODE === 'true'
  const t = useCallback((key: I18nKey) => translate(locale, key), [locale])

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark')
    localStorage.setItem(STORAGE_THEME_KEY, theme)
  }, [theme])

  useEffect(() => {
    document.documentElement.lang = locale
    localStorage.setItem(STORAGE_LOCALE_KEY, locale)
  }, [locale])

  const pushToast = useCallback(
    (tone: ToastMessage['tone'], title: string, detail?: string) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`
      setToasts((prev) => [...prev.slice(-4), { id, tone, title, detail }])
      setTimeout(() => {
        setToasts((prev) => prev.filter((item) => item.id !== id))
      }, 4500)
    },
    [],
  )

  useEffect(() => {
    let active = true
    mailforgeApi
      .me()
      .then((session) => {
        if (!active) return
        setUser(session)
        setOffline(false)
      })
      .catch((err) => {
        if (!active) return
        if (err instanceof ApiError && err.status === 401) {
          setOffline(false)
        } else {
          setOffline(true)
        }
      })
      .finally(() => {
        if (active) setBooting(false)
      })
    return () => {
      active = false
    }
  }, [])

  // If the session expires mid-use, return to sign-in instead of leaving
  // every page silently empty.
  useEffect(() => {
    if (!user) return
    setUnauthorizedHandler(() => {
      setUser(null)
      pushToast('error', t('sessionExpired'))
    })
    return () => setUnauthorizedHandler(null)
  }, [user, pushToast, t])

  const handleSseEvent = useCallback(
    (eventType: string) => {
      // 'connected'/heartbeat fire on every (re)connect; refetching then
      // made every page reload on each reconnect cycle.
      if (isSseKeepalive(eventType)) return
      setRefreshTick((tick) => tick + 1)
      if (eventType === 'otp.detected') {
        pushToast('info', t('otpDetectedTitle'))
      } else if (eventType === 'quota.warning') {
        pushToast('warning', t('quotaWarning'))
      }
    },
    [pushToast, t],
  )

  const sseStatus = useMailForgeEvents(Boolean(user), handleSseEvent)

  const handleOpenMessage = (id: string) => {
    setActiveMessageId(id)
    setActivePage('message')
  }

  const handleLogout = async () => {
    try {
      await mailforgeApi.logout()
    } catch {
      // Clear local session regardless
    }
    setUser(null)
    setActivePage('overview')
  }

  if (booting) {
    return (
      <div className="min-h-screen grid place-items-center bg-[var(--mf-bg)] text-[var(--mf-text-muted)] text-sm">
        {t('loading')}
      </div>
    )
  }

  if (!user) {
    return (
      <>
        {offline && !demoMode && (
          <div className="px-4 py-2 text-xs text-center bg-red-500/10 border-b border-red-500/30 text-red-700 dark:text-red-300">
            {t('offlineBanner')}
          </div>
        )}
        <AuthPage
          t={t}
          theme={theme}
          onToggleTheme={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
          locale={locale}
          onToggleLocale={() => setLocale((prev) => (prev === 'en' ? 'bn' : 'en'))}
          onAuthenticated={(session) => {
            setUser(session)
            setOffline(false)
          }}
          onToast={pushToast}
        />
        <ToastStack toasts={toasts} onDismiss={(id) => setToasts((p) => p.filter((x) => x.id !== id))} />
      </>
    )
  }

  return (
    <>
      <Layout
        activePage={activePage}
        onNavigate={(page) => setActivePage(page)}
        user={user}
        theme={theme}
        onToggleTheme={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
        locale={locale}
        onToggleLocale={() => setLocale((prev) => (prev === 'en' ? 'bn' : 'en'))}
        t={t}
        sseStatus={sseStatus}
        offline={offline}
        demoMode={demoMode}
        globalSearch={globalSearch}
        onGlobalSearchChange={setGlobalSearch}
        onLogout={handleLogout}
      >
        {activePage === 'overview' && (
          <OverviewPage
            t={t}
            onNavigate={setActivePage}
            onOpenMessage={handleOpenMessage}
            onToast={pushToast}
            refreshTick={refreshTick}
          />
        )}
        {activePage === 'inbox' && (
          <InboxPage
            t={t}
            searchQuery={globalSearch}
            refreshTick={refreshTick}
            onOpenMessage={handleOpenMessage}
            onToast={pushToast}
          />
        )}
        {activePage === 'message' && activeMessageId && (
          <MessageDetailPage
            t={t}
            messageId={activeMessageId}
            theme={theme}
            onBack={() => setActivePage('inbox')}
            onToast={pushToast}
          />
        )}
        {activePage === 'otp' && (
          <OtpCenterPage t={t} refreshTick={refreshTick} onOpenMessage={handleOpenMessage} onToast={pushToast} />
        )}
        {activePage === 'aliases' && (
          <AliasesPage t={t} refreshTick={refreshTick} onToast={pushToast} />
        )}
        {activePage === 'temp' && (
          <TempInboxesPage t={t} refreshTick={refreshTick} onToast={pushToast} />
        )}
        {activePage === 'apikeys' && <ApiKeysPage t={t} onToast={pushToast} />}
        {activePage === 'webhooks' && <WebhooksPage t={t} onToast={pushToast} />}
        {activePage === 'docs' && <ApiDocsPage t={t} />}
        {activePage === 'usage' && <UsagePage t={t} />}
        {activePage === 'settings' && (
          <SettingsSecurityPage
            t={t}
            user={user}
            theme={theme}
            onToggleTheme={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
            locale={locale}
            onToggleLocale={() => setLocale((prev) => (prev === 'en' ? 'bn' : 'en'))}
            onDeleted={() => setUser(null)}
            onToast={pushToast}
          />
        )}
        {activePage === 'admin' && user.is_admin && (
          <AdminPage t={t} onToast={pushToast} />
        )}
      </Layout>
      <ToastStack toasts={toasts} onDismiss={(id) => setToasts((p) => p.filter((x) => x.id !== id))} />
    </>
  )
}
