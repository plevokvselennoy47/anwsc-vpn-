import { useCallback, useEffect, useState } from 'react'
import Sidebar from './components/Sidebar'
import Dashboard from './components/Dashboard'
import Settings from './components/Settings'
import Logs from './components/Logs'
import Install from './components/Install'
import Updates from './components/Updates'
import About from './components/About'
import Icon from './components/Icon'
import { useVpn } from './hooks/useVpn'
import {
  DEFAULT_SETTINGS,
  applyTheme,
  fromBackendConfig,
  loadSettings,
  persistSettings,
  toBackendConfig,
} from './lib/settings'
import { invoke } from './lib/tauri'
import type { AppSettings, Page } from './types'

const PAGE_TITLES: Record<Page, string> = {
  dashboard: 'Панель управления',
  settings: 'Настройки',
  logs: 'Логи',
  install: 'Установка',
  updates: 'Обновления',
  about: 'О программе',
}

function App() {
  const [currentPage, setCurrentPage] = useState<Page>('dashboard')
  const [sidebarOpen, setSidebarOpen] = useState(true)
  const [settings, setSettings] = useState<AppSettings>(loadSettings)
  const [saveState, setSaveState] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle')
  const [notice, setNotice] = useState<string | null>(null)
  const vpn = useVpn(settings.vpnProtocol)

  useEffect(() => {
    applyTheme(settings.darkTheme)
    persistSettings(settings)
  }, [settings])

  useEffect(() => {
    if (!vpn.backendAvailable) return
    let cancelled = false
    invoke<Record<string, unknown>>('get_config')
      .then((raw) => {
        if (raw && !cancelled) setSettings(fromBackendConfig(raw))
      })
      .catch(() => {
        // Если бэкенд ещё не готов — остаёмся на локальных настройках.
      })
    return () => {
      cancelled = true
    }
  }, [vpn.backendAvailable])

  useEffect(() => {
    if (!notice) return
    const timer = window.setTimeout(() => setNotice(null), 4000)
    return () => window.clearTimeout(timer)
  }, [notice])

  const handleSave = useCallback(async (nextSettings: AppSettings = settings) => {
    if (!vpn.backendAvailable) {
      setNotice('Настройки сохранены в этом браузере')
      return
    }
    setSaveState('saving')
    try {
      await invoke('update_config', { newConfig: toBackendConfig(nextSettings) })
      setSaveState('saved')
      setNotice('Настройки сохранены')
    } catch (error) {
      setSaveState('error')
      setNotice(error instanceof Error ? error.message : 'Не удалось сохранить настройки')
    }
  }, [settings, vpn.backendAvailable])

  const handleReset = useCallback(() => {
    setSettings({ ...DEFAULT_SETTINGS })
    setSaveState('idle')
    setNotice('Настройки сброшены. Нажмите «Сохранить», чтобы применить на бэкенде')
  }, [])

  const renderPage = () => {
    switch (currentPage) {
      case 'settings':
        return (
          <Settings
            settings={settings}
            onChange={setSettings}
            onSave={handleSave}
            onReset={handleReset}
            saveState={saveState}
            vpnProtocols={vpn.protocols}
            vpnError={vpn.vpnError}
            dnsProtection={vpn.dnsProtection}
            profileMeta={vpn.profileMeta}
            importVpnProfile={vpn.importVpnProfile}
            removeVpnProfile={vpn.removeVpnProfile}
            detectVpnConfig={vpn.detectVpnConfig}
            fetchVpnConfig={vpn.fetchVpnConfig}
            subscriptions={vpn.subscriptions}
            addVpnSubscription={vpn.addVpnSubscription}
            refreshVpnSubscription={vpn.refreshVpnSubscription}
            removeVpnSubscription={vpn.removeVpnSubscription}
            removeVpnSubscriptionNode={vpn.removeVpnSubscriptionNode}
            selectVpnSubscriptionNode={vpn.selectVpnSubscriptionNode}
            refreshVpnProtocols={vpn.refreshVpnProtocols}
          />
        )
      case 'logs':
        return (
          <Logs
            logs={vpn.logs}
            isConnected={vpn.isConnected}
            backendAvailable={vpn.backendAvailable}
            onClear={vpn.clearLogs}
          />
        )
      case 'install':
        return <Install />
      case 'updates':
        return (
          <Updates
            settings={settings}
            onChange={setSettings}
            onSave={handleSave}
            saveState={saveState}
          />
        )
      case 'about':
        return <About />
      case 'dashboard':
      default:
        return (
          <Dashboard
            isConnected={vpn.isConnected}
            pending={vpn.pending}
            backendAvailable={vpn.backendAvailable}
            metrics={vpn.metrics}
            history={vpn.history}
            networkInfo={vpn.networkInfo}
            testResult={vpn.testResult}
            testPending={vpn.testPending}
            vpnProtocol={vpn.vpnProtocol}
            protocolReady={vpn.protocolReady}
            tunnelInterface={vpn.tunnelInterface}
            vpnError={vpn.vpnError}
            profileMeta={vpn.profileMeta}
            onToggleConnection={() => void (vpn.isConnected ? vpn.disconnect() : vpn.connect())}
            onTestConnection={() => void vpn.testConnection()}
          />
        )
    }
  }

  return (
    <div className="flex h-screen app-shell overflow-hidden">
      <Sidebar
        currentPage={currentPage}
        setCurrentPage={setCurrentPage}
        isOpen={sidebarOpen}
        isConnected={vpn.isConnected}
        backendAvailable={vpn.backendAvailable}
      />
      <main className={`app-main flex-1 flex flex-col transition-all duration-300 ${sidebarOpen ? 'ml-64' : 'ml-16'}`}>
        <header className="h-14 panel border-b border-line flex items-center px-6 justify-between">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setSidebarOpen((open) => !open)}
              aria-label={sidebarOpen ? 'Свернуть меню' : 'Развернуть меню'}
              className="text-muted hover:text-content transition-colors"
            >
              <Icon name="fa-bars" className="text-lg" />
            </button>
            <h1 className="text-lg font-semibold text-content">{PAGE_TITLES[currentPage]}</h1>
          </div>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setSettings((previous) => ({ ...previous, darkTheme: !previous.darkTheme }))}
              aria-label={settings.darkTheme ? 'Включить светлую тему' : 'Включить тёмную тему'}
              className="text-muted hover:text-content transition-colors p-1.5 rounded-lg hover:bg-white/5"
            >
              <Icon name={settings.darkTheme ? 'fa-sun' : 'fa-moon'} />
            </button>
            <div
              className={`app-connection-status flex items-center gap-2 px-3 py-1.5 rounded-full text-sm border ${
                vpn.isConnected
                  ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
                  : 'bg-red-500/10 text-red-400 border-red-500/20'
              }`}
              role="status"
              aria-live="polite"
              aria-label={vpn.isConnected ? 'VPN-клиент запущен' : 'VPN отключено'}
            >
              <span
                className={`w-2 h-2 rounded-full ${
                  vpn.isConnected ? 'bg-emerald-400 animate-pulse' : 'bg-red-400'
                }`}
              />
              <span className="app-connection-status__label">
                {vpn.isConnected ? 'Клиент запущен' : 'Отключено'}
              </span>
            </div>
          </div>
        </header>

        {(vpn.error || notice) && (
          <div
            className={`px-6 py-2 text-sm flex items-center justify-between ${
              vpn.error ? 'bg-red-500/15 text-red-300' : 'bg-blue-500/15 text-blue-300'
            }`}
            role="alert"
          >
            <span>{vpn.error ?? notice}</span>
            <button
              type="button"
              onClick={() => {
                setNotice(null)
                vpn.clearError()
              }}
              className="ml-4 underline"
            >
              Закрыть
            </button>
          </div>
        )}

        <div className="app-main-content flex-1 overflow-auto p-6">{renderPage()}</div>
      </main>
    </div>
  )
}

export default App
