import type { Page } from '../types'
import { APP_VERSION } from '../lib/version'
import Icon from './Icon'

interface SidebarProps {
  currentPage: Page
  setCurrentPage: (page: Page) => void
  isOpen: boolean
  isConnected: boolean
  backendAvailable: boolean
}

const menuItems: { id: Page; icon: string; label: string }[] = [
  { id: 'dashboard', icon: 'fa-gauge-high', label: 'Главная' },
  { id: 'settings', icon: 'fa-gear', label: 'Настройки' },
  { id: 'logs', icon: 'fa-terminal', label: 'Логи' },
  { id: 'install', icon: 'fa-download', label: 'Установка' },
  { id: 'updates', icon: 'fa-rotate', label: 'Обновления' },
  { id: 'about', icon: 'fa-circle-info', label: 'О программе' },
]

export default function Sidebar({
  currentPage,
  setCurrentPage,
  isOpen,
  isConnected,
  backendAvailable,
}: SidebarProps) {
  return (
    <aside
      className={`app-sidebar fixed left-0 top-0 h-full panel backdrop-blur-xl border-r border-line z-50 transition-all duration-300 ${
        isOpen ? 'w-64' : 'w-16'
      }`}
    >
      <div className="h-14 flex items-center px-3 border-b border-line">
        <div className="flex items-center gap-3 min-w-0 flex-1">
          <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-blue-500 to-violet-600 flex items-center justify-center flex-shrink-0 shadow-lg shadow-blue-500/20">
            <Icon name="fa-shield-halved" className="text-white text-sm" />
          </div>
          {isOpen && (
            <div className="app-sidebar__brand-text overflow-hidden">
              <h2 className="font-bold text-sm text-content whitespace-nowrap">ANWSC(VPN)</h2>
              <p className="text-[10px] text-muted whitespace-nowrap">VPN-клиент</p>
            </div>
          )}
        </div>
      </div>

      <nav className="mt-4 px-2" aria-label="Основная навигация">
        {menuItems.map((item) => {
          const active = currentPage === item.id
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setCurrentPage(item.id)}
              aria-current={active ? 'page' : undefined}
              title={item.label}
              aria-label={item.label}
              className={`relative w-full flex items-center gap-3 px-3 py-2.5 rounded-lg mb-1 transition-all duration-200 ${
                active
                  ? 'bg-blue-500/15 text-blue-300 border border-blue-500/25'
                  : 'text-muted border border-transparent hover:text-content hover:bg-white/5'
              }`}
            >
              {active && (
                <span className="absolute left-0 top-1/2 -translate-y-1/2 h-5 w-0.5 rounded-full bg-blue-400" />
              )}
              <Icon name={item.icon} className="text-base w-5 flex-shrink-0" />
              {isOpen && <span className="app-sidebar__item-label text-sm font-medium whitespace-nowrap">{item.label}</span>}
            </button>
          )
        })}
      </nav>

      {isOpen && (
        <div className="app-sidebar__details absolute bottom-4 left-0 right-0 px-3 space-y-2">
          <div className="rounded-xl p-3 border border-line subtle-panel">
            <div className="flex items-center gap-2 mb-1.5">
              <span
                className={`h-2 w-2 rounded-full ${
                  isConnected ? 'bg-emerald-400 animate-pulse' : 'bg-gray-500'
                }`}
              />
              <span className="text-xs text-content">
                {isConnected ? 'VPN-клиент запущен' : 'VPN-клиент остановлен'}
              </span>
            </div>
            <p className="text-[10px] text-muted">
              {backendAvailable ? 'Нативный бэкенд' : 'Нативный бэкенд недоступен'}
            </p>
          </div>
          <div className="rounded-xl p-3 border border-line subtle-panel">
            <div className="flex items-center gap-2 mb-1.5">
              <Icon name="fa-server" className="text-xs text-blue-400" />
              <span className="text-xs text-muted">Версия</span>
            </div>
            <p className="text-xs text-content">ANWSC(VPN) v{APP_VERSION}</p>
            <p className="text-[10px] text-muted mt-1">Профили хранятся локально</p>
          </div>
        </div>
      )}
    </aside>
  )
}
