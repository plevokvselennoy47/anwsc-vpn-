import { useCallback, useEffect, useState } from 'react'
import Icon from './Icon'
import { invoke, isTauri } from '../lib/tauri'
import { APP_VERSION } from '../lib/version'
import type { BackendStatus } from '../types'

interface PlatformInfo {
  os: string
  arch: string
  vpn_support: string
  needs_admin: boolean
  demo_mode: boolean
  note: string
}

const FEATURES = [
  { icon: 'fa-lock', title: 'Системный VPN-туннель', desc: 'Подключение через установленные WireGuard, AmneziaWG или OpenVPN-клиенты в Linux', color: 'text-green-400' },
  { icon: 'fa-route', title: 'sing-box TUN', desc: 'Linux: VLESS Reality, Trojan, Shadowsocks и Hysteria2; CIDR split tunnel и HTTPS DNS через proxy', color: 'text-cyan-400' },
  { icon: 'fa-file-import', title: 'Импорт профилей', desc: 'Добавление конфигураций из файла, текста, HTTPS-ссылки или QR-кода', color: 'text-blue-400' },
  { icon: 'fa-key', title: 'Локальные секреты', desc: 'VPN-профили хранятся отдельно от настроек приложения с ограниченными правами доступа', color: 'text-purple-400' },
  { icon: 'fa-chart-line', title: 'Реальные счётчики', desc: 'Скорость и объём данных считываются с активного системного интерфейса', color: 'text-cyan-400' },
]

const HOW_IT_WORKS = [
  {
    title: 'Импорт профиля',
    desc: 'Профиль проверяется и сохраняется в локальном хранилище приложения.',
  },
  {
    title: 'Авторизация системы',
    desc: 'Linux запрашивает права через Polkit для запуска выбранного VPN-клиента.',
  },
  {
    title: 'Поднятие туннеля',
    desc: 'WireGuard/AmneziaWG-интерфейс проверяется после запуска; для OpenVPN ожидается сообщение о готовности.',
  },
  {
    title: 'Контроль и отключение',
    desc: 'Состояние клиента и трафик интерфейса опрашиваются приложением; при выходе выполняется отключение.',
  },
]

const TECHNOLOGIES = ['Rust', 'Tauri', 'WireGuard tools', 'AmneziaWG tools', 'OpenVPN', 'Polkit']

const CREDITS = [{ name: 'ANWSC™', desc: 'Разработка и поддержка' }]

export default function About() {
  const [platformInfo, setPlatformInfo] = useState<PlatformInfo | null>(null)
  const [backend, setBackend] = useState<BackendStatus | null>(null)
  const [backendBusy, setBackendBusy] = useState(false)

  useEffect(() => {
    if (!isTauri()) return
    let cancelled = false
    invoke<PlatformInfo>('get_platform_info')
      .then((info) => {
        if (!cancelled) setPlatformInfo(info)
      })
      .catch(() => {
        // Бэкенд может быть недоступен в браузерном режиме.
      })
    return () => {
      cancelled = true
    }
  }, [])

  const refreshBackend = useCallback(async () => {
    if (!isTauri()) return
    try {
      const status = await invoke<BackendStatus>('get_backend_status')
      if (status) setBackend(status)
    } catch {
      // В браузерном режиме контейнерного бэкенда нет.
    }
  }, [])

  useEffect(() => {
    void refreshBackend()
    const timer = window.setInterval(() => void refreshBackend(), 5000)
    return () => window.clearInterval(timer)
  }, [refreshBackend])

  const toggleBackend = async () => {
    if (!backend || backendBusy) return
    setBackendBusy(true)
    try {
      const status = await invoke<BackendStatus>(
        backend.running ? 'stop_backend_command' : 'start_backend',
      )
      if (status) setBackend(status)
    } catch {
      await refreshBackend()
    } finally {
      setBackendBusy(false)
    }
  }

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="panel rounded-2xl border border-line p-8 text-center">
        <div className="w-20 h-20 mx-auto rounded-2xl bg-gradient-to-br from-blue-500 to-purple-600 flex items-center justify-center mb-4 shadow-lg shadow-blue-500/20">
          <Icon name="fa-shield-halved" className="text-3xl text-white" />
        </div>
        <h2 className="text-2xl font-bold text-content">ANWSC(VPN)</h2>
        <p className="text-muted mt-1">Версия {APP_VERSION}</p>
        <p className="text-sm text-muted mt-3 max-w-md mx-auto">
          Настольный клиент для VPN-туннелей Linux через системные WireGuard,
          AmneziaWG, OpenVPN-клиенты или sing-box TUN.
        </p>
      </div>

      <section className="panel rounded-2xl border border-line p-6">
        <h3 className="text-lg font-semibold text-content mb-4">
          <Icon name="fa-desktop" className="mr-2 text-cyan-400" />
          Платформа
        </h3>
        {platformInfo ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-sm">
            <div className="subtle-panel rounded-lg p-3">
              <p className="text-xs text-muted">Операционная система</p>
              <p className="text-content mt-1">
                {platformInfo.os} / {platformInfo.arch}
              </p>
            </div>
            <div className="subtle-panel rounded-lg p-3">
              <p className="text-xs text-muted">VPN-клиенты</p>
              <p className="text-content mt-1">{platformInfo.vpn_support}</p>
            </div>
            <div className="subtle-panel rounded-lg p-3 md:col-span-2">
              <p className="text-xs text-muted">Поддержка VPN</p>
              <p className="text-content mt-1">
                {platformInfo.demo_mode ? 'VPN-туннели не поддерживаются' : 'Платформа поддерживается'}
                {platformInfo.needs_admin ? ' · требуется подтверждение Polkit' : ''}
              </p>
            </div>
            <p className="text-xs text-muted md:col-span-2">{platformInfo.note}</p>
          </div>
        ) : (
          <p className="text-sm text-muted">
            Запустите приложение через Tauri, чтобы увидеть данные о платформе.
          </p>
        )}
      </section>

      <section className="panel rounded-2xl border border-line p-6">
        <h3 className="text-lg font-semibold text-content mb-4">
          <Icon name="fa-server" className="mr-2 text-purple-400" />
          Контейнерный бэкенд
        </h3>
        {backend ? (
          <div className="space-y-3 text-sm">
            <div className="flex items-center justify-between gap-3">
              <span className="text-muted">Состояние</span>
              <span
                className={
                  backend.healthy
                    ? 'text-green-400 font-medium'
                    : backend.running
                      ? 'text-yellow-400 font-medium'
                      : 'text-muted'
                }
              >
                {backend.healthy
                  ? 'Активен'
                  : backend.running
                    ? 'Запущен, проверка здоровья'
                    : 'Остановлен'}
              </span>
            </div>
            <div className="subtle-panel rounded-lg p-3 grid grid-cols-1 md:grid-cols-2 gap-2">
              <p className="text-xs text-muted">
                Среда: <span className="text-content">{backend.runtime}</span>
              </p>
              <p className="text-xs text-muted">
                Адрес: <span className="text-content">{backend.url}</span>
              </p>
              <p className="text-xs text-muted md:col-span-2">{backend.message}</p>
            </div>
            <p className="text-xs text-muted">
              Контейнер поднимается приложением и останавливается при выходе. Без токена
              и активной сессии бэкенд недоступен.
            </p>
            <button
              type="button"
              onClick={() => void toggleBackend()}
              disabled={!backend.enabled || !backend.runtime_available || backendBusy}
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed text-white text-sm font-medium"
            >
              {backendBusy
                ? 'Выполняется…'
                : backend.running
                  ? 'Остановить бэкенд'
                  : 'Запустить бэкенд'}
            </button>
          </div>
        ) : (
          <p className="text-sm text-muted">
            Запустите приложение через Tauri, чтобы управлять контейнерным бэкендом.
          </p>
        )}
      </section>

      <section className="panel rounded-2xl border border-line p-6">
        <h3 className="text-lg font-semibold text-content mb-4">
          <Icon name="fa-star" className="mr-2 text-yellow-400" />
          Возможности
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {FEATURES.map((feature) => (
            <div key={feature.title} className="flex items-start gap-3 subtle-panel rounded-xl p-3">
              <div className="w-10 h-10 rounded-lg bg-gray-700/50 flex items-center justify-center flex-shrink-0">
                <Icon name={feature.icon} className={feature.color} />
              </div>
              <div>
                <p className="text-sm font-medium text-content">{feature.title}</p>
                <p className="text-xs text-muted mt-0.5">{feature.desc}</p>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="panel rounded-2xl border border-line p-6">
        <h3 className="text-lg font-semibold text-content mb-4">
          <Icon name="fa-microchip" className="mr-2 text-blue-400" />
          Как это работает
        </h3>
        <div className="space-y-4">
          {HOW_IT_WORKS.map((step, index) => (
            <div key={step.title} className="flex items-start gap-4">
              <div className="w-8 h-8 rounded-full bg-blue-500/20 flex items-center justify-center flex-shrink-0">
                <span className="text-xs font-bold text-blue-400">{index + 1}</span>
              </div>
              <div>
                <p className="text-sm text-content font-medium">{step.title}</p>
                <p className="text-xs text-muted mt-1">{step.desc}</p>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="panel rounded-2xl border border-line p-6">
        <h3 className="text-lg font-semibold text-content mb-4">
          <Icon name="fa-code" className="mr-2 text-green-400" />
          Использованные технологии
        </h3>
        <div className="flex flex-wrap gap-2">
          {TECHNOLOGIES.map((tech) => (
            <span key={tech} className="px-3 py-1.5 subtle-panel border border-line rounded-lg text-xs text-content">
              {tech}
            </span>
          ))}
        </div>
      </section>

      <section className="panel rounded-2xl border border-line p-6">
        <h3 className="text-lg font-semibold text-content mb-4">
          <Icon name="fa-heart" className="mr-2 text-red-400" />
          Благодарности
        </h3>
        <div className="space-y-3">
          {CREDITS.map((credit) => (
            <div
              key={credit.name}
              className="flex items-center gap-3 subtle-panel rounded-lg p-3"
            >
              <div className="w-10 h-10 rounded-full bg-gray-700/50 flex items-center justify-center">
                <Icon name="fa-heart" className="text-red-400" />
              </div>
              <div>
                <p className="text-sm text-content font-medium">{credit.name}</p>
                <p className="text-xs text-muted">{credit.desc}</p>
              </div>
            </div>
          ))}
        </div>
      </section>

      <div className="text-center text-sm text-muted pb-4">
        <p>Распространяется под лицензией MIT</p>
        <p className="mt-1">ANWSC(VPN)</p>
      </div>
    </div>
  )
}
