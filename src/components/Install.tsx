import { useEffect, useRef, useState } from 'react'
import Icon from './Icon'

type Platform = 'windows' | 'linux' | 'macos'

interface GuideStep {
  title: string
  description: string
  command?: string
}

const GUIDES: Record<Platform, { status: string; steps: GuideStep[] }> = {
  linux: {
    status: 'VPN-туннели поддерживаются на Linux',
    steps: [
      {
        title: 'Установите системный VPN-клиент',
        description:
          'Для WireGuard нужен wireguard-tools (wg-quick), для OpenVPN — openvpn. VLESS Reality, Trojan, Shadowsocks и Hysteria2 работают через sing-box 1.12.0+ и TUN. На Debian/Ubuntu также установите Polkit; для других дистрибутивов используйте их пакетный менеджер. AmneziaWG требует совместимого пакета с awg-quick.',
        command: 'sudo apt install -y wireguard-tools openvpn policykit-1',
      },
      {
        title: 'Проверьте Polkit-агент',
        description:
          'При подключении система запросит подтверждение через pkexec. Запущенный графический сеанс должен предоставлять Polkit authentication agent.',
      },
      {
        title: 'Импортируйте профиль',
        description:
          'Добавьте файл, текст, HTTPS-ссылку или QR-код в разделе «Настройки → VPN-протоколы». Подключение доступно для WireGuard, AmneziaWG, OpenVPN и поддерживаемых sing-box профилей.',
      },
      {
        title: 'Подключитесь и проверьте состояние',
        description:
          'Для sing-box до подключения появится запрос на изменение IPv4/IPv6-маршрутов и DNS. CIDR split tunnel настраивается в «Маршруты и DNS». Kill switch отключён; статус DNS не является внешним тестом доступности или утечек.',
      },
    ],
  },
  windows: {
    status: 'VPN-туннели пока не поддерживаются в Windows',
    steps: [
      {
        title: 'Импортируйте профиль при необходимости',
        description:
          'Приложение может разобрать и сохранить профиль, но не запускает VPN-клиент и не маршрутизирует трафик в Windows.',
      },
      {
        title: 'Не используйте статус приложения как подтверждение VPN',
        description:
          'Для системного VPN-подключения используйте отдельное поддерживаемое приложение. Интеграция Windows будет добавлена отдельно.',
      },
    ],
  },
  macos: {
    status: 'VPN-туннели пока не поддерживаются в macOS',
    steps: [
      {
        title: 'Импортируйте профиль при необходимости',
        description:
          'Приложение может разобрать и сохранить профиль, но не запускает VPN-клиент и не маршрутизирует трафик в macOS.',
      },
      {
        title: 'Не используйте статус приложения как подтверждение VPN',
        description:
          'Для системного VPN-подключения используйте отдельное поддерживаемое приложение. Интеграция macOS будет добавлена отдельно.',
      },
    ],
  },
}

const TABS: Array<{ id: Platform; label: string; icon: string }> = [
  { id: 'windows', label: 'Windows', icon: 'fa-windows' },
  { id: 'linux', label: 'Linux', icon: 'fa-linux' },
  { id: 'macos', label: 'macOS', icon: 'fa-apple' },
]

function currentPlatform(): Platform {
  const agent = navigator.userAgent.toLowerCase()
  if (agent.includes('windows')) return 'windows'
  if (agent.includes('macintosh') || agent.includes('mac os')) return 'macos'
  return 'linux'
}

async function copyCommand(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    try {
      const textarea = document.createElement('textarea')
      textarea.value = text
      textarea.style.position = 'fixed'
      textarea.style.opacity = '0'
      document.body.appendChild(textarea)
      try {
        textarea.select()
        return document.execCommand('copy')
      } finally {
        document.body.removeChild(textarea)
      }
    } catch {
      return false
    }
  }
}

export default function Install() {
  const [activeTab, setActiveTab] = useState<Platform>(currentPlatform)
  const [copied, setCopied] = useState(false)
  const [copyError, setCopyError] = useState(false)
  const resetTimer = useRef<number | undefined>(undefined)
  const guide = GUIDES[activeTab]
  const isLinux = activeTab === 'linux'

  useEffect(() => () => window.clearTimeout(resetTimer.current), [])

  const handleCopy = async (command: string) => {
    const success = await copyCommand(command)
    setCopied(success)
    setCopyError(!success)
    if (!success) return
    window.clearTimeout(resetTimer.current)
    resetTimer.current = window.setTimeout(() => setCopied(false), 2000)
  }

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="bg-gradient-to-r from-blue-500/20 to-purple-500/20 rounded-2xl border border-blue-500/30 p-6">
        <div className="flex items-center gap-4">
          <div className="w-14 h-14 rounded-xl bg-gradient-to-br from-blue-500 to-purple-600 flex items-center justify-center">
            <Icon name="fa-download" className="text-2xl text-white" />
          </div>
          <div>
            <h2 className="text-xl font-bold text-content">Подготовка VPN-клиента</h2>
            <p className="text-sm text-muted mt-1">{guide.status}</p>
          </div>
        </div>
      </div>

      <div className="panel rounded-2xl border border-line p-1">
        <div className="flex gap-1">
          {TABS.map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                setActiveTab(tab.id)
                setCopied(false)
                setCopyError(false)
              }}
              aria-pressed={activeTab === tab.id}
              className={`flex-1 flex items-center justify-center gap-2 py-3 rounded-xl text-sm font-medium transition-all ${
                activeTab === tab.id
                  ? 'bg-blue-500/20 text-blue-400 border border-blue-500/30'
                  : 'text-muted hover:text-content hover:bg-gray-700/30'
              }`}
            >
              <Icon name={tab.icon} />
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      <div className="space-y-4">
        {guide.steps.map((step, index) => (
          <div key={`${activeTab}-${step.title}`} className="panel rounded-xl border border-line p-5">
            <div className="flex items-start gap-4">
              <div className="w-8 h-8 rounded-full bg-blue-500/20 border border-blue-500/30 flex items-center justify-center flex-shrink-0">
                <span className="text-sm font-bold text-blue-400">{index + 1}</span>
              </div>
              <div className="flex-1 min-w-0">
                <h4 className="text-content font-medium">{step.title}</h4>
                <p className="text-sm text-muted mt-1">{step.description}</p>
                {step.command && (
                  <div className="log-panel rounded-lg p-3 mt-3 flex items-center justify-between gap-3">
                    <code className="text-sm text-green-400 font-mono break-all">{step.command}</code>
                    <button
                      type="button"
                      onClick={() => void handleCopy(step.command!)}
                      className="ml-3 px-2 py-1 subtle-panel rounded text-xs text-muted hover:text-content transition-colors flex-shrink-0"
                    >
                      {copied ? (
                        <><Icon name="fa-check" className="mr-1 inline text-green-400" />Скопировано</>
                      ) : (
                        <><Icon name="fa-copy" className="mr-1 inline" />Копировать</>
                      )}
                    </button>
                  </div>
                )}
              </div>
            </div>
          </div>
        ))}
      </div>

      {copyError && (
        <p className="text-sm text-red-400" role="alert">
          Не удалось скопировать команду. Выделите её вручную.
        </p>
      )}

      <div className="rounded-xl border border-yellow-500/30 bg-yellow-500/10 p-5">
        <div className="flex items-start gap-3">
          <Icon name="fa-exclamation-triangle" className="text-yellow-400 mt-0.5" />
          <div>
            <h4 className="text-yellow-300 font-medium text-sm">Важно о защите</h4>
            <ul className="mt-2 space-y-1 text-sm text-yellow-200/80">
              <li>• Проверяйте источник и содержимое VPN-профиля перед импортом.</li>
              <li>• Известные root-хуки WireGuard/AWG и скриптовые директивы OpenVPN блокируются.</li>
              <li>• Kill switch и автоматическая блокировка утечек пока не реализованы.</li>
              {isLinux && <li>• Другой активный VPN может конфликтовать с маршрутами и DNS.</li>}
            </ul>
          </div>
        </div>
      </div>
    </div>
  )
}
