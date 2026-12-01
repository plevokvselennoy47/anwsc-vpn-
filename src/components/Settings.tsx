import { useCallback, useEffect, useRef, useState, type ChangeEvent } from 'react'
import Icon from './Icon'
import { isValidDnsServerUrl, VPN_PROTOCOLS } from '../lib/settings'
import type {
  AppSettings,
  DetectedVpnProfile,
  VpnProfileMeta,
  VpnProtocolInfo,
  VpnSubscription,
  VpnSubscriptionNode,
} from '../types'

type SaveState = 'idle' | 'saving' | 'saved' | 'error'
type ImportMode = 'text' | 'file' | 'url' | 'qr'
type CameraState = 'idle' | 'active' | 'unsupported' | 'error'

const MAX_IMPORT_BYTES = 1_048_576
const SINGBOX_PROTOCOLS = new Set(['vless-reality', 'trojan', 'shadowsocks', 'hysteria2'])

type BarcodeDetectorLike = new (options: { formats: string[] }) => {
  detect(source: CanvasImageSource): Promise<Array<{ rawValue: string }>>
}

function messageFrom(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

async function decodeQrFile(file: File): Promise<string> {
  const dataUrl = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(String(reader.result))
    reader.onerror = () => reject(new Error('Не удалось прочитать изображение'))
    reader.readAsDataURL(file)
  })

  const image = new Image()
  image.src = dataUrl
  await image.decode()

  const canvas = document.createElement('canvas')
  canvas.width = image.naturalWidth
  canvas.height = image.naturalHeight
  const context = canvas.getContext('2d', { willReadFrequently: true })
  if (!context) throw new Error('Canvas недоступен в этом браузере')
  context.drawImage(image, 0, 0)
  const pixels = context.getImageData(0, 0, canvas.width, canvas.height)
  // jsQR нужен только при работе с QR — держим его вне основного бандла.
  const { default: jsQR } = await import('jsqr')
  const qr = jsQR(pixels.data, pixels.width, pixels.height, { inversionAttempts: 'attemptBoth' })
  if (!qr) throw new Error('QR-код не найден на изображении')
  return qr.data
}

interface SettingsProps {
  settings: AppSettings
  onChange: (next: AppSettings) => void
  onSave: () => void
  onReset: () => void
  saveState: SaveState
  vpnProtocols: VpnProtocolInfo[]
  vpnError: string | null
  dnsProtection: { state: string; message: string; error?: string | null }
  profileMeta: VpnProfileMeta | null
  importVpnProfile: (protocol: string, profile: string) => Promise<void>
  removeVpnProfile: (protocol: string) => Promise<void>
  detectVpnConfig: (input: string) => Promise<DetectedVpnProfile>
  fetchVpnConfig: (url: string) => Promise<string>
  subscriptions: VpnSubscription[]
  addVpnSubscription: (url: string, name: string) => Promise<VpnSubscription[]>
  refreshVpnSubscription: (id: string) => Promise<VpnSubscription[]>
  removeVpnSubscription: (id: string) => Promise<void>
  removeVpnSubscriptionNode: (subscriptionId: string, nodeId: string) => Promise<void>
  selectVpnSubscriptionNode: (
    subscriptionId: string,
    nodeId: string,
  ) => Promise<VpnSubscriptionNode>
  refreshVpnProtocols: () => void
}

export default function Settings({
  settings,
  onChange,
  onSave,
  onReset,
  saveState,
  vpnProtocols,
  vpnError,
  dnsProtection,
  profileMeta,
  importVpnProfile,
  removeVpnProfile,
  detectVpnConfig,
  fetchVpnConfig,
  subscriptions,
  addVpnSubscription,
  refreshVpnSubscription,
  removeVpnSubscription,
  removeVpnSubscriptionNode,
  selectVpnSubscriptionNode,
  refreshVpnProtocols,
}: SettingsProps) {
  const update = <K extends keyof AppSettings>(key: K, value: AppSettings[K]) => {
    onChange({ ...settings, [key]: value } as AppSettings)
  }
  const [importMode, setImportMode] = useState<ImportMode>('text')
  const [profileText, setProfileText] = useState('')
  const [configUrl, setConfigUrl] = useState('')
  const [detected, setDetected] = useState<DetectedVpnProfile | null>(null)
  const [importError, setImportError] = useState<string | null>(null)
  const [importInProgress, setImportInProgress] = useState(false)
  const [qrFileName, setQrFileName] = useState('')
  const [cameraState, setCameraState] = useState<CameraState>('idle')
  const [subscriptionUrl, setSubscriptionUrl] = useState('')
  const [subscriptionName, setSubscriptionName] = useState('')
  const [subscriptionError, setSubscriptionError] = useState<string | null>(null)
  const [subscriptionBusy, setSubscriptionBusy] = useState<string | null>(null)
  const configFileRef = useRef<HTMLInputElement>(null)
  const qrFileRef = useRef<HTMLInputElement>(null)
  const videoRef = useRef<HTMLVideoElement>(null)
  const cameraStreamRef = useRef<MediaStream | null>(null)
  const scanTimerRef = useRef<number | null>(null)

  const stopCamera = useCallback(() => {
    if (scanTimerRef.current !== null) {
      window.clearInterval(scanTimerRef.current)
      scanTimerRef.current = null
    }
    cameraStreamRef.current?.getTracks().forEach((track) => track.stop())
    cameraStreamRef.current = null
    if (videoRef.current) videoRef.current.srcObject = null
    setCameraState('idle')
  }, [])

  useEffect(() => () => stopCamera(), [stopCamera])

  const withSubscriptionAction = async (key: string, action: () => Promise<void>) => {
    setSubscriptionError(null)
    setSubscriptionBusy(key)
    try {
      await action()
    } catch (cause) {
      setSubscriptionError(messageFrom(cause))
    } finally {
      setSubscriptionBusy(null)
    }
  }

  const handleAddSubscription = () =>
    withSubscriptionAction('add', async () => {
      await addVpnSubscription(subscriptionUrl.trim(), subscriptionName.trim())
      setSubscriptionUrl('')
      setSubscriptionName('')
    })

  const handleSelectNode = (subscriptionId: string, node: VpnSubscriptionNode) =>
    withSubscriptionAction(node.id, async () => {
      const selected = await selectVpnSubscriptionNode(subscriptionId, node.id)
      onChange({
        ...settings,
        vpnProtocol: selected.protocol,
        vpnProfileName: selected.name,
        splitTunnel: SINGBOX_PROTOCOLS.has(selected.protocol) ? settings.splitTunnel : false,
      } as AppSettings)
    })

  const importFromSource = async (raw: string): Promise<DetectedVpnProfile | null> => {
    const trimmed = raw.trim()
    if (!trimmed) {
      setImportError('Конфиг пуст')
      return null
    }
    setImportError(null)
    setImportInProgress(true)
    try {
      // URL и QR со ссылкой сначала загружаются бэкендом: так обходятся CSP и CORS.
      const source = /^https:\/\//i.test(trimmed) ? await fetchVpnConfig(trimmed) : trimmed
      const found = await detectVpnConfig(source.trim())
      await importVpnProfile(found.protocol, found.content)
      // Оба поля меняем одним вызовом: `update` использует `settings` из текущего render.
      onChange({
        ...settings,
        vpnProtocol: found.protocol,
        vpnProfileName: found.name,
      } as AppSettings)
      setDetected(found)
      return found
    } catch (cause) {
      setImportError(messageFrom(cause))
      return null
    } finally {
      setImportInProgress(false)
    }
  }

  const handleConfigFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    if (file.size > MAX_IMPORT_BYTES) {
      setImportError('Файл конфига слишком большой (максимум 1 МБ)')
      return
    }
    const text = await file.text()
    await importFromSource(text)
  }

  const handleQrFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    if (file.size > MAX_IMPORT_BYTES) {
      setImportError('Изображение QR слишком большое (максимум 1 МБ)')
      return
    }
    setQrFileName(file.name)
    try {
      const payload = await decodeQrFile(file)
      await importFromSource(payload)
    } catch (cause) {
      setImportError(messageFrom(cause))
    }
  }

  const startCameraScan = async () => {
    setImportError(null)
    const Detector = (window as Window & { BarcodeDetector?: BarcodeDetectorLike }).BarcodeDetector
    if (!Detector) {
      setCameraState('unsupported')
      setImportError('BarcodeDetector не поддерживается этим WebView — используйте файл с QR-кодом')
      return
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
      })
      cameraStreamRef.current = stream
      if (videoRef.current) {
        videoRef.current.srcObject = stream
        await videoRef.current.play()
      }
      const detector = new Detector({ formats: ['qr_code'] })
      setCameraState('active')
      scanTimerRef.current = window.setInterval(() => {
        const video = videoRef.current
        if (!video || cameraStreamRef.current !== stream) return
        void detector
          .detect(video)
          .then((codes) => {
            const code = codes.find((entry) => entry.rawValue.trim())
            if (!code) return
            stopCamera()
            void importFromSource(code.rawValue)
          })
          .catch(() => undefined)
      }, 350)
    } catch (cause) {
      stopCamera()
      setCameraState('error')
      setImportError(`Камера недоступна: ${messageFrom(cause)}`)
    }
  }

  const visibleMeta: VpnProfileMeta | null =
    profileMeta ??
    (detected
      ? {
          protocol: detected.protocol,
          endpoint: detected.endpoint,
          valid: true,
          has_secret: true,
          bytes: detected.content.length,
        }
      : null)
  const selectedCapability = vpnProtocols.find(
    (item) => item.protocol === settings.vpnProtocol
  )
  const singboxSelected = SINGBOX_PROTOCOLS.has(settings.vpnProtocol)

  return (
    <div className="space-y-6 max-w-4xl">
      <section className="panel rounded-2xl border border-line p-6">
        <h3 className="text-lg font-semibold text-content mb-4">
          <Icon name="fa-gear" className="mr-2 text-blue-400" />
          Общие настройки
        </h3>
        <div className="space-y-4">
          <ToggleSetting
            label="Автозапуск при старте системы"
            desc="Запускать ANWSC(VPN) при включении компьютера"
            checked={settings.autoStart}
            onChange={(value) => update('autoStart', value)}
          />
          <ToggleSetting
            label="Запускать свёрнутым"
            desc="Скрывать окно приложения при запуске"
            checked={settings.startMinimized}
            onChange={(value) => update('startMinimized', value)}
          />
          <ToggleSetting
            label="Тёмная тема"
            desc="Использовать тёмное оформление интерфейса"
            checked={settings.darkTheme}
            onChange={(value) => update('darkTheme', value)}
          />
          <ToggleSetting
            label="Контейнерный бэкенд"
            desc="Поднимать бэкенд в Docker/Podman только на время работы приложения"
            checked={settings.containerBackend}
            onChange={(value) => update('containerBackend', value)}
          />
        </div>
      </section>

      <section className="panel rounded-2xl border border-line p-6">
        <h3 className="text-lg font-semibold text-content mb-2">
          <Icon name="fa-route" className="mr-2 text-cyan-400" />
          Маршруты и DNS
        </h3>
        <div className="space-y-4">
          <div>
            <label className="block text-sm text-muted mb-2" htmlFor="dns-server">
              HTTPS DNS-сервер для sing-box
            </label>
            <input
              id="dns-server"
              type="url"
              value={settings.dnsServer}
              onChange={(event) => update('dnsServer', event.target.value)}
              className="input w-full"
              placeholder="https://1.1.1.1/dns-query"
              aria-invalid={!isValidDnsServerUrl(settings.dnsServer)}
            />
            {!isValidDnsServerUrl(settings.dnsServer) && (
              <p role="alert" className="text-xs text-red-400 mt-1">
                Нужен HTTPS URL с буквальным IPv4/IPv6-адресом (без учётных данных, query или fragment), чтобы не использовать незашищённый DNS для bootstrap.
              </p>
            )}
          </div>
          <div className="rounded-lg bg-black/10 p-3 text-xs text-muted">
            Состояние DNS-защиты: <strong className="text-content">{dnsProtection.state}</strong>
            <p className="mt-1">{dnsProtection.message}</p>
            {dnsProtection.error && (
              <p role="alert" className="mt-1 text-red-400">{dnsProtection.error}</p>
            )}
          </div>
          <p className="text-xs text-muted">
            sing-box перехватывает обычные DNS-запросы и отправляет HTTPS DNS через proxy. Это
            состояние подтверждает только активную конфигурацию и TUN, а не доступность DNS или
            защиту приложений, обходящих системную маршрутизацию. Для WireGuard/OpenVPN/AWG
            подтверждённая маршрутизация DNS не заявляется.
          </p>
          <ToggleSetting
            label="Split tunneling по CIDR"
            desc={
              singboxSelected
                ? 'Изменяет правила sing-box только после подтверждения подключения'
                : 'Доступно только для sing-box TUN; для текущего протокола выключено'
            }
            checked={settings.splitTunnel}
            onChange={(value) => {
              if (!value || singboxSelected) update('splitTunnel', value)
            }}
          />
          {settings.splitTunnel && (
            <div className="space-y-3 pl-1">
              <div>
                <label className="block text-sm text-muted mb-2" htmlFor="split-tunnel-mode">
                  Семантика маршрутов
                </label>
                <select
                  id="split-tunnel-mode"
                  value={settings.splitTunnelMode}
                  onChange={(event) =>
                    update('splitTunnelMode', event.target.value === 'include' ? 'include' : 'exclude')
                  }
                  className="input w-full"
                  disabled={!singboxSelected}
                >
                  <option value="include">Включить: только указанные CIDR через VPN</option>
                  <option value="exclude">Исключить: указанные CIDR напрямую, остальное через VPN</option>
                </select>
              </div>
              <div>
                <label className="block text-sm text-muted mb-2" htmlFor="split-tunnel-cidrs">
                  CIDR-сети (по одной на строку, IPv4/IPv6)
                </label>
                <textarea
                  id="split-tunnel-cidrs"
                  rows={4}
                  value={settings.splitTunnelCidrs}
                  onChange={(event) => update('splitTunnelCidrs', event.target.value)}
                  className="input w-full font-mono text-xs"
                  placeholder={'192.0.2.0/24\n2001:db8::/32'}
                  disabled={!singboxSelected}
                />
              </div>
              <p className="text-xs text-amber-300">
                Маршруты принимают только буквальные CIDR-сети; команды и shell-фрагменты запрещены.
                При include остальные сети идут напрямую. IPv4 и IPv6 обрабатываются TUN отдельно.
              </p>
            </div>
          )}
          <div className="flex items-center justify-between gap-4 py-2 opacity-60">
            <div>
              <p className="text-sm text-content font-medium">Kill switch</p>
              <p className="text-xs text-muted mt-0.5">
                Недоступен: аварийная очистка firewall после падения приложения не гарантируется.
              </p>
            </div>
            <input type="checkbox" checked={false} disabled aria-label="Kill switch недоступен" />
          </div>
          <p className="text-xs text-muted">
            Подключение sing-box отдельно запросит согласие на изменение IPv4/IPv6-маршрутов и
            DNS. Kill switch и firewall-правила не применяются.
          </p>
        </div>
      </section>

      <section className="panel rounded-2xl border border-line p-6">
        <h3 className="text-lg font-semibold text-content mb-4">
          <Icon name="fa-shield-virus" className="mr-2 text-purple-400" />
          VPN-протоколы
        </h3>
        <div className="space-y-4">
          <div>
            <label className="block text-sm text-muted mb-2" htmlFor="vpn-protocol">
              Протокол VPN
            </label>
            <select
              id="vpn-protocol"
              value={settings.vpnProtocol}
              onChange={(event) => {
                const protocol = event.target.value
                onChange({
                  ...settings,
                  vpnProtocol: protocol,
                  splitTunnel: SINGBOX_PROTOCOLS.has(protocol) ? settings.splitTunnel : false,
                } as AppSettings)
              }}
              className="input w-full"
            >
              {VPN_PROTOCOLS.map((protocol) => {
                const capability = vpnProtocols.find((item) => item.protocol === protocol.value)
                const unavailable =
                  protocol.value !== 'none' &&
                  capability !== undefined &&
                  (!capability.supported ||
                    !capability.binary_installed ||
                    !capability.privilege_helper_installed ||
                    (SINGBOX_PROTOCOLS.has(protocol.value) && !capability.tun_device_available))
                const reason = capability
                  ? !capability.supported
                    ? ' — не поддерживается как туннель'
                    : SINGBOX_PROTOCOLS.has(protocol.value) && !capability.tun_device_available
                      ? ' — отсутствует /dev/net/tun'
                    : !capability.binary_installed
                      ? ' — клиент не установлен'
                      : !capability.privilege_helper_installed
                        ? ' — отсутствует pkexec'
                      : ''
                  : ''
                return (
                  <option
                    key={protocol.value}
                    value={protocol.value}
                    disabled={unavailable}
                  >
                    {protocol.label}{reason}
                  </option>
                )
              })}
              {vpnProtocols
                .filter((item) => !VPN_PROTOCOLS.some((protocol) => protocol.value === item.protocol))
                .map((item) => (
                  <option key={item.protocol} value={item.protocol}>
                    {item.protocol}
                  </option>
                ))}
            </select>
            {settings.vpnProtocol !== 'none' && selectedCapability && !selectedCapability.supported && (
              <p className="text-xs text-amber-400 mt-1.5" role="note">
                Профиль можно хранить, но эта версия не поднимает его как системный VPN-туннель.
                Для этого профиля нет поддерживаемого адаптера Linux.
              </p>
            )}
            {settings.vpnProtocol !== 'none' &&
              selectedCapability?.supported &&
              !selectedCapability.binary_installed && (
                <p className="text-xs text-amber-400 mt-1.5" role="note">
                  {SINGBOX_PROTOCOLS.has(settings.vpnProtocol)
                    ? selectedCapability.runtime_version
                      ? `Обновите sing-box до версии 1.12.0 или новее (обнаружена ${selectedCapability.runtime_version})`
                      : 'Установите sing-box версии 1.12.0 или новее'
                    : `Установите системный клиент ${settings.vpnProtocol}`}
                  , чтобы подключиться.
                </p>
              )}
            {settings.vpnProtocol !== 'none' &&
              SINGBOX_PROTOCOLS.has(settings.vpnProtocol) &&
              selectedCapability?.supported &&
              selectedCapability.tun_device_available &&
              selectedCapability.binary_installed &&
              selectedCapability.runtime_version && (
                <p className="text-xs text-muted mt-1.5" role="status">
                  Обнаружен sing-box {selectedCapability.runtime_version}; /dev/net/tun доступен.
                </p>
              )}
            {settings.vpnProtocol !== 'none' &&
              SINGBOX_PROTOCOLS.has(settings.vpnProtocol) &&
              selectedCapability?.supported &&
              !selectedCapability.tun_device_available && (
                <p className="text-xs text-amber-400 mt-1.5" role="note">
                  Для системного туннеля нужен доступный Linux TUN device (/dev/net/tun).
                </p>
              )}
            {settings.vpnProtocol !== 'none' &&
              selectedCapability?.supported &&
              selectedCapability.binary_installed &&
              !selectedCapability.privilege_helper_installed && (
                <p className="text-xs text-amber-400 mt-1.5" role="note">
                  Установите Polkit (pkexec), чтобы разрешить запуск системного VPN-клиента.
                </p>
              )}
          </div>
          <div>
            <label className="block text-sm text-muted mb-2" htmlFor="vpn-profile-name">
              Имя профиля
            </label>
            <input
              id="vpn-profile-name"
              type="text"
              value={settings.vpnProfileName}
              onChange={(event) => update('vpnProfileName', event.target.value)}
              className="input w-full"
              placeholder="CN-01 / wireguard.conf"
              maxLength={80}
              autoComplete="off"
              spellCheck={false}
            />
            <p className="text-xs text-muted mt-1.5">
              Протокол и имя подставляются автоматически после определения конфига.
            </p>
          </div>

          {settings.vpnProtocol !== 'none' && (
            <div className="rounded-xl subtle-panel border border-line p-3 space-y-2">
              {visibleMeta && (
                <p className="text-sm text-content">
                  Профиль: <span className="font-mono">{visibleMeta.endpoint || visibleMeta.protocol}</span>
                  {' · '}{visibleMeta.bytes} байт · секрет{visibleMeta.has_secret ? ': да' : ': нет'}
                </p>
              )}
              {detected && (
                <p className="text-xs text-blue-300">
                  Определено: {detected.protocol} · {detected.name} · записей: {detected.entries}
                </p>
              )}
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => void removeVpnProfile(settings.vpnProtocol)}
                  className="px-4 py-2 rounded-lg bg-gray-700/40 text-muted text-sm hover:text-red-300"
                >
                  Удалить профиль
                </button>
                <button
                  type="button"
                  onClick={() => refreshVpnProtocols()}
                  className="px-4 py-2 rounded-lg bg-gray-700/40 text-muted text-sm hover:text-content inline-flex items-center gap-1.5"
                >
                  <Icon name="fa-rotate" />
                  Обновить список
                </button>
              </div>
            </div>
          )}

          <div>
            <p className="text-sm text-muted mb-2">Добавить конфиг</p>
            <div className="flex flex-wrap gap-2" role="group" aria-label="Способ импорта конфига">
              {([
                ['text', 'Текст', 'fa-file'],
                ['file', 'Файл', 'fa-upload'],
                ['url', 'Ссылка', 'fa-link'],
                ['qr', 'QR-код', 'fa-qrcode'],
              ] as const).map(([mode, label, icon]) => (
                <button
                  key={mode}
                  type="button"
                  aria-pressed={importMode === mode}
                  onClick={() => {
                    setImportMode(mode)
                    setImportError(null)
                  }}
                  className={`px-4 py-2 rounded-lg text-sm border inline-flex items-center gap-2 transition-colors ${
                    importMode === mode
                      ? 'bg-blue-500/20 text-blue-300 border-blue-500/40'
                      : 'subtle-panel border-line text-muted hover:text-content'
                  }`}
                >
                  <Icon name={icon} />
                  {label}
                </button>
              ))}
            </div>
          </div>

          {importMode === 'text' && (
            <div className="space-y-2">
              <label className="block text-sm text-muted" htmlFor="vpn-profile-text">
                Конфиг/подписка VPN (вставьте содержимое)
              </label>
              <textarea
                id="vpn-profile-text"
                aria-label="VPN-профиль"
                value={profileText}
                onChange={(event) => setProfileText(event.target.value)}
                className="input w-full h-40 font-mono resize-y"
                placeholder={'[Interface]\nPrivateKey = ...\n[Peer]\nPublicKey = ...\nEndpoint = ...:993\n\nили vless://... / socks5://... / base64-подписка'}
                maxLength={65_536}
                spellCheck={false}
              />
              <button
                type="button"
                onClick={() => void importFromSource(profileText)}
                disabled={!profileText.trim() || importInProgress}
                className="px-4 py-2 rounded-lg bg-blue-500/20 text-blue-300 text-sm disabled:opacity-50"
              >
                Определить и импортировать
              </button>
            </div>
          )}

          {importMode === 'file' && (
            <div className="space-y-2">
              <input
                ref={configFileRef}
                type="file"
                hidden
                accept=".conf,.ovpn,.json,.yaml,.yml,.txt,.jsonl,text/plain,application/json"
                onChange={(event) => void handleConfigFile(event)}
              />
              <button
                type="button"
                onClick={() => configFileRef.current?.click()}
                disabled={importInProgress}
                className="px-4 py-2 rounded-lg bg-blue-500/20 text-blue-300 text-sm disabled:opacity-50 inline-flex items-center gap-2"
              >
                <Icon name="fa-upload" />
                Выбрать файл конфига
              </button>
              <p className="text-xs text-muted">
                Поддерживаются WireGuard .conf, OpenVPN .ovpn, Xray JSON, YAML Hysteria2,
                текстовые base64-подписки и Xray-совместимые конфиги. Файл разбирается сразу, протокол и
                endpoint подставляются автоматически.
              </p>
            </div>
          )}

          {importMode === 'url' && (
            <div className="space-y-2">
              <label className="block text-sm text-muted" htmlFor="vpn-config-url">
                HTTPS-подписка или ссылка на конфиг
              </label>
              <input
                id="vpn-config-url"
                type="url"
                value={configUrl}
                onChange={(event) => setConfigUrl(event.target.value)}
                className="input w-full font-mono"
                placeholder="https://vpn.example.com/subscription"
                maxLength={2048}
                autoComplete="off"
                spellCheck={false}
              />
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => void importFromSource(configUrl)}
                  disabled={!configUrl.trim() || importInProgress}
                  className="px-4 py-2 rounded-lg bg-blue-500/20 text-blue-300 text-sm disabled:opacity-50"
                >
                  Подтянуть и импортировать
                </button>
              </div>
              <p className="text-xs text-muted">
                Ссылка загружается бэкендом по HTTPS (без CORS и CSP-ограничений); http://,
                localhost и приватные адреса отклоняются.
              </p>
            </div>
          )}

          {importMode === 'qr' && (
            <div className="space-y-2">
              <input
                ref={qrFileRef}
                type="file"
                hidden
                accept="image/*"
                onChange={(event) => void handleQrFile(event)}
              />
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => qrFileRef.current?.click()}
                  disabled={importInProgress}
                  className="px-4 py-2 rounded-lg bg-blue-500/20 text-blue-300 text-sm disabled:opacity-50 inline-flex items-center gap-2"
                >
                  <Icon name="fa-image" />
                  Загрузить QR-изображение
                </button>
                <button
                  type="button"
                  onClick={() => void startCameraScan()}
                  disabled={importInProgress || cameraState === 'active'}
                  className="px-4 py-2 rounded-lg subtle-panel border border-line text-muted text-sm disabled:opacity-50 inline-flex items-center gap-2 hover:text-content"
                >
                  <Icon name="fa-camera" />
                  Сканировать камерой
                </button>
              </div>
              {(cameraState === 'active' || cameraState === 'error') && (
                <video
                  ref={videoRef}
                  playsInline
                  muted
                  className="w-full h-48 rounded-lg bg-black object-cover"
                  aria-label="Предпросмотр камеры для сканирования QR-кода"
                />
              )}
              {qrFileName && <p className="text-xs text-muted">Файл: {qrFileName}</p>}
              {cameraState === 'unsupported' && (
                <p className="text-xs text-amber-400">
                  Автосканирование камерой недоступно в этом WebView — загрузите изображение с QR.
                </p>
              )}
              <p className="text-xs text-muted">
                QR может содержать ссылку на подписку, отдельную proxy-ссылку (vless://, vmess://,
                trojan://, ss://, socks5://, hysteria2://) или текст конфига WireGuard — данные
                подтянутся автоматически.
              </p>
            </div>
          )}

          <div aria-live="polite" className="space-y-1">
            {importInProgress && (
              <p className="text-xs text-blue-300 inline-flex items-center gap-2">
                <Icon name="fa-spinner" spin /> Определяем протокол и импортируем…
              </p>
            )}
            {importError && (
              <p role="alert" className="text-xs text-red-400">
                {importError}
              </p>
            )}
            {vpnError && (
              <p role="alert" className="text-xs text-red-400">
                {vpnError}
              </p>
            )}
          </div>

          <div className="mt-6 border-t border-line pt-5 space-y-4">
            <div>
              <h4 className="font-semibold text-content">Подписки и узлы</h4>
              <p className="text-xs text-muted mt-1">
                Ссылка хранится только в приватном хранилище приложения. Обновление выполняется вручную;
                профили недоступных протоколов можно хранить, но подключение для них не включено.
              </p>
            </div>
            <div className="grid gap-2 sm:grid-cols-[1fr_12rem_auto]">
              <input
                type="url"
                aria-label="HTTPS-ссылка подписки"
                value={subscriptionUrl}
                onChange={(event) => setSubscriptionUrl(event.target.value)}
                className="input w-full font-mono"
                placeholder="https://vpn.example.com/subscription"
                maxLength={2048}
                autoComplete="off"
                spellCheck={false}
              />
              <input
                type="text"
                aria-label="Название подписки"
                value={subscriptionName}
                onChange={(event) => setSubscriptionName(event.target.value)}
                className="input w-full"
                placeholder="Название (необязательно)"
                maxLength={64}
                autoComplete="off"
              />
              <button
                type="button"
                onClick={() => void handleAddSubscription()}
                disabled={!subscriptionUrl.trim() || subscriptionBusy !== null}
                className="px-4 py-2 rounded-lg bg-blue-500/20 text-blue-300 text-sm disabled:opacity-50"
              >
                {subscriptionBusy === 'add' ? 'Загрузка…' : 'Добавить'}
              </button>
            </div>

            {subscriptions.length === 0 ? (
              <p className="text-sm text-muted">Подписок пока нет.</p>
            ) : (
              <div className="space-y-3">
                {subscriptions.map((subscription) => (
                  <article
                    key={subscription.id}
                    className="rounded-xl subtle-panel border border-line p-4 space-y-3"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <h5 className="text-sm font-medium text-content">{subscription.name}</h5>
                        <p className="text-xs text-muted mt-1">
                          Обновлено: {new Date(subscription.fetched_at * 1000).toLocaleString()}
                          {' · '}{subscription.nodes.length} узл.
                          {subscription.rejected_entries > 0 &&
                            ` · пропущено некорректных записей: ${subscription.rejected_entries}`}
                        </p>
                      </div>
                      <div className="flex gap-2">
                        <button
                          type="button"
                          onClick={() =>
                            void withSubscriptionAction(subscription.id, async () => {
                              await refreshVpnSubscription(subscription.id)
                            })
                          }
                          disabled={subscriptionBusy !== null}
                          className="px-3 py-1.5 rounded-lg bg-gray-700/40 text-muted text-xs hover:text-content disabled:opacity-50"
                        >
                          <Icon name="fa-rotate" className="mr-1" />
                          {subscriptionBusy === subscription.id ? 'Обновление…' : 'Обновить'}
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            void withSubscriptionAction(`remove-${subscription.id}`, async () => {
                              await removeVpnSubscription(subscription.id)
                            })
                          }
                          disabled={subscriptionBusy !== null}
                          className="px-3 py-1.5 rounded-lg bg-gray-700/40 text-muted text-xs hover:text-red-300 disabled:opacity-50"
                        >
                          Удалить
                        </button>
                      </div>
                    </div>
                    {subscription.status !== 'available' && (
                      <p
                        role={subscription.status === 'expired' ? 'alert' : 'status'}
                        className="text-xs text-amber-300"
                      >
                        {subscription.status === 'expired'
                          ? 'Подписка истекла. Получите у провайдера новую ссылку.'
                          : 'Не удалось обновить подписку.'}
                        {subscription.last_error ? ` ${subscription.last_error}` : ''}
                      </p>
                    )}
                    {subscription.selection_missing && (
                      <p role="alert" className="text-xs text-amber-300">
                        Выбранный узел удалён или изменился при обновлении. Выберите другой узел или
                        импортируйте профиль заново перед подключением.
                      </p>
                    )}
                    {subscription.nodes.length > 0 && (
                      <ul className="space-y-2">
                        {subscription.nodes.map((node) => (
                          <li
                            key={node.id}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line px-3 py-2"
                          >
                            <div className="min-w-0">
                              <p className="text-sm text-content truncate">
                                {node.name}
                                {node.selected && <span className="text-emerald-300"> · выбран</span>}
                              </p>
                              <p className="text-xs text-muted font-mono break-all">
                                {node.protocol} · {node.endpoint}
                                {!node.connectable && ' · подключение пока не поддерживается'}
                              </p>
                            </div>
                            <div className="flex gap-2 shrink-0">
                              <button
                                type="button"
                                onClick={() => void handleSelectNode(subscription.id, node)}
                                disabled={node.selected || subscriptionBusy !== null}
                                className="px-3 py-1.5 rounded-lg bg-blue-500/15 text-blue-300 text-xs disabled:opacity-50"
                              >
                                {node.selected ? 'Выбран' : 'Выбрать'}
                              </button>
                              <button
                                type="button"
                                onClick={() =>
                                  void withSubscriptionAction(`node-${node.id}`, async () => {
                                    await removeVpnSubscriptionNode(subscription.id, node.id)
                                  })
                                }
                                disabled={subscriptionBusy !== null}
                                className="px-3 py-1.5 rounded-lg bg-gray-700/40 text-muted text-xs hover:text-red-300 disabled:opacity-50"
                              >
                                Удалить узел
                              </button>
                            </div>
                          </li>
                        ))}
                      </ul>
                    )}
                  </article>
                ))}
              </div>
            )}
            {subscriptionError && (
              <p role="alert" className="text-xs text-red-400">
                {subscriptionError}
              </p>
            )}
          </div>

          <p className="text-xs text-muted">
            Установленные поддерживаемые клиенты:{' '}
            {vpnProtocols
            .filter((item) => item.supported && item.binary_installed)
            .map((item) => item.protocol)
            .join(', ') || 'не найдены'}
          </p>
        </div>
      </section>

      <div className="flex flex-wrap items-center justify-end gap-3 pb-4">
        {saveState === 'saved' && (
          <span className="text-xs text-emerald-400 inline-flex items-center gap-1.5" role="status">
            <Icon name="fa-check" /> Сохранено
          </span>
        )}
        {saveState === 'error' && (
          <span className="text-xs text-red-400" role="alert">
            Не удалось сохранить настройки
          </span>
        )}
        <button
          type="button"
          onClick={onReset}
          className="px-6 py-2.5 subtle-panel border border-line rounded-lg text-muted text-sm hover:text-content transition-colors"
        >
          Сбросить
        </button>
        <button
          type="button"
          onClick={() => void onSave()}
          disabled={saveState === 'saving'}
          className="px-6 py-2.5 bg-gradient-to-r from-blue-500 to-blue-600 rounded-lg text-white text-sm font-medium hover:from-blue-600 hover:to-blue-700 transition-all shadow-lg shadow-blue-500/20 disabled:opacity-60"
        >
          <Icon name="fa-save" className="mr-2 inline" />
          {saveState === 'saving' ? 'Сохранение…' : 'Сохранить настройки'}
        </button>
      </div>
    </div>
  )
}

function ToggleSetting({
  label,
  desc,
  checked,
  onChange,
}: {
  label: string
  desc: string
  checked: boolean
  onChange: (value: boolean) => void
}) {
  return (
    <div className="flex items-center justify-between gap-4 py-2">
      <div>
        <p className="text-sm text-content font-medium">{label}</p>
        <p className="text-xs text-muted mt-0.5">{desc}</p>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        onClick={() => onChange(!checked)}
        className={`relative w-11 h-6 rounded-full transition-colors duration-200 flex-shrink-0 ${
          checked ? 'bg-blue-500' : 'bg-gray-600'
        }`}
      >
        <span
          className="absolute top-0.5 w-5 h-5 rounded-full bg-white shadow transition-all duration-200"
          style={{ left: checked ? '22px' : '2px' }}
        />
      </button>
    </div>
  )
}
