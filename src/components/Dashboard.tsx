import type { ReactNode } from 'react'
import Icon from './Icon'
import TrafficChart from './TrafficChart'
import type {
  ConnectionTestResult,
  NetworkInfo,
  TrafficPoint,
  VpnMetrics,
  VpnProfileMeta,
} from '../types'

interface DashboardProps {
  isConnected: boolean
  pending: boolean
  backendAvailable: boolean
  metrics: VpnMetrics
  history: TrafficPoint[]
  networkInfo: NetworkInfo | null
  testResult: ConnectionTestResult | null
  testPending: boolean
  vpnProtocol: string
  protocolReady: boolean
  tunnelInterface: string | null
  vpnError: string | null
  profileMeta: VpnProfileMeta | null
  onToggleConnection: () => void
  onTestConnection: () => void
}

function formatUptime(seconds: number): string {
  const hours = Math.floor(seconds / 3600)
  const minutes = Math.floor((seconds % 3600) / 60)
  const secs = seconds % 60
  return [hours, minutes, secs].map((value) => String(value).padStart(2, '0')).join(':')
}

function formatSpeed(value: number): string {
  if (value >= 1024) return `${(value / 1024).toFixed(2)} MB/s`
  return `${value.toFixed(1)} KB/s`
}

function formatBytes(value: number): string {
  if (value >= 1024 ** 3) return `${(value / 1024 ** 3).toFixed(2)} GB`
  if (value >= 1024 ** 2) return `${(value / 1024 ** 2).toFixed(2)} MB`
  if (value >= 1024) return `${(value / 1024).toFixed(1)} KB`
  return `${value} B`
}

const PROTOCOL_LABELS: Record<string, string> = {
  none: 'Не выбран',
  wireguard: 'WireGuard',
  amneziawg: 'AmneziaWG',
  ikev2: 'IPSec/IKEv2',
  openvpn: 'OpenVPN',
  softether: 'SoftEther',
  'vless-reality': 'VLESS Reality',
  trojan: 'Trojan',
  shadowsocks: 'Shadowsocks',
  xray: 'Xray',
  hysteria2: 'Hysteria2',
}

function protocolLabel(protocol: string): string {
  return PROTOCOL_LABELS[protocol] ?? protocol.toUpperCase()
}

function endpointHost(endpoint: string): string {
  const value = endpoint.trim()
  if (!value) return '—'
  const authority = value.includes('://') ? value.split('://')[1] : value
  return authority.split('/')[0].split('@').pop() ?? value
}

export default function Dashboard({
  isConnected,
  pending,
  backendAvailable,
  metrics,
  history,
  networkInfo,
  testResult,
  testPending,
  vpnProtocol,
  protocolReady,
  tunnelInterface,
  vpnError,
  profileMeta,
  onToggleConnection,
  onTestConnection,
}: DashboardProps) {
  const protocol = protocolLabel(vpnProtocol)
  const endpoint = profileMeta?.endpoint || networkInfo?.endpoint || ''
  const endpointIp = endpointHost(endpoint)
  const connectionVerified = backendAvailable && isConnected
  const isConnecting = backendAvailable && pending
  const profileReady = vpnProtocol !== 'none' && profileMeta?.valid === true
  const canToggleConnection =
    backendAvailable && (connectionVerified || (profileReady && protocolReady))
  const connectionState = !backendAvailable
    ? 'Нативный VPN-бэкенд недоступен'
    : isConnecting
      ? 'Устанавливаем соединение'
      : connectionVerified
        ? 'VPN-туннель активен'
        : 'VPN отключён'

  return (
    <div className="dashboard space-y-5">
      {!backendAvailable && (
        <div className="dashboard-demo-notice" role="status">
          <span className="dashboard-demo-notice__icon" aria-hidden="true">
            <Icon name="fa-circle-info" />
          </span>
          <span>
            <strong>Предварительный просмотр: нативный бэкенд недоступен.</strong>{' '}
            Подключение и проверки работают только в приложении; данные не симулируются.
          </span>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-[1.02fr_1.45fr] gap-5">
        <section className="dashboard-connection panel rounded-2xl border border-line p-6 md:p-7 relative overflow-hidden">
          <div className="relative">
            <div className="flex items-center justify-between gap-3">
              <span
                className="inline-flex items-center gap-2 text-[11px] uppercase tracking-[0.18em] text-muted"
                aria-live="polite"
              >
                <span
                  className={`h-2 w-2 rounded-full ${
                    connectionVerified
                      ? 'bg-emerald-400'
                      : isConnecting
                        ? 'bg-amber-400'
                        : 'bg-gray-500'
                  }`}
                />
                {connectionState}
              </span>
              <span className={`dashboard-mode-tag ${backendAvailable ? 'is-native' : 'is-demo'}`}>
                {backendAvailable ? 'Нативный режим' : 'Нет VPN-бэкенда'}
              </span>
            </div>

            <div className="flex flex-col items-center pt-7">
              <button
                type="button"
                onClick={onToggleConnection}
                disabled={pending || !canToggleConnection}
                aria-pressed={connectionVerified}
                aria-label={
                  !backendAvailable
                    ? 'VPN недоступен: запустите нативное приложение'
                    : connectionVerified
                      ? 'Выключить VPN'
                      : !profileReady
                        ? 'Выберите протокол и импортируйте профиль VPN'
                        : protocolReady
                          ? 'Включить VPN'
                          : 'Протокол или системный клиент недоступен'
                }
                className={`dashboard-power-button group relative w-44 h-44 rounded-full transition-all duration-300 disabled:opacity-60 disabled:cursor-wait focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-blue-500/30 ${
                  connectionVerified
                    ? 'is-connected'
                    : backendAvailable
                      ? 'is-disconnected'
                      : 'is-demo'
                }`}
              >
                <span
                  className="absolute inset-[6px] rounded-full flex items-center justify-center border"
                >
                  <span className="text-center">
                    <Icon
                      name="fa-power-off"
                      className="text-4xl text-content"
                      spin={isConnecting}
                    />
                    <span className="block text-[11px] mt-3 font-semibold tracking-wide text-content">
                      {isConnecting
                        ? 'ВЫПОЛНЯЕТСЯ…'
                        : !backendAvailable
                          ? 'НЕТ БЭКЕНДА'
                          : connectionVerified
                            ? 'ВЫКЛЮЧИТЬ VPN'
                            : profileReady && protocolReady
                              ? 'ВКЛЮЧИТЬ VPN'
                              : profileReady
                                ? 'КЛИЕНТ НЕДОСТУПЕН'
                                : 'НУЖЕН ПРОФИЛЬ'}
                    </span>
                  </span>
                </span>
              </button>

              <div className="mt-6 text-center">
                <p className="text-2xl font-bold text-content tracking-tight">
                  {isConnecting
                    ? 'Устанавливаем соединение'
                    : connectionVerified
                      ? 'VPN-клиент запущен'
                      : backendAvailable
                        ? 'VPN отключён'
                        : 'Подключение недоступно'}
                </p>
                <p className="text-muted mt-1.5 text-sm">
                  {connectionVerified
                    ? `${protocol} · ${endpointIp}`
                    : backendAvailable
                      ? !profileReady
                        ? 'Выберите протокол и импортируйте профиль в настройках'
                        : !protocolReady
                          ? 'Проверьте системный VPN-клиент, pkexec и активный Polkit-агент'
                          : 'Подключитесь, чтобы поднять системный VPN-туннель'
                      : 'Для подключения запустите установленное приложение'}
                </p>
              </div>

              <div className="mt-4 flex flex-wrap justify-center gap-2">
                <Badge tone={connectionVerified ? 'green' : 'muted'}>
                  <Icon name="fa-shield-halved" className="text-[10px]" />
                  {connectionVerified ? 'Туннель активен' : 'Нет активного туннеля'}
                </Badge>
                <Badge tone={connectionVerified ? 'cyan' : 'muted'}>
                  <Icon name="fa-network-wired" className="text-[10px]" />
                  {protocol}
                </Badge>
                <Badge tone={backendAvailable ? 'violet' : 'amber'}>
                  <Icon name="fa-server" className="text-[10px]" />
                  {backendAvailable ? 'Нативный' : 'Без бэкенда'}
                </Badge>
              </div>
              {vpnError && (
                <p role="alert" className="mt-3 text-[11px] text-red-400 text-center max-w-xs">
                  {vpnError}
                </p>
              )}
            </div>
          </div>
        </section>

        <div className={`dashboard-analytics grid grid-cols-1 gap-5 ${!backendAvailable ? 'is-demo' : ''}`}>
          <TrafficChart
            data={backendAvailable ? history : []}
            isConnected={connectionVerified}
            uploadKbps={backendAvailable ? metrics.uploadKbps : 0}
            downloadKbps={backendAvailable ? metrics.downloadKbps : 0}
          />
          <section className="panel rounded-2xl border border-line p-5 md:p-6">
            <div className="flex items-center justify-between gap-3">
              <h3 className="text-sm font-semibold text-content flex items-center gap-2">
                <Icon name="fa-signal" className="text-emerald-400" />
                Проверка соединения
              </h3>
              <button
                type="button"
                onClick={onTestConnection}
                disabled={!connectionVerified || testPending}
                className="px-3 py-1.5 rounded-lg bg-blue-500/15 text-blue-300 text-xs disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {testPending ? 'Проверяем…' : 'Проверить сеть'}
              </button>
            </div>
            <p className="text-sm text-content mt-4" role="status">
              {testResult
                ? testResult.ok
                  ? `${testResult.message} · ${testResult.latency_ms} ms`
                  : testResult.message
                : connectionVerified
                  ? 'Проверка ещё не запускалась'
                  : 'Подключите VPN для проверки маршрута'}
            </p>
            <p className="text-xs text-muted mt-2">
              Проверка доступности сети не подтверждает отсутствие утечек трафика.
            </p>
          </section>
          {!backendAvailable && (
            <div className="dashboard-analytics__unavailable" role="note">
              <span className="dashboard-analytics__unavailable-icon" aria-hidden="true">
                <Icon name="fa-chart-line" />
              </span>
              <strong>Телеметрия недоступна</strong>
              <span>Графики появятся после подключения нативного бэкенда</span>
            </div>
          )}
        </div>
      </div>

      <div className="dashboard-stat-grid grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        <StatCard
          icon="fa-clock"
          label="Время VPN"
          value={connectionVerified ? formatUptime(metrics.uptimeSeconds) : '--:--:--'}
          hint={connectionVerified ? 'текущая сессия' : 'нет подтверждённой сессии'}
          color="blue"
        />
        <StatCard
          icon="fa-network-wired"
          label="Интерфейс"
          value={connectionVerified ? tunnelInterface ?? '—' : '—'}
          hint="системный VPN-туннель"
          color="emerald"
        />
        <StatCard
          icon="fa-arrow-down"
          label="Получено"
          value={connectionVerified ? formatBytes(metrics.bytesReceived) : '-- B'}
          hint={connectionVerified ? `↓ ${formatSpeed(metrics.downloadKbps)}` : 'нет телеметрии'}
          color="violet"
        />
        <StatCard
          icon="fa-arrow-up"
          label="Отдано"
          value={connectionVerified ? formatBytes(metrics.bytesSent) : '-- B'}
          hint={connectionVerified ? `↑ ${formatSpeed(metrics.uploadKbps)}` : 'нет телеметрии'}
          color="cyan"
        />
        <StatCard
          icon="fa-bolt"
          label="Пакеты"
          value={connectionVerified ? String(metrics.packets) : '—'}
          hint={connectionVerified ? 'на VPN-интерфейсе' : 'нет телеметрии'}
          color="blue"
        />
        <StatCard
          icon="fa-link"
          label="TCP в системе"
          value={connectionVerified ? String(metrics.systemTcpConnections) : '—'}
          hint={connectionVerified ? 'TCP-соединений в системе' : 'нет телеметрии'}
          color="violet"
        />
      </div>

      <section className="panel rounded-2xl border border-line p-5 md:p-6">
        <div className="flex items-start justify-between gap-3 mb-5">
          <div>
            <h3 className="text-sm font-semibold text-content flex items-center gap-2">
              <Icon name="fa-circle-info" className="text-cyan-400" />
              Состояние VPN-клиента
            </h3>
            <p className="text-xs text-muted mt-1">
              {backendAvailable
                ? 'Состояние клиента и счётчики системного VPN-интерфейса'
                : 'Сетевые параметры и телеметрия появятся при подключении нативного бэкенда'}
            </p>
          </div>
          <span
            className={`px-2.5 py-1 rounded-full text-[11px] border ${
              connectionVerified
                ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'
                : 'bg-gray-500/10 text-muted border-line'
            }`}
          >
            {connectionVerified ? 'подключено' : 'не подтверждено'}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-x-8 gap-y-2.5">
          <InfoRow label="Протокол" value={connectionVerified ? protocol : '—'} />
          <InfoRow label="Endpoint / IP" value={connectionVerified ? endpoint || '—' : '—'} />
          <InfoRow label="IP узла" value={connectionVerified ? endpointIp : '—'} />
          <InfoRow label="Локальный IP" value={networkInfo?.local_ip ?? '—'} />
          <InfoRow label="VPN-интерфейс" value={tunnelInterface ?? '—'} />
          <InfoRow label="Шлюз" value={networkInfo?.gateway ?? '—'} />
          <InfoRow label="DNS" value={networkInfo?.dns_server ?? '—'} />
          <InfoRow label="Uptime" value={connectionVerified ? formatUptime(metrics.uptimeSeconds) : '—'} />
          <InfoRow label="Получено" value={connectionVerified ? formatBytes(metrics.bytesReceived) : '—'} />
          <InfoRow label="Отдано" value={connectionVerified ? formatBytes(metrics.bytesSent) : '—'} />
          <InfoRow
            label="Скорость ↓ / ↑"
            value={
              connectionVerified
                ? `${formatSpeed(metrics.downloadKbps)} / ${formatSpeed(metrics.uploadKbps)}`
                : '—'
            }
          />
          <InfoRow label="Пакетов" value={connectionVerified ? String(metrics.packets) : '—'} />
          <InfoRow label="TCP-соединения системы" value={connectionVerified ? String(metrics.systemTcpConnections) : '—'} />
          <InfoRow label="Профиль" value={profileMeta?.valid ? 'загружен' : 'не загружен'} />
          <InfoRow label="Секрет" value={profileMeta?.has_secret ? 'в защищённом хранилище' : '—'} />
        </div>
      </section>

    </div>
  )
}

function StatCard({
  icon,
  label,
  value,
  hint,
  color,
}: {
  icon: string
  label: string
  value: string
  hint: string
  color: 'blue' | 'violet' | 'cyan' | 'emerald'
}) {
  const colorClasses = {
    blue: 'from-blue-500/15 to-blue-600/5 border-blue-500/25 text-blue-400',
    violet: 'from-violet-500/15 to-fuchsia-600/5 border-violet-500/25 text-violet-400',
    cyan: 'from-cyan-500/15 to-teal-600/5 border-cyan-500/25 text-cyan-400',
    emerald: 'from-emerald-500/15 to-teal-600/5 border-emerald-500/25 text-emerald-400',
  }

  return (
    <div className={`dashboard-stat-card bg-gradient-to-br ${colorClasses[color]} border rounded-xl p-4`}>
      <div className="flex items-center gap-2 mb-2">
        <Icon name={icon} className="text-sm" />
        <span className="text-[11px] uppercase tracking-wide text-muted">{label}</span>
      </div>
      <p className="text-xl font-bold text-content tabular-nums">{value}</p>
      <p className="text-[11px] text-muted mt-1">{hint}</p>
    </div>
  )
}

function Badge({
  children,
  tone,
}: {
  children: ReactNode
  tone: 'green' | 'cyan' | 'violet' | 'amber' | 'muted'
}) {
  const tones = {
    green: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
    cyan: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',
    violet: 'bg-violet-500/10 text-violet-400 border-violet-500/20',
    amber: 'bg-amber-500/10 text-amber-400 border-amber-500/20',
    muted: 'bg-gray-500/10 text-muted border-line',
  }
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] border ${tones[tone]}`}>
      {children}
    </span>
  )
}

function InfoRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex justify-between gap-4 border-b border-line/60 pb-2 last:border-0 last:pb-0">
      <span className="text-muted">{label}</span>
      <span className="text-content break-all text-right tabular-nums">{value}</span>
    </div>
  )
}
