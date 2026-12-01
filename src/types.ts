export type Page = 'dashboard' | 'settings' | 'logs' | 'install' | 'updates' | 'about'

export type LogLevel = 'info' | 'debug' | 'warn' | 'error'

export interface LogEntry {
  id: string
  time: string
  level: LogLevel
  message: string
}

export interface VpnMetrics {
  uptimeSeconds: number
  uploadKbps: number
  downloadKbps: number
  packets: number
  bytesSent: number
  bytesReceived: number
  systemTcpConnections: number
}

export interface TrafficPoint {
  time: string
  upload: number
  download: number
}

export interface NetworkInfo {
  local_ip: string
  interface: string
  gateway: string
  dns_server: string
  endpoint: string
}

export interface ConnectionTestResult {
  ok: boolean
  latency_ms: number
  message: string
  checkedAt: string
}

export type VpnProtocol =
  | 'none'
  | 'wireguard'
  | 'ikev2'
  | 'openvpn'
  | 'softether'
  | 'vless-reality'
  | 'trojan'
  | 'shadowsocks'
  | 'hysteria2'
  | 'amneziawg'
  | 'xray'

export interface VpnProtocolInfo {
  protocol: string
  profile_present: boolean
  binary_installed: boolean
  privilege_helper_installed: boolean
  supported: boolean
  runtime_version?: string | null
  tun_device_available: boolean
}

export interface VpnProfileMeta {
  protocol: string
  endpoint: string
  valid: boolean
  has_secret: boolean
  bytes: number
}

/** Метаданные конфига, который бэкенд определил и нормализовал для импорта. */
export interface DetectedVpnProfile {
  protocol: string
  name: string
  endpoint: string
  /** Нормализованный профиль; в UI не сохраняется, сразу уходит в `import_vpn_profile`. */
  content: string
  entries: number
}

export interface VpnSubscriptionNode {
  id: string
  name: string
  protocol: string
  endpoint: string
  connectable: boolean
  selected: boolean
}

export interface VpnSubscription {
  id: string
  name: string
  fetched_at: number
  rejected_entries: number
  status: 'available' | 'error' | 'expired' | string
  last_error: string | null
  selection_missing: boolean
  nodes: VpnSubscriptionNode[]
}

/** Результат проверки release-манифеста обновлений. */
export interface UpdateInfo {
  current: string
  latest: string
  available: boolean
  details: string
  /** Пустая строка — публичная ссылка на загрузку не настроена. */
  link: string
  platform: string
  channel: string
}

export interface AppSettings {
  autoStart: boolean
  autoReconnect: boolean
  startMinimized: boolean
  notifications: boolean
  darkTheme: boolean
  dnsOverHttps: boolean
  dnsServer: string
  ipv6Support: boolean
  splitTunnel: boolean
  splitTunnelMode: 'include' | 'exclude'
  splitTunnelCidrs: string
  killSwitch: boolean
  queueNum: number
  mtu: number
  bufferSize: number
  ttl: number
  desyncMode: string
  fakeSni: string
  ports: string
  customDomains: string
  vpnProtocol: string
  grayTraffic: boolean
  encryptTraffic: boolean
  vpnProfileName: string
  updateUrl: string
  containerBackend: boolean
}

/** Состояние контейнерного бэкенда, который живёт только вместе с приложением. */
export interface BackendStatus {
  enabled: boolean
  runtime_available: boolean
  runtime: string
  running: boolean
  healthy: boolean
  url: string
  message: string
}
