import type { AppSettings } from '../types'

export const SETTINGS_STORAGE_KEY = 'anwsc-zpn.settings.v1'

export const DESYNC_MODES = [
  { value: 'fake', label: 'Fake', description: 'Поддельные TCP-пакеты' },
  { value: 'disorder', label: 'Disorder', description: 'Нарушение порядка пакетов' },
  { value: 'split', label: 'Split', description: 'Разделение пакетов' },
  { value: 'split2', label: 'Split2', description: 'Разделение по 2 байта' },
  { value: 'fake+split', label: 'Fake + Split', description: 'Комбинированный режим' },
] as const

export const VPN_PROTOCOLS = [
  { value: 'none', label: 'Не выбран', desc: 'Системный VPN-туннель не настроен' },
  { value: 'wireguard', label: 'WireGuard', desc: 'Linux: wg-quick и Polkit' },
  { value: 'ikev2', label: 'IPSec / IKEv2', desc: 'Профиль можно импортировать; подключение не реализовано' },
  { value: 'openvpn', label: 'OpenVPN', desc: 'Linux: openvpn и Polkit' },
  { value: 'softether', label: 'SoftEther', desc: 'Профиль можно импортировать; подключение не реализовано' },
  { value: 'vless-reality', label: 'VLESS Reality', desc: 'Linux: sing-box TUN; подтверждение маршрутов' },
  { value: 'trojan', label: 'Trojan', desc: 'Linux: sing-box TUN; подтверждение маршрутов' },
  { value: 'shadowsocks', label: 'Shadowsocks', desc: 'Linux: sing-box TUN; подтверждение маршрутов' },
  { value: 'hysteria2', label: 'Hysteria2', desc: 'Linux: sing-box TUN; подтверждение маршрутов' },
  { value: 'amneziawg', label: 'AmneziaWG', desc: 'Linux: awg-quick и Polkit' },
  { value: 'xray', label: 'Xray', desc: 'Профиль можно хранить; системный туннель не поддерживается' },
] as const

export const DEFAULT_SETTINGS: AppSettings = {
  autoStart: true,
  autoReconnect: true,
  startMinimized: false,
  notifications: true,
  darkTheme: true,
  dnsOverHttps: true,
  dnsServer: 'https://1.1.1.1/dns-query',
  ipv6Support: false,
  splitTunnel: false,
  splitTunnelMode: 'exclude',
  splitTunnelCidrs: '',
  killSwitch: false,
  queueNum: 200,
  mtu: 1500,
  bufferSize: 16384,
  ttl: 8,
  desyncMode: 'fake',
  fakeSni: 'www.microsoft.com',
  ports: '443,80',
  customDomains: 'youtube.com\ndiscord.com\ninstagram.com\ntelegram.org\nlinkedin.com',
  vpnProtocol: 'none',
  grayTraffic: true,
  encryptTraffic: true,
  vpnProfileName: '',
  updateUrl: '',
  containerBackend: true,
}

export function isValidDnsServerUrl(value: string): boolean {
  try {
    const url = new URL(value)
    const host = url.hostname.replace(/^\[|\]$/g, '')
    const ipv4 = host.split('.')
    const isIpv4 =
      ipv4.length === 4 &&
      ipv4.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255)
    const isIpv6 = host.includes(':') && /^[\da-f:.]+$/i.test(host)
    return (
      url.protocol === 'https:' &&
      (isIpv4 || isIpv6) &&
      !url.username &&
      !url.password &&
      !url.search &&
      !url.hash &&
      url.pathname.startsWith('/') &&
      !/[\s\\]/.test(value)
    )
  } catch {
    return false
  }
}

const MAX_FAKE_SNI_LENGTH = 253
const MAX_PORTS_LENGTH = 512
const MAX_PORT_RANGES = 32
const MAX_CUSTOM_DOMAINS = 256
const MAX_DOMAIN_LENGTH = 253

const BOOL_KEYS = [
  'autoStart',
  'autoReconnect',
  'startMinimized',
  'notifications',
  'darkTheme',
  'dnsOverHttps',
  'ipv6Support',
  'splitTunnel',
  'grayTraffic',
  'encryptTraffic',
  'containerBackend',
] as const

const NUMBER_RANGES: Record<string, { min: number; max: number; fallback: number }> = {
  queueNum: { min: 1, max: 65535, fallback: DEFAULT_SETTINGS.queueNum },
  mtu: { min: 576, max: 9000, fallback: DEFAULT_SETTINGS.mtu },
  bufferSize: { min: 1024, max: 65536, fallback: DEFAULT_SETTINGS.bufferSize },
  ttl: { min: 1, max: 255, fallback: DEFAULT_SETTINGS.ttl },
}

function clampNumber(value: unknown, key: string): number {
  const range = NUMBER_RANGES[key]
  const parsed = typeof value === 'number' ? value : Number(value)
  if (!Number.isFinite(parsed)) return range.fallback
  return Math.min(range.max, Math.max(range.min, Math.round(parsed)))
}

export function isValidPorts(value: string): boolean {
  if (!value.trim() || value.length > MAX_PORTS_LENGTH) return false
  const parts = value.split(',')
  if (parts.length > MAX_PORT_RANGES) return false
  return parts.every((part) => {
    const trimmed = part.trim()
    if (!/^\d{1,5}(?:-\d{1,5})?$/.test(trimmed)) return false
    const [start, end] = trimmed.split('-').map(Number)
    if (!Number.isInteger(start) || start < 1 || start > 65535) return false
    if (end === undefined) return true
    return Number.isInteger(end) && end >= start && end <= 65535
  })
}

export function isValidHostname(value: string): boolean {
  const normalized = value.trim().replace(/\.$/, '')
  if (!normalized || normalized.length > MAX_DOMAIN_LENGTH) return false
  return normalized.split('.').every(
    (label) =>
      label.length > 0 &&
      label.length <= 63 &&
      !label.startsWith('-') &&
      !label.endsWith('-') &&
      /^[a-z0-9-]+$/i.test(label)
  )
}

function normalizeDomains(value: unknown): string {
  if (value === undefined) return DEFAULT_SETTINGS.customDomains
  const parts = Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string')
    : typeof value === 'string'
      ? value.split('\n')
      : []

  const domains: string[] = []
  for (const part of parts) {
    const domain = part.trim().replace(/^\./, '').replace(/\.$/, '').toLowerCase()
    if (!domain || !isValidHostname(domain) || domains.includes(domain)) continue
    domains.push(domain)
    if (domains.length >= MAX_CUSTOM_DOMAINS) break
  }
  return domains.join('\n')
}

export function normalizeSettings(input: unknown): AppSettings {
  const raw = (input && typeof input === 'object' ? input : {}) as Record<string, unknown>
  const result: AppSettings = { ...DEFAULT_SETTINGS }

  for (const key of BOOL_KEYS) {
    if (typeof raw[key] === 'boolean') result[key] = raw[key]
  }
  Object.assign(result, {
    queueNum: clampNumber(raw.queueNum, 'queueNum'),
    mtu: clampNumber(raw.mtu, 'mtu'),
    bufferSize: clampNumber(raw.bufferSize, 'bufferSize'),
    ttl: clampNumber(raw.ttl, 'ttl'),
  })

  const mode = typeof raw.desyncMode === 'string' ? raw.desyncMode : ''
  result.desyncMode = DESYNC_MODES.some((item) => item.value === mode)
    ? mode
    : DEFAULT_SETTINGS.desyncMode

  const fakeSni =
    typeof raw.fakeSni === 'string' ? raw.fakeSni.trim().replace(/\.$/, '').toLowerCase() : ''
  result.fakeSni =
    fakeSni.length <= MAX_FAKE_SNI_LENGTH && isValidHostname(fakeSni)
      ? fakeSni
      : DEFAULT_SETTINGS.fakeSni

  result.ports =
    typeof raw.ports === 'string' && isValidPorts(raw.ports)
      ? raw.ports.trim()
      : DEFAULT_SETTINGS.ports

  result.customDomains = normalizeDomains(raw.customDomains)
  result.dnsServer =
    typeof raw.dnsServer === 'string' ? raw.dnsServer.trim().slice(0, 2048) : DEFAULT_SETTINGS.dnsServer
  result.splitTunnelMode = raw.splitTunnelMode === 'include' ? 'include' : 'exclude'
  result.splitTunnelCidrs =
    typeof raw.splitTunnelCidrs === 'string' ? raw.splitTunnelCidrs.slice(0, 8192) : ''
  // Firewall state is intentionally immutable until a crash-safe owner exists.
  result.killSwitch = false

  const vpnProtocol = typeof raw.vpnProtocol === 'string' ? raw.vpnProtocol : ''
  result.vpnProtocol = VPN_PROTOCOLS.some((item) => item.value === vpnProtocol)
    ? vpnProtocol
    : DEFAULT_SETTINGS.vpnProtocol
  if (typeof raw.grayTraffic === 'boolean') result.grayTraffic = raw.grayTraffic
  if (typeof raw.encryptTraffic === 'boolean') result.encryptTraffic = raw.encryptTraffic
  result.vpnProfileName = typeof raw.vpnProfileName === 'string' ? raw.vpnProfileName.slice(0, 255) : ''
  if (result.vpnProfileName && !result.vpnProfileName.trim()) result.vpnProfileName = ''

  result.updateUrl =
    typeof raw.updateUrl === 'string' ? raw.updateUrl.trim().slice(0, 2048) : ''

  return result
}

export function loadSettings(): AppSettings {
  try {
    const raw = window.localStorage.getItem(SETTINGS_STORAGE_KEY)
    return raw ? normalizeSettings(JSON.parse(raw)) : { ...DEFAULT_SETTINGS }
  } catch {
    return { ...DEFAULT_SETTINGS }
  }
}

export function persistSettings(settings: AppSettings): void {
  try {
    window.localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(settings))
  } catch {
    // Приватный режим браузера или заполненное хранилище — работаем без сохранения.
  }
}

export function applyTheme(darkTheme: boolean): void {
  const theme = darkTheme ? 'dark' : 'light'
  document.documentElement.classList.remove('light', 'dark')
  document.documentElement.classList.add(theme)
  document.documentElement.setAttribute('data-theme', theme)
}

/** Преобразование в формат, который ожидает Tauri-команда update_config. */
export function toBackendConfig(settings: AppSettings): Record<string, unknown> {
  return {
    auto_start: settings.autoStart,
    auto_reconnect: settings.autoReconnect,
    start_minimized: settings.startMinimized,
    notifications: settings.notifications,
    dark_theme: settings.darkTheme,
    log_level: 'info',
    dns_over_https: settings.dnsOverHttps,
    dns_server: settings.dnsServer,
    ipv6_support: settings.ipv6Support,
    split_tunnel: settings.splitTunnel,
    split_tunnel_mode: settings.splitTunnelMode,
    split_tunnel_cidrs: settings.splitTunnelCidrs
      .split('\n')
      .map((cidr) => cidr.trim())
      .filter(Boolean),
    kill_switch: false,
    queue_num: settings.queueNum,
    mtu: settings.mtu,
    buffer_size: settings.bufferSize,
    ttl: settings.ttl,
    desync_mode: settings.desyncMode,
    fake_sni: settings.fakeSni,
    ports: settings.ports,
    custom_domains: settings.customDomains
      .split('\n')
      .map((domain) => domain.trim().toLowerCase())
      .filter(Boolean),
    vpn_protocol: settings.vpnProtocol,
    gray_traffic: settings.grayTraffic,
    encrypt_traffic: settings.encryptTraffic,
    vpn_profile_name: settings.vpnProfileName,
    update_url: settings.updateUrl,
    container_backend: settings.containerBackend,
  }
}

export function fromBackendConfig(raw: Record<string, unknown>): AppSettings {
  return normalizeSettings({
    autoStart: raw.auto_start,
    autoReconnect: raw.auto_reconnect,
    startMinimized: raw.start_minimized,
    notifications: raw.notifications,
    darkTheme: raw.dark_theme,
    dnsOverHttps: raw.dns_over_https,
    dnsServer: raw.dns_server,
    ipv6Support: raw.ipv6_support,
    splitTunnel: raw.split_tunnel,
    splitTunnelMode: raw.split_tunnel_mode,
    splitTunnelCidrs: Array.isArray(raw.split_tunnel_cidrs)
      ? raw.split_tunnel_cidrs.filter((cidr): cidr is string => typeof cidr === 'string').join('\n')
      : '',
    killSwitch: false,
    queueNum: raw.queue_num,
    mtu: raw.mtu,
    bufferSize: raw.buffer_size,
    ttl: raw.ttl,
    desyncMode: raw.desync_mode,
    fakeSni: raw.fake_sni,
    ports: raw.ports,
    customDomains: raw.custom_domains,
    vpnProtocol: typeof raw.vpn_protocol === 'string' ? raw.vpn_protocol : 'none',
    grayTraffic: typeof raw.gray_traffic === 'boolean' ? raw.gray_traffic : true,
    encryptTraffic: typeof raw.encrypt_traffic === 'boolean' ? raw.encrypt_traffic : true,
    vpnProfileName: typeof raw.vpn_profile_name === 'string' ? raw.vpn_profile_name : '',
    updateUrl: typeof raw.update_url === 'string' ? raw.update_url : '',
    containerBackend:
      typeof raw.container_backend === 'boolean' ? raw.container_backend : true,
  })
}
