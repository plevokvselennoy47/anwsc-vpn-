import { useCallback, useEffect, useRef, useState } from 'react'
import type {
  ConnectionTestResult,
  DetectedVpnProfile,
  LogEntry,
  LogLevel,
  NetworkInfo,
  TrafficPoint,
  VpnMetrics,
  VpnProfileMeta,
  VpnProtocolInfo,
  VpnSubscription,
  VpnSubscriptionNode,
} from '../types'
import { invoke, isTauri } from '../lib/tauri'

const EMPTY_METRICS: VpnMetrics = {
  uptimeSeconds: 0,
  uploadKbps: 0,
  downloadKbps: 0,
  packets: 0,
  bytesSent: 0,
  bytesReceived: 0,
  systemTcpConnections: 0,
}

const MAX_LOG_ENTRIES = 200
const MAX_HISTORY_POINTS = 60

interface BackendStatus {
  connected: boolean
  vpn_protocol: string
  vpn_error: string
  tunnel_interface: string | null
  uptime_seconds: number
  packets_processed: number
  bytes_sent: number
  bytes_received: number
  system_tcp_connections: number
  dns_protection?: { state: string; message: string; error?: string | null }
}

interface BackendStats {
  upload_speed_kbps: number
  download_speed_kbps: number
}

interface BackendLog {
  id: number
  time: string
  level: string
  message: string
}

interface BackendSnapshot {
  status: BackendStatus
  stats: BackendStats
  logs: BackendLog[]
}

interface BackendTestResult {
  ok: boolean
  latency_ms: number
  message: string
}

function nowTime(): string {
  return new Date().toLocaleTimeString('ru-RU', { hour12: false })
}

function mapLevel(value: string): LogLevel {
  return value === 'debug' || value === 'warn' || value === 'error' ? value : 'info'
}

function metricsFromBackend(status: BackendStatus, stats?: BackendStats | null): VpnMetrics {
  return {
    uptimeSeconds: status.uptime_seconds,
    packets: status.packets_processed,
    uploadKbps: stats?.upload_speed_kbps ?? 0,
    downloadKbps: stats?.download_speed_kbps ?? 0,
    bytesSent: status.bytes_sent ?? 0,
    bytesReceived: status.bytes_received ?? 0,
    systemTcpConnections: status.system_tcp_connections ?? 0,
  }
}

export function useVpn(configuredProtocol = 'none') {
  const backendAvailable = useRef(isTauri()).current
  const [isConnected, setIsConnected] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [metrics, setMetrics] = useState<VpnMetrics>(EMPTY_METRICS)
  const [history, setHistory] = useState<TrafficPoint[]>([])
  const [networkInfo, setNetworkInfo] = useState<NetworkInfo | null>(null)
  const [testResult, setTestResult] = useState<ConnectionTestResult | null>(null)
  const [testPending, setTestPending] = useState(false)
  const [logs, setLogs] = useState<LogEntry[]>([])
  const [vpnProtocol, setVpnProtocol] = useState<string>('none')
  const [vpnError, setVpnError] = useState<string | null>(null)
  const [dnsProtection, setDnsProtection] = useState({
    state: 'inactive',
    message: 'VPN отключён; защита DNS не активна.',
    error: null as string | null,
  })
  const [tunnelInterface, setTunnelInterface] = useState<string | null>(null)
  const [protocols, setProtocols] = useState<VpnProtocolInfo[]>([])
  const [profileMeta, setProfileMeta] = useState<VpnProfileMeta | null>(null)
  const [subscriptions, setSubscriptions] = useState<VpnSubscription[]>([])
  const idRef = useRef(0)
  const pollingRef = useRef(false)
  const lastSampleRef = useRef(0)

  const appendLogs = useCallback((entries: Array<Omit<LogEntry, 'id'>>, prefix: string) => {
    if (entries.length === 0) return
    setLogs((previous) => {
      const next = entries.map((entry) => ({
        ...entry,
        id: `${prefix}-${++idRef.current}`,
      }))
      return [...previous, ...next].slice(-MAX_LOG_ENTRIES)
    })
  }, [])

  const mergeBackendLogs = useCallback((entries: BackendLog[]) => {
    setLogs((previous) => {
      const known = new Set(previous.map((entry) => entry.id))
      const fresh = entries
        .filter((entry) => !known.has(`backend-${entry.id}`))
        .map<LogEntry>((entry) => ({
          id: `backend-${entry.id}`,
          time: entry.time,
          level: mapLevel(entry.level),
          message: entry.message,
        }))
      return [...previous, ...fresh].slice(-MAX_LOG_ENTRIES)
    })
  }, [])

  const recordHistory = useCallback((next: VpnMetrics) => {
    const now = Date.now()
    // Не дублируем точку, если ручной refresh совпал с тиком опроса.
    if (now - lastSampleRef.current < 500) return
    lastSampleRef.current = now
    setHistory((previous) => [
      ...previous,
      {
        time: nowTime(),
        upload: Number(next.uploadKbps.toFixed(1)),
        download: Number(next.downloadKbps.toFixed(1)),
      },
    ].slice(-MAX_HISTORY_POINTS))
  }, [])

  const applyBackendData = useCallback(
    (status: BackendStatus, stats?: BackendStats | null, backendLogs?: BackendLog[]) => {
      if (status) {
        const next = metricsFromBackend(status, stats)
        setIsConnected(status.connected)
        setVpnProtocol(status.vpn_protocol ?? 'none')
        setVpnError(status.vpn_error || null)
        setDnsProtection({
          state: status.dns_protection?.state ?? 'unsupported',
          message:
            status.dns_protection?.message ??
            'Бэкенд не предоставил состояние DNS-защиты; защита не подтверждена.',
          error: status.dns_protection?.error ?? null,
        })
        setTunnelInterface(status.tunnel_interface ?? null)
        setMetrics(next)
        if (status.connected) recordHistory(next)
      }
      if (backendLogs) mergeBackendLogs(backendLogs)
    },
    [mergeBackendLogs, recordHistory]
  )

  const refreshFromBackend = useCallback(async (): Promise<boolean> => {
    try {
      const snapshot = await invoke<BackendSnapshot>('get_snapshot', { limit: MAX_LOG_ENTRIES })
      if (snapshot) {
        applyBackendData(snapshot.status, snapshot.stats, snapshot.logs)
        return snapshot.status.connected
      }
    } catch {
      // Старая сборка без get_snapshot — используем отдельные команды ниже.
    }

    const [statusResult, statsResult, logsResult] = await Promise.allSettled([
      invoke<BackendStatus>('get_status'),
      invoke<BackendStats>('get_stats'),
      invoke<BackendLog[]>('get_logs', { limit: MAX_LOG_ENTRIES }),
    ])
    const status = statusResult.status === 'fulfilled' ? statusResult.value : null
    const stats = statsResult.status === 'fulfilled' ? statsResult.value : null
    const backendLogs = logsResult.status === 'fulfilled' ? logsResult.value : null
    if (status) {
      applyBackendData(status, stats, backendLogs ?? undefined)
      return status.connected
    }
    return false
  }, [applyBackendData])

  const loadNetworkInfo = useCallback(async () => {
    try {
      const info = await invoke<NetworkInfo>('get_network_info')
      setNetworkInfo(info)
    } catch (cause) {
      setNetworkInfo(null)
      if (backendAvailable) {
        setError(cause instanceof Error ? cause.message : String(cause))
      }
    }
  }, [backendAvailable])

  useEffect(() => {
    void loadNetworkInfo()
  }, [loadNetworkInfo])

  useEffect(() => {
    if (!isConnected) return
    let cancelled = false
    const tick = async () => {
      if (pollingRef.current) return
      pollingRef.current = true
      try {
        const connected = await refreshFromBackend()
        if (!connected && !cancelled) {
          setIsConnected(false)
          setError('VPN-бэкенд не подтвердил активное соединение')
        }
      } catch (cause) {
        if (!cancelled) {
          setIsConnected(false)
          setError(cause instanceof Error ? cause.message : String(cause))
        }
      } finally {
        pollingRef.current = false
      }
    }

    void tick()
    const interval = window.setInterval(() => void tick(), 1000)
    return () => {
      cancelled = true
      window.clearInterval(interval)
    }
  }, [isConnected, refreshFromBackend])

  useEffect(() => {
    if (!isConnected) return
    const interval = window.setInterval(() => void loadNetworkInfo(), 30_000)
    return () => window.clearInterval(interval)
  }, [isConnected, loadNetworkInfo])

  const connect = useCallback(async () => {
    const allowRouteChanges = [
      'vless-reality',
      'trojan',
      'shadowsocks',
      'hysteria2',
    ].includes(configuredProtocol)
    if (
      allowRouteChanges &&
      !window.confirm(
        'Подтвердите изменения для sing-box: системные маршруты IPv4 и IPv6 будут направлены через TUN согласно выбранной split-tunnel политике; DNS будет перехватываться и отправляться через proxy. При остановке приложение попросит sing-box убрать TUN и восстановить маршруты. Kill switch/firewall-правила не применяются, а доступность внешнего DNS не гарантируется. Продолжить?'
      )
    ) {
      return
    }
    setPending(true)
    setError(null)
    setTestResult(null)
    let connectionStarted = false
    try {
      if (!backendAvailable) {
        throw new Error('VPN-подключение доступно только в приложении с нативным бэкендом')
      }

      await invoke('connect_vpn', { allowRouteChanges })
      connectionStarted = true
      if (!(await refreshFromBackend())) {
        throw new Error('Бэкенд не подтвердил запуск VPN-клиента')
      }
      setIsConnected(true)
      setMetrics(EMPTY_METRICS)
      setHistory([])
      void loadNetworkInfo()
      appendLogs(
        [
          {
            time: nowTime(),
            level: 'info',
            message: 'Запуск VPN-клиента подтверждён бэкендом',
          },
        ],
        'system'
      )
    } catch (cause) {
      let message = cause instanceof Error ? cause.message : String(cause)
      if (connectionStarted) {
        try {
          await invoke('disconnect_vpn')
        } catch (cleanupError) {
          const cleanupMessage =
            cleanupError instanceof Error ? cleanupError.message : String(cleanupError)
          message = `${message}. Не удалось автоматически отключить VPN: ${cleanupMessage}`
        }
      }
      setIsConnected(false)
      setError(message)
    } finally {
      setPending(false)
    }
  }, [backendAvailable, appendLogs, configuredProtocol, loadNetworkInfo, refreshFromBackend])

  const disconnect = useCallback(async () => {
    setPending(true)
    setError(null)
    try {
      if (backendAvailable) await invoke('disconnect_vpn')
      setIsConnected(false)
      setMetrics(EMPTY_METRICS)
      appendLogs(
        [
          {
            time: nowTime(),
            level: 'info',
            message: 'Подключение отключено',
          },
        ],
        'system'
      )
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause))
    } finally {
      setPending(false)
    }
  }, [backendAvailable, appendLogs])

  const testConnection = useCallback(async () => {
    setTestPending(true)
    try {
      if (!backendAvailable) {
        setTestResult({
          ok: false,
          latency_ms: 0,
          message: 'Проверка доступна только в приложении с нативным VPN-бэкендом',
          checkedAt: nowTime(),
        })
        return
      }
      const result = await invoke<BackendTestResult>('test_connection')
      const checkedAt = nowTime()
      if (result) {
        setTestResult({ ...result, checkedAt })
      } else {
        setTestResult({
          ok: false,
          latency_ms: 0,
          message: 'Бэкенд не вернул результат проверки соединения',
          checkedAt,
        })
      }
    } catch (cause) {
      setTestResult({
        ok: false,
        latency_ms: 0,
        message: cause instanceof Error ? cause.message : String(cause),
        checkedAt: nowTime(),
      })
    } finally {
      setTestPending(false)
    }
  }, [])

  const clearLogs = useCallback(() => {
    setLogs([])
    if (backendAvailable) {
      void invoke('clear_logs').catch((cause) => {
        setError(cause instanceof Error ? cause.message : String(cause))
      })
    }
  }, [backendAvailable])

  const clearError = useCallback(() => setError(null), [])

  const selectedProtocol = protocols.find((protocol) => protocol.protocol === configuredProtocol)
  const protocolReady = Boolean(
    selectedProtocol?.supported &&
      selectedProtocol.binary_installed &&
      selectedProtocol.privilege_helper_installed
  )

  const refreshVpnProtocols = useCallback(async () => {
    if (!backendAvailable) {
      setProtocols([])
      return
    }
    try {
      const list = await invoke<VpnProtocolInfo[]>('list_vpn_protocols')
      setProtocols(list ?? [])
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause))
    }
  }, [backendAvailable, setError])

  const refreshVpnProfileMeta = useCallback(
    async (protocolOverride?: string) => {
      const protocol = protocolOverride ?? configuredProtocol ?? vpnProtocol
      if (!backendAvailable || !protocol || protocol === 'none') {
        setProfileMeta(null)
        return
      }
      if (
        subscriptions.some((subscription) =>
          subscription.nodes.some((node) => node.selected && node.protocol === protocol),
        )
      ) {
        setProfileMeta(null)
        return
      }
      try {
        const meta = await invoke<VpnProfileMeta>('get_vpn_profile_meta', { protocol })
        setProfileMeta(meta)
      } catch (cause) {
        setProfileMeta(null)
        setError(cause instanceof Error ? cause.message : String(cause))
      }
    },
    [backendAvailable, configuredProtocol, subscriptions, vpnProtocol],
  )

  const importVpnProfile = useCallback(
    async (protocol: string, profile: string) => {
      if (!backendAvailable) throw new Error('Доступ к бэкенду недоступен')
      await invoke('import_vpn_profile', { protocol, profile })
      await refreshVpnProtocols()
      await refreshVpnProfileMeta(protocol)
      setVpnError(null)
    },
    [backendAvailable, refreshVpnProtocols, refreshVpnProfileMeta],
  )

  const removeVpnProfile = useCallback(
    async (protocol: string) => {
      if (!backendAvailable) throw new Error('Доступ к бэкенду недоступен')
      await invoke('remove_vpn_profile', { protocol })
      await refreshVpnProtocols()
      await refreshVpnProfileMeta(protocol)
    },
    [backendAvailable, refreshVpnProtocols, refreshVpnProfileMeta],
  )

  const detectVpnConfig = useCallback(
    async (input: string): Promise<DetectedVpnProfile> => {
      if (!backendAvailable) throw new Error('Доступ к бэкенду недоступен')
      const result = await invoke<DetectedVpnProfile>('analyze_vpn_config', { input })
      if (!result) throw new Error('Бэкенд вернул пустой результат определения конфига')
      return result
    },
    [backendAvailable],
  )

  const fetchVpnConfig = useCallback(
    async (url: string): Promise<string> => {
      if (!backendAvailable) throw new Error('Доступ к бэкенду недоступен')
      const result = await invoke<string>('fetch_vpn_config', { url })
      if (result === null) throw new Error('Бэкенд вернул пустой ответ на запрос конфига')
      return result
    },
    [backendAvailable],
  )

  const refreshVpnSubscriptions = useCallback(async () => {
    if (!backendAvailable) {
      setSubscriptions([])
      return []
    }
    const result = await invoke<VpnSubscription[]>('list_vpn_subscriptions')
    setSubscriptions(result ?? [])
    return result ?? []
  }, [backendAvailable])

  const addVpnSubscription = useCallback(
    async (url: string, name: string) => {
      if (!backendAvailable) throw new Error('Доступ к бэкенду недоступен')
      const result = await invoke<VpnSubscription[]>('add_vpn_subscription', { url, name })
      setSubscriptions(result ?? [])
      return result ?? []
    },
    [backendAvailable],
  )

  const refreshVpnSubscription = useCallback(
    async (id: string) => {
      if (!backendAvailable) throw new Error('Доступ к бэкенду недоступен')
      try {
        const result = await invoke<VpnSubscription[]>('refresh_vpn_subscription', { id })
        setSubscriptions(result ?? [])
        return result ?? []
      } catch (cause) {
        try {
          await refreshVpnSubscriptions()
        } catch {
          // Keep the original actionable refresh error.
        }
        throw cause
      }
    },
    [backendAvailable, refreshVpnSubscriptions],
  )

  const removeVpnSubscription = useCallback(
    async (id: string) => {
      if (!backendAvailable) throw new Error('Доступ к бэкенду недоступен')
      const result = await invoke<VpnSubscription[]>('remove_vpn_subscription', { id })
      setSubscriptions(result ?? [])
    },
    [backendAvailable],
  )

  const removeVpnSubscriptionNode = useCallback(
    async (subscriptionId: string, nodeId: string) => {
      if (!backendAvailable) throw new Error('Доступ к бэкенду недоступен')
      const result = await invoke<VpnSubscription[]>('remove_vpn_subscription_node', {
        subscriptionId,
        nodeId,
      })
      setSubscriptions(result ?? [])
    },
    [backendAvailable],
  )

  const selectVpnSubscriptionNode = useCallback(
    async (subscriptionId: string, nodeId: string) => {
      if (!backendAvailable) throw new Error('Доступ к бэкенду недоступен')
      const selected = await invoke<VpnSubscriptionNode>('select_vpn_subscription_node', {
        subscriptionId,
        nodeId,
      })
      if (!selected) throw new Error('Бэкенд не вернул выбранный узел')
      await refreshVpnSubscriptions()
      await refreshVpnProtocols()
      setVpnProtocol(selected.protocol)
      return selected
    },
    [backendAvailable, refreshVpnProtocols, refreshVpnSubscriptions],
  )

  useEffect(() => {
    void refreshVpnProtocols()
  }, [refreshVpnProtocols])

  useEffect(() => {
    void refreshVpnSubscriptions().catch(() => undefined)
  }, [refreshVpnSubscriptions])

  useEffect(() => {
    void refreshVpnProfileMeta()
  }, [refreshVpnProfileMeta])

  return {
    isConnected,
    pending,
    error,
    metrics,
    history,
    networkInfo,
    testResult,
    testPending,
    logs,
    backendAvailable,
    connect,
    disconnect,
    testConnection,
    clearLogs,
    clearError,
    vpnProtocol,
    vpnError,
    dnsProtection,
    tunnelInterface,
    protocolReady,
    protocols,
    profileMeta,
    importVpnProfile,
    removeVpnProfile,
    detectVpnConfig,
    fetchVpnConfig,
    subscriptions,
    refreshVpnSubscriptions,
    addVpnSubscription,
    refreshVpnSubscription,
    removeVpnSubscription,
    removeVpnSubscriptionNode,
    selectVpnSubscriptionNode,
    refreshVpnProtocols,
    refreshVpnProfileMeta,
  }
}
