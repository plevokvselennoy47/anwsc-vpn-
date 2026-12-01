import { useDeferredValue, useEffect, useMemo, useRef, useState } from 'react'
import Icon from './Icon'
import type { LogEntry, LogLevel } from '../types'

interface LogsProps {
  logs: LogEntry[]
  isConnected: boolean
  backendAvailable: boolean
  onClear: () => void
}

const FILTERS: Array<{ value: LogLevel | 'all'; label: string }> = [
  { value: 'all', label: 'Все' },
  { value: 'info', label: 'Info' },
  { value: 'debug', label: 'Debug' },
  { value: 'warn', label: 'Warn' },
  { value: 'error', label: 'Error' },
]

const LEVEL_COLORS: Record<LogLevel, string> = {
  info: 'text-blue-400',
  debug: 'text-muted',
  warn: 'text-yellow-400',
  error: 'text-red-400',
}

const LEVEL_BACKGROUNDS: Record<LogLevel, string> = {
  info: 'bg-blue-400/10',
  debug: 'bg-gray-400/10',
  warn: 'bg-yellow-400/10',
  error: 'bg-red-400/10',
}

export default function Logs({ logs, isConnected, backendAvailable, onClear }: LogsProps) {
  const [autoScroll, setAutoScroll] = useState(true)
  const [filter, setFilter] = useState<LogLevel | 'all'>('all')
  const [query, setQuery] = useState('')
  const deferredQuery = useDeferredValue(query.trim().toLowerCase())
  const containerRef = useRef<HTMLDivElement>(null)

  const counts = useMemo(() => {
    const result: Record<LogLevel, number> = { info: 0, debug: 0, warn: 0, error: 0 }
    for (const entry of logs) result[entry.level] += 1
    return result
  }, [logs])

  const filteredLogs = useMemo(() => {
    return logs.filter((entry) => {
      if (filter !== 'all' && entry.level !== filter) return false
      if (!deferredQuery) return true
      return entry.message.toLowerCase().includes(deferredQuery)
    })
  }, [logs, filter, deferredQuery])

  useEffect(() => {
    if (autoScroll && containerRef.current) {
      containerRef.current.scrollTop = containerRef.current.scrollHeight
    }
  }, [filteredLogs, autoScroll])

  return (
    <div className="space-y-4 h-full flex flex-col">
      <div className="panel rounded-xl border border-line p-4 flex items-center justify-between flex-wrap gap-3">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-sm text-muted">Фильтр:</span>
          {FILTERS.map(({ value, label }) => (
            <button
              key={value}
              type="button"
              onClick={() => setFilter(value)}
              aria-pressed={filter === value}
              className={`px-3 py-1 rounded-lg text-xs font-medium transition-colors ${
                filter === value
                  ? 'bg-blue-500/20 text-blue-400 border border-blue-500/30'
                  : 'subtle-panel text-muted border border-transparent hover:text-content'
              }`}
            >
              {label}
              {value !== 'all' && (
                <span className="ml-1.5 opacity-60 tabular-nums">{counts[value]}</span>
              )}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-3 flex-wrap">
          <div className="relative">
            <Icon
              name="fa-search"
              className="absolute left-2.5 top-1/2 -translate-y-1/2 text-xs text-muted"
            />
            <input
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Поиск по логам…"
              aria-label="Поиск по логам"
              className="input !py-1.5 !pl-8 !pr-3 text-xs w-48"
            />
          </div>
          <label className="flex items-center gap-2 text-sm text-muted cursor-pointer">
            <input
              type="checkbox"
              checked={autoScroll}
              onChange={(event) => setAutoScroll(event.target.checked)}
              aria-label="Автопрокрутка логов"
            />
            Автопрокрутка
          </label>
          <button
            type="button"
            onClick={onClear}
            disabled={logs.length === 0}
            className="px-3 py-1.5 bg-red-500/10 text-red-400 border border-red-500/20 rounded-lg text-xs hover:bg-red-500/20 transition-colors disabled:opacity-50"
          >
            <Icon name="fa-trash" className="mr-1 inline" />
            Очистить
          </button>
        </div>
      </div>

      <div
        ref={containerRef}
        className="flex-1 log-panel rounded-xl border border-line p-4 overflow-auto font-mono text-xs min-h-[400px]"
        role="log"
        aria-live="off"
      >
        {!isConnected && logs.length === 0 && (
          <div className="flex items-center justify-center h-full text-muted">
            <div className="text-center">
              <Icon name="fa-terminal" className="text-4xl mb-3 opacity-50" />
              <p>{backendAvailable ? 'Подключитесь для просмотра логов' : 'Логи доступны в нативном приложении'}</p>
            </div>
          </div>
        )}
        {filteredLogs.map((entry) => (
          <div
            key={entry.id}
            className={`py-0.5 px-2 rounded ${LEVEL_BACKGROUNDS[entry.level]} mb-0.5 flex items-start gap-3`}
          >
            <span className="text-muted flex-shrink-0">[{entry.time}]</span>
            <span className={`font-bold uppercase flex-shrink-0 w-12 ${LEVEL_COLORS[entry.level]}`}>
              {entry.level}
            </span>
            <span className="text-content break-all">{entry.message}</span>
          </div>
        ))}
        {isConnected && filteredLogs.length === 0 && (
          <div className="flex items-center justify-center h-full text-muted">
            <div className="text-center">
              <Icon name="fa-spinner" className="text-2xl mb-3" spin />
              <p>{query ? 'Ничего не найдено' : 'Ожидание событий…'}</p>
            </div>
          </div>
        )}
      </div>

      <div className="panel rounded-xl border border-line px-4 py-2 flex items-center justify-between text-xs text-muted">
        <span>
          Записей: {filteredLogs.length} / {logs.length}
        </span>
        <span>
          {!backendAvailable ? 'Бэкенд недоступен' : isConnected ? '● Мониторинг активен' : '○ Мониторинг неактивен'}
        </span>
      </div>
    </div>
  )
}
