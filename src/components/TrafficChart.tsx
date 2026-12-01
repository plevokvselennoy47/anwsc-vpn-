import { memo } from 'react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { TrafficPoint } from '../types'

interface TrafficChartProps {
  data: TrafficPoint[]
  isConnected: boolean
  uploadKbps: number
  downloadKbps: number
}

function formatSpeed(value: number): string {
  if (value >= 1024) return `${(value / 1024).toFixed(2)} MB/s`
  return `${value.toFixed(1)} KB/s`
}

function TrafficChart({ data, isConnected, uploadKbps, downloadKbps }: TrafficChartProps) {
  return (
    <section className="panel rounded-2xl border border-line p-5 md:p-6 flex flex-col min-h-[320px]">
      <div className="flex items-start justify-between gap-4 mb-4">
        <div>
          <h3 className="text-sm font-semibold text-content flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-cyan-400 shadow-[0_0_12px_rgba(34,211,238,0.9)]" />
            Живой трафик
          </h3>
          <p className="text-xs text-muted mt-1">Последние 60 секунд</p>
        </div>
        <div className="text-right">
          <p className="text-xs text-muted">Сейчас</p>
          <p className="text-sm font-semibold text-content tabular-nums">
            {isConnected
              ? `↓ ${formatSpeed(downloadKbps)} · ↑ ${formatSpeed(uploadKbps)}`
              : '↓ — · ↑ —'}
          </p>
        </div>
      </div>

      <div className="flex-1 min-h-[210px]" role="img" aria-label="График входящего и исходящего трафика">
        {data.length > 1 ? (
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data} margin={{ top: 8, right: 4, left: -18, bottom: 0 }}>
              <defs>
                <linearGradient id="traffic-download" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#8b5cf6" stopOpacity={0.45} />
                  <stop offset="100%" stopColor="#8b5cf6" stopOpacity={0.02} />
                </linearGradient>
                <linearGradient id="traffic-upload" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#22d3ee" stopOpacity={0.4} />
                  <stop offset="100%" stopColor="#22d3ee" stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke="var(--line)" strokeDasharray="3 5" vertical={false} />
              <XAxis
                dataKey="time"
                tick={{ fontSize: 10, fill: 'var(--muted)' }}
                axisLine={false}
                tickLine={false}
                minTickGap={28}
                interval="preserveStartEnd"
              />
              <YAxis
                tick={{ fontSize: 10, fill: 'var(--muted)' }}
                axisLine={false}
                tickLine={false}
                width={44}
                tickFormatter={(value: number) => `${value}`}
              />
              <Tooltip
                contentStyle={{
                  background: 'var(--panel-bg)',
                  border: '1px solid var(--line)',
                  borderRadius: 12,
                  color: 'var(--content)',
                  fontSize: 12,
                  boxShadow: '0 12px 30px rgba(0,0,0,0.25)',
                }}
                labelStyle={{ color: 'var(--muted)', marginBottom: 4 }}
                formatter={(value, name) => [
                  `${Number(value).toFixed(1)} KB/s`,
                  name === 'download' ? 'Входящий' : 'Исходящий',
                ]}
              />
              <Area
                type="monotone"
                dataKey="download"
                stroke="#8b5cf6"
                strokeWidth={2}
                fill="url(#traffic-download)"
                isAnimationActive={false}
              />
              <Area
                type="monotone"
                dataKey="upload"
                stroke="#22d3ee"
                strokeWidth={2}
                fill="url(#traffic-upload)"
                isAnimationActive={false}
              />
            </AreaChart>
          </ResponsiveContainer>
        ) : (
          <div className="h-full flex items-center justify-center text-center text-muted">
            <div>
              <div className="mx-auto mb-3 h-12 w-12 rounded-2xl border border-line subtle-panel flex items-center justify-center">
                <span className="text-xl">∿</span>
              </div>
              <p className="text-sm">
                {isConnected ? 'Собираем первые точки…' : 'Подключитесь, чтобы увидеть график'}
              </p>
            </div>
          </div>
        )}
      </div>

      <div className="mt-3 flex items-center gap-5 text-[11px] text-muted">
        <span className="flex items-center gap-1.5">
          <span className="h-1.5 w-4 rounded-full bg-violet-400" />
          Входящий
        </span>
        <span className="flex items-center gap-1.5">
          <span className="h-1.5 w-4 rounded-full bg-cyan-400" />
          Исходящий
        </span>
        <span className="ml-auto tabular-nums">{data.length} точек</span>
      </div>
    </section>
  )
}

export default memo(TrafficChart)
