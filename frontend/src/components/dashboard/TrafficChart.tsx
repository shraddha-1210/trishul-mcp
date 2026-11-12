import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  type TooltipContentProps,
  XAxis,
  YAxis,
} from "recharts"
import type { NameType, ValueType } from "recharts/types/component/DefaultTooltipContent"

import type { AuditRow } from "@/lib/types"
import { useThemeStore } from "@/stores/theme"

/** Bucket the audit rows into the last 60 one-minute slots. */
export function bucketByMinute(rows: AuditRow[], now = Date.now(), minutes = 60) {
  const start = now - (minutes - 1) * 60_000
  const buckets = Array.from({ length: minutes }, (_, i) => ({
    t: start + i * 60_000,
    requests: 0,
    blocks: 0,
  }))
  for (const row of rows) {
    const ts = Date.parse(row.timestamp)
    if (Number.isNaN(ts)) continue
    const idx = Math.floor((ts - start) / 60_000)
    if (idx < 0 || idx >= minutes) continue
    buckets[idx].requests += 1
    if (row.decision === "BLOCK") buckets[idx].blocks += 1
  }
  return buckets.map((b) => ({
    ...b,
    label: new Date(b.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
  }))
}

function ChartTooltip({ active, payload }: TooltipContentProps<ValueType, NameType>) {
  if (!active || !payload?.length) return null
  const point = payload[0].payload as ReturnType<typeof bucketByMinute>[number]
  return (
    <div className="rounded-lg border border-l-2 border-[#2a2a2a] border-l-brand bg-[#171717] px-3 py-2 text-xs text-[#f5f5f5] shadow-lg">
      <div className="text-[#a0a0a0]">{new Date(point.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</div>
      <div className="mt-0.5 font-semibold tabular-nums">
        {point.requests} {point.requests === 1 ? "request" : "requests"}
      </div>
    </div>
  )
}

export function TrafficChart({ rows }: { rows: AuditRow[] }) {
  const theme = useThemeStore((s) => s.theme)
  const data = bucketByMinute(rows)
  const axis = theme === "dark" ? "#6b6b6b" : "#737373"
  const grid = theme === "dark" ? "#2a2a2a" : "#f0f0f0"
  const accent = theme === "dark" ? "#22c55e" : "#16a34a"

  return (
    <ResponsiveContainer width="100%" height={224}>
      <AreaChart data={data} margin={{ top: 4, right: 8, left: -24, bottom: 0 }}>
        <defs>
          <linearGradient id="traffic" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={accent} stopOpacity={0.4} />
            <stop offset="100%" stopColor={accent} stopOpacity={0} />
          </linearGradient>
        </defs>
        <CartesianGrid stroke={grid} vertical={false} />
        <XAxis
          dataKey="label"
          interval={11}
          tick={{ fill: axis, fontSize: 11 }}
          tickLine={false}
          axisLine={{ stroke: grid }}
        />
        <YAxis
          allowDecimals={false}
          width={44}
          tick={{ fill: axis, fontSize: 11 }}
          tickLine={false}
          axisLine={false}
        />
        <Tooltip
          content={ChartTooltip}
          cursor={{ stroke: accent, strokeWidth: 1, strokeDasharray: "4 4" }}
        />
        <Area
          type="monotone"
          dataKey="requests"
          stroke={accent}
          strokeWidth={2}
          activeDot={{ r: 4, fill: accent, stroke: "var(--surface)", strokeWidth: 2 }}
          fill="url(#traffic)"
          isAnimationActive={false}
          name="requests"
        />
      </AreaChart>
    </ResponsiveContainer>
  )
}
