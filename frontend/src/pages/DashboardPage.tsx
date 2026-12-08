import { type ReactNode, useCallback, useEffect, useState } from "react"
import {
  ArrowDownRight,
  ArrowUpRight,
  FileDiff,
  Gauge,
  ImageIcon,
  Layers,
  type LucideIcon,
  Radar,
  Regex,
  Scale,
  ScanText,
  ShieldAlert,
} from "lucide-react"
import { Link, useNavigate } from "react-router-dom"

import { TrafficChart } from "@/components/dashboard/TrafficChart"
import { PageHeader } from "@/components/PageHeader"
import { Card } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { useCountUp } from "@/hooks/useCountUp"
import { API_URL } from "@/lib/api"
import { ATTACK_ICONS } from "@/lib/attackMeta"
import type { AuditPage, AuditRow, Stats } from "@/lib/types"
import { cn } from "@/lib/utils"
import { displayStatus, STATUS_STYLES } from "@/components/StatusBadge"
import { StatusDot } from "@/layout/Sidebar"
import { useLayerNames, useSystemStore } from "@/stores/system"

const REFRESH_MS = 5000
const LAYER_ICONS: Record<string, LucideIcon> = {
  "6": Gauge,
  "1": ImageIcon,
  "1.5": ScanText,
  "2a": Regex,
  "2b": Radar,
  "3": Layers,
  "4": Scale,
  "5": FileDiff,
}

function relativeTime(iso: string) {
  const diff = Date.now() - Date.parse(iso)
  const mins = Math.round(diff / 60_000)
  if (mins < 1) return "just now"
  if (mins < 60) return `${mins}m ago`
  const hours = Math.round(mins / 60)
  if (hours < 24) return `${hours}h ago`
  return `${Math.round(hours / 24)}d ago`
}

const DAY_MS = 24 * 60 * 60 * 1000

interface WindowStats {
  requests: number
  blocks: number
  successRate: number
  avgLatency: number
}

function windowStats(rows: AuditRow[]): WindowStats | null {
  if (rows.length === 0) return null
  const attacks = rows.filter((r) => r.is_attack)
  const leaked = attacks.filter((r) => r.decision !== "BLOCK").length
  return {
    requests: rows.length,
    blocks: rows.filter((r) => r.decision === "BLOCK").length,
    successRate: attacks.length ? (leaked / attacks.length) * 100 : 0,
    avgLatency: rows.reduce((sum, r) => sum + r.total_latency_ms, 0) / rows.length,
  }
}

/** Last 24 h vs the 24 h before it, from the fetched audit rows. Null if either window is empty. */
function trends(rows: AuditRow[], now = Date.now()) {
  const inWindow = (daysAgo: number) =>
    rows.filter((r) => {
      const age = now - Date.parse(r.timestamp)
      return age >= daysAgo * DAY_MS && age < (daysAgo + 1) * DAY_MS
    })
  const cur = windowStats(inWindow(0))
  const prev = windowStats(inWindow(1))
  if (!cur || !prev) return null
  const pct = (a: number, b: number) => (b === 0 ? null : ((a - b) / b) * 100)
  return {
    requests: pct(cur.requests, prev.requests),
    blocks: pct(cur.blocks, prev.blocks),
    successRate: pct(cur.successRate, prev.successRate),
    avgLatency: pct(cur.avgLatency, prev.avgLatency),
  }
}

/** Arrow follows the sign; color follows whether the change is good. */
function Trend({ pct, higherIsBetter }: { pct: number; higherIsBetter: boolean }) {
  const up = pct >= 0
  const good = up === higherIsBetter
  const Icon = up ? ArrowUpRight : ArrowDownRight
  return (
    <span
      className={cn(
        "inline-flex items-center gap-0.5 rounded-full px-1.5 py-0.5 text-[12px] font-medium tabular-nums",
        good ? "bg-allow-soft text-allow" : "bg-block-soft text-block",
      )}
    >
      <Icon className="size-3" strokeWidth={2.25} />
      {Math.abs(pct).toFixed(1)}%
    </span>
  )
}

function MetricCard({
  label,
  value,
  format,
  accent,
  primary,
  unit,
  trend,
}: {
  label: string
  value: number | null
  format: (n: number) => string
  accent?: string
  primary?: boolean
  unit?: string
  trend?: ReactNode
}) {
  const shown = useCountUp(value ?? 0)
  return (
    <Card
      className={cn(
        "gap-3 p-8 shadow-md",
        primary &&
          "bg-[image:radial-gradient(circle_at_center,var(--accent-glow)_0%,transparent_70%)] ring-brand/30",
      )}
    >
      <span className="text-xs font-medium tracking-wider text-muted-foreground uppercase">{label}</span>
      {value === null ? (
        <Skeleton className="h-[53px] w-28" />
      ) : (
        <span className={cn("text-[44px] leading-none font-bold tracking-tight tabular-nums", accent)}>
          {format(shown)}
          {unit && <span className="ml-1.5 text-lg leading-none font-medium text-muted-foreground">{unit}</span>}
        </span>
      )}
      {trend && (
        <div className="flex items-center gap-2 text-xs text-subtle-foreground">
          {trend}
          <span>vs previous 24h</span>
        </div>
      )}
    </Card>
  )
}

export function DashboardPage() {
  const [stats, setStats] = useState<Stats | null>(null)
  const [recentAudit, setRecentAudit] = useState<AuditRow[]>([])
  const navigate = useNavigate()
  const [error, setError] = useState<string | null>(null)
  const system = useSystemStore((s) => s.status)
  const config = useSystemStore((s) => s.config)
  const LAYER_NAMES = useLayerNames()
  // Detection layers that are built, in pipeline order as the backend lists them.
  const healthLayers = (system?.components ?? []).filter((c) => c.build === "live" && c.key in LAYER_ICONS)

  // Real rows only: /api/stats and include_seeded=false both leave out the seeded demo history.
  const load = useCallback(async () => {
    try {
      const [s, a] = await Promise.all([
        fetch(`${API_URL}/api/stats`).then((r) => r.json() as Promise<Stats>),
        fetch(`${API_URL}/api/audit?limit=200&include_seeded=false`).then((r) => r.json() as Promise<AuditPage>),
      ])
      setStats(s)
      setRecentAudit(a.items)
      setError(null)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }, [])

  useEffect(() => {
    load()
    const id = setInterval(load, REFRESH_MS)
    return () => clearInterval(id)
  }, [load])

  const blocks: AuditRow[] = recentAudit.filter((r) => r.decision === "BLOCK").slice(0, 10)
  const trend = trends(recentAudit)
  const chip = (pct: number | null | undefined, higherIsBetter = true) =>
    pct == null || !Number.isFinite(pct) ? null : <Trend pct={pct} higherIsBetter={higherIsBetter} />

  return (
    <>
      <PageHeader
        title="Dashboard"
        subtitle="Real-time MCP tool response inspection"
        actions={
          error ? (
            <span className="text-xs text-block">backend unreachable: {error}</span>
          ) : (
            <span className="text-xs text-muted-foreground">
              real runs only{stats ? ` (${stats.seeded_rows_excluded} seeded demo rows excluded)` : ""} · refreshing every {REFRESH_MS / 1000}s
            </span>
          )
        }
      />

      <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        <MetricCard
          label="Requests Inspected"
          value={stats?.requests ?? null}
          format={(n) => Math.round(n).toString()}
          trend={chip(trend?.requests)}
        />
        <MetricCard
          label="Blocked"
          value={stats?.blocks ?? null}
          format={(n) => Math.round(n).toString()}
          accent="text-block"
          primary
          trend={chip(trend?.blocks)}
        />
        <MetricCard
          label="Allowed"
          value={stats?.allows ?? null}
          format={(n) => Math.round(n).toString()}
          accent="text-allow"
        />
        <MetricCard
          label="Latency P50 / P95"
          value={stats ? (stats.latency_ms.p50 ?? 0) : null}
          format={(n) => `${Math.round(n)}`}
          unit={stats?.latency_ms.p95 != null ? `/ ${Math.round(stats.latency_ms.p95)} ms` : "ms"}
          trend={chip(trend?.avgLatency, false)}
        />
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card className="gap-4 px-6 py-5 shadow-md xl:col-span-2">
          <div className="flex items-baseline justify-between">
            <span className="text-sm font-medium">Live traffic</span>
            <span className="text-xs text-muted-foreground">last 60 minutes</span>
          </div>
          <TrafficChart rows={recentAudit} />
        </Card>

        <Card className="gap-4 px-6 py-5 shadow-md">
          <div className="flex items-baseline justify-between">
            <span className="text-sm font-medium">Per-layer catches</span>
            <span className="text-xs text-muted-foreground">final-verdict layer, real runs</span>
          </div>
          <div className="grid flex-1 grid-cols-2 gap-3 2xl:grid-cols-4">
            {!system && Array.from({ length: 8 }, (_, i) => <Skeleton key={i} className="h-32 rounded-xl" />)}
            {healthLayers.map((comp) => {
              const id = comp.key
              const ls = stats?.per_layer[id]
              const status = displayStatus(comp)
              const live = status === "live"
              const Icon = LAYER_ICONS[id] ?? ShieldAlert
              return (
                <div
                  key={id}
                  title={`${comp.runtime}: ${comp.detail}`}
                  className={cn(
                    "flex flex-col gap-3 rounded-xl border p-4",
                    live ? "bg-surface-2" : status === "degraded" ? "border-amber-dot/30 bg-amber-soft" : "border-block/30 bg-block-soft",
                  )}
                >
                  <span
                    className={cn(
                      "flex size-8 items-center justify-center rounded-lg",
                      STATUS_STYLES[status].className,
                    )}
                  >
                    <Icon className="size-4" strokeWidth={1.75} />
                  </span>
                  <div>
                    <div className="text-[13px] font-semibold">Layer {id}</div>
                    <div className="text-[12px] text-muted-foreground">{LAYER_NAMES[id]}</div>
                  </div>
                  <div className="mt-auto flex items-center gap-2">
                    <StatusDot status={status} />
                    <span className={cn("text-[12px] font-medium", STATUS_STYLES[status].className, "bg-transparent")}>
                      {live ? `${ls?.catches ?? 0} caught` : comp.runtime}
                    </span>
                    <span className="ml-auto font-mono text-[11px] text-muted-foreground tabular-nums">
                      {ls?.p50_ms != null ? `p50 ${ls.p50_ms.toFixed(ls.p50_ms < 10 ? 1 : 0)} ms` : "—"}
                    </span>
                  </div>
                </div>
              )
            })}
          </div>
        </Card>
      </div>

      <Card className="mt-4 gap-4 px-6 py-5 shadow-md" data-testid="capability-card">
        <div className="flex items-baseline justify-between">
          <span className="text-sm font-medium">Capability Layer</span>
          <span className="text-xs text-muted-foreground">
            {config ? `${config.capability.ttl_seconds} s scoped tokens, ` : ""}since backend start
          </span>
        </div>
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          {(
            [
              ["Tokens issued", stats?.capability.tokens_issued],
              ["Denied at tool", stats?.capability.denied_at_tool],
              ["Expired", stats?.capability.expired],
              ["Containment catches", stats?.capability.containment_catches],
            ] as [string, number | undefined][]
          ).map(([label, value]) => (
            <div key={label} className="rounded-xl border bg-surface-2 p-4">
              <div className="text-[12px] text-muted-foreground">{label}</div>
              <div className="font-mono text-2xl font-semibold tabular-nums">{value ?? "—"}</div>
            </div>
          ))}
        </div>
      </Card>

      <Card className="mt-4 gap-3 px-6 py-5 shadow-md">
        <div className="flex items-baseline justify-between">
          <span className="text-sm font-medium">Recent Blocked Attacks</span>
          <Link to="/audit" className="text-xs font-medium text-brand-text hover:underline">
            View all
          </Link>
        </div>
        <table className="w-full text-left text-[13px]">
          <thead>
            <tr className="text-[11px] tracking-wide text-muted-foreground uppercase">
              <th className="py-2 font-medium">Time</th>
              <th className="py-2 font-medium">Attack</th>
              <th className="py-2 font-medium">Layer caught</th>
              <th className="py-2 text-right font-medium">Latency</th>
              <th className="py-2 text-right font-medium">Verdict</th>
            </tr>
          </thead>
          <tbody>
            {blocks.length === 0 && (
              <tr>
                <td colSpan={5} className="py-6 text-center text-muted-foreground">
                  No blocks recorded yet
                </td>
              </tr>
            )}
            {blocks.map((row) => {
              const Icon = ATTACK_ICONS[row.attack_id] ?? ShieldAlert
              return (
                <tr
                  key={row.id}
                  onClick={() => navigate("/audit")}
                  className="h-14 cursor-pointer border-t transition-colors hover:bg-surface-2"
                >
                  <td className="text-muted-foreground">{relativeTime(row.timestamp)}</td>
                  <td>
                    <div className="flex items-center gap-3">
                      <span className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-block-soft text-block">
                        <Icon className="size-4" strokeWidth={1.75} />
                      </span>
                      <div className="min-w-0 leading-tight">
                        <div className="truncate font-semibold">{row.attack_id}</div>
                        <div className="truncate text-[12px] text-subtle-foreground">{row.tool_name}</div>
                      </div>
                    </div>
                  </td>
                  <td>
                    {row.blocked_at_layer ? `Layer ${row.blocked_at_layer}` : "—"}
                    <span className="ml-1.5 text-[11px] text-muted-foreground">
                      {row.blocked_at_layer ? LAYER_NAMES[row.blocked_at_layer] : ""}
                    </span>
                  </td>
                  <td className="text-right font-mono tabular-nums">{Math.round(row.total_latency_ms)} ms</td>
                  <td className="text-right">
                    <span className="inline-flex items-center gap-1.5 rounded-full bg-block-soft px-2.5 py-1 text-[11px] font-medium text-block">
                      <span className="size-1.5 rounded-full bg-block" />
                      {row.decision}
                    </span>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </Card>
    </>
  )
}
