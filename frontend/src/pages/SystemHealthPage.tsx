import { useCallback, useEffect, useState } from "react"

import { PageHeader } from "@/components/PageHeader"
import { displayStatus, type DisplayStatus, StatusBadge } from "@/components/StatusBadge"
import { Card } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { StatusDot } from "@/layout/Sidebar"
import { API_URL } from "@/lib/api"
import type { Stats } from "@/lib/types"
import { cn } from "@/lib/utils"
import { STATUS_REFRESH_MS, useSystemStore } from "@/stores/system"

const STATS_REFRESH_MS = 5000

function timeOf(iso: string | undefined) {
  if (!iso) return "—"
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleTimeString()
}

function SummaryTile({ label, value, status }: { label: string; value: number | string; status: DisplayStatus }) {
  return (
    <Card className="gap-2 px-6 py-5 shadow-md">
      <div className="flex items-center gap-2 text-sm text-muted-foreground">
        <StatusDot status={status} />
        {label}
      </div>
      <span className="text-3xl leading-none font-bold tabular-nums">{value}</span>
    </Card>
  )
}

/**
 * Every component's live state from GET /api/status (polled by AppLayout every 10 s),
 * plus the Capability Layer's token counters from GET /api/stats.
 */
export function SystemHealthPage() {
  const status = useSystemStore((s) => s.status)
  const statusError = useSystemStore((s) => s.error)
  const config = useSystemStore((s) => s.config)
  const [stats, setStats] = useState<Stats | null>(null)

  const loadStats = useCallback(async () => {
    try {
      const r = await fetch(`${API_URL}/api/stats`)
      if (r.ok) setStats((await r.json()) as Stats)
    } catch {
      // statusError already says the backend is unreachable
    }
  }, [])

  useEffect(() => {
    loadStats()
    const id = setInterval(loadStats, STATS_REFRESH_MS)
    return () => clearInterval(id)
  }, [loadStats])

  const comps = (status?.components ?? []).map((c) => ({ ...c, shown: displayStatus(c) }))
  const count = (...s: DisplayStatus[]) => comps.filter((c) => s.includes(c.shown)).length
  const mcp = status?.mcp_server

  return (
    <>
      <PageHeader
        title="System Health"
        subtitle={`Live state of every component, re-checked every ${STATUS_REFRESH_MS / 1000} s.`}
        actions={
          statusError ? (
            <span className="text-sm text-block">backend unreachable: {statusError}</span>
          ) : (
            <span className="text-sm text-muted-foreground">last checked {timeOf(status?.checked_at)}</span>
          )
        }
      />

      <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        <SummaryTile label="Running" value={status ? count("live") : "—"} status="live" />
        <SummaryTile label="Degraded or not wired" value={status ? count("degraded", "scaffolded") : "—"} status="degraded" />
        <SummaryTile label="Off or down" value={status ? count("down", "not_built") : "—"} status="down" />
        <Card className="gap-2 px-6 py-5 shadow-md">
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <StatusDot status={mcp ? (mcp.runtime === "ok" ? "live" : mcp.runtime === "degraded" ? "degraded" : "down") : "unknown"} />
            Mock MCP server
          </div>
          <span className="text-sm">{mcp?.detail ?? "—"}</span>
        </Card>
      </div>

      <Card className="mt-4 gap-4 px-6 py-5 shadow-md">
        <span className="text-base font-medium">Components</span>
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          {!status && Array.from({ length: 6 }, (_, i) => <Skeleton key={i} className="h-24 rounded-xl" />)}
          {comps.map((c) => (
            <div
              key={c.key}
              data-testid={`health-${c.key}`}
              className={cn(
                "flex flex-col gap-2 rounded-xl border p-4",
                c.shown === "live" ? "bg-surface-2" : c.shown === "degraded" || c.shown === "scaffolded" ? "border-amber-dot/30 bg-amber-soft" : "border-block/30 bg-block-soft",
              )}
            >
              <div className="flex items-center justify-between gap-3">
                <span className="text-sm font-semibold">{c.label}</span>
                <StatusBadge status={c.shown} className="shrink-0" />
              </div>
              <p className="text-sm text-muted-foreground">{c.detail ?? "no detail reported"}</p>
            </div>
          ))}
        </div>
      </Card>

      <Card className="mt-4 gap-4 px-6 py-5 shadow-md" data-testid="capability-card">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <span className="text-base font-medium">Capability Layer tokens</span>
          <span className="text-sm text-muted-foreground">
            {config ? `${config.capability.ttl_seconds} s single-use scoped tokens · ` : ""}counted since backend start
          </span>
        </div>
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          {(
            [
              ["Tokens issued", stats?.capability.tokens_issued, "one per forwarded tool call"],
              ["Denied at tool", stats?.capability.denied_at_tool, "calls a tool server refused (401 or 403)"],
              ["Expired", stats?.capability.expired, "denials because the token had expired"],
              ["Containment catches", stats?.capability.containment_catches, "refused calls that every detection layer had allowed"],
            ] as [string, number | undefined, string][]
          ).map(([label, value, hint]) => (
            <div key={label} className="rounded-xl border bg-surface-2 p-4">
              <div className="text-sm text-muted-foreground">{label}</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums">{value ?? "—"}</div>
              <div className="mt-1 text-xs text-muted-foreground">{hint}</div>
            </div>
          ))}
        </div>
      </Card>
    </>
  )
}
