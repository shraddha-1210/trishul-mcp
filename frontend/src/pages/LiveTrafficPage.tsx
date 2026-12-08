import { Pause, Play, Trash2 } from "lucide-react"
import { useMemo, useState } from "react"
import { Link } from "react-router-dom"

import { PageHeader } from "@/components/PageHeader"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { useLayerNames } from "@/stores/system"
import { cn } from "@/lib/utils"
import { LIVE_EVENT_CAP, type StampedEvent, useLiveEventsStore } from "@/stores/liveEvents"
import { useVerdictsStore } from "@/stores/verdicts"

const KINDS = ["tool_call", "layer_start", "layer_complete", "layer_skipped", "verdict", "run_error"] as const

const KIND_STYLE: Record<string, string> = {
  tool_call: "bg-surface-2 text-foreground",
  layer_start: "bg-surface-2 text-muted-foreground",
  layer_complete: "bg-surface-2 text-foreground",
  layer_skipped: "bg-surface-2 text-subtle-foreground",
  verdict: "bg-brand/10 text-brand-text",
  run_error: "bg-block-soft text-block",
}

function verdictTone(v?: string) {
  if (v === "BLOCK") return "bg-block-soft text-block"
  if (v === "ALLOW") return "bg-allow-soft text-allow"
  if (v === "ESCALATE") return "bg-amber-soft text-amber"
  return "bg-surface-2 text-muted-foreground"
}

function timeOf(e: StampedEvent) {
  const iso = e.ts ?? e.received
  const d = new Date(iso)
  return `${d.toLocaleTimeString([], { hour12: false })}.${String(d.getMilliseconds()).padStart(3, "0")}`
}

function describe(e: StampedEvent, LAYER_NAMES: Record<string, string>): string {
  const layer = e.layer ? `Layer ${e.layer}${LAYER_NAMES[e.layer] ? ` ${LAYER_NAMES[e.layer]}` : ""}` : ""
  switch (e.event) {
    case "tool_call":
      return `forwarded to ${e.tool_name ?? "tool"}`
    case "layer_start":
      return `${layer} started`
    case "layer_complete":
      return `${layer}${e.reasoning ? `: ${e.reasoning}` : ""}`
    case "layer_skipped":
      return `${layer} skipped${e.reason ? `: ${e.reason}` : ""}`
    case "verdict":
      return e.blocked_at_layer ? `blocked at Layer ${e.blocked_at_layer}: ${e.reason ?? ""}` : (e.reason ?? "allowed")
    case "run_error":
      return e.error ?? "run failed"
    default:
      return JSON.stringify(e)
  }
}

export function LiveTrafficPage() {
  const { events, paused, setPaused, clear } = useLiveEventsStore()
  const connected = useVerdictsStore((s) => s.connected)
  const layerNames = useLayerNames()
  const [hidden, setHidden] = useState<Set<string>>(new Set())

  // Time-ordered, newest first; arrival order breaks ties within one millisecond.
  const shown = useMemo(
    () =>
      events
        .filter((e) => !hidden.has(e.event))
        .slice()
        .sort((a, b) => (b.ts ?? b.received).localeCompare(a.ts ?? a.received) || b.seq - a.seq),
    [events, hidden],
  )
  const runs = new Set(events.map((e) => e.run_id).filter(Boolean)).size

  const toggle = (k: string) =>
    setHidden((h) => {
      const n = new Set(h)
      if (n.has(k)) n.delete(k)
      else n.add(k)
      return n
    })

  return (
    <>
      <PageHeader
        title="Live Traffic"
        subtitle="Every pipeline event from /ws/live as the backend sends it. Fire an attack in the Attack Simulator to see a run stream in."
        actions={
          <div className="flex items-center gap-2">
            <span className="flex items-center gap-2 text-xs text-muted-foreground">
              <span className={cn("size-1.5 rounded-full", connected ? "bg-allow" : "bg-block")} />
              {connected ? "connected" : "offline"}
            </span>
            <Button variant="outline" size="sm" onClick={() => setPaused(!paused)}>
              {paused ? <Play className="size-3.5" /> : <Pause className="size-3.5" />}
              {paused ? "Resume" : "Pause"}
            </Button>
            <Button variant="outline" size="sm" onClick={clear}>
              <Trash2 className="size-3.5" />
              Clear
            </Button>
          </div>
        }
      />

      <Card className="gap-4 px-6 py-5 shadow-md">
        <div className="flex flex-wrap items-center gap-2">
          {KINDS.map((k) => (
            <button
              key={k}
              onClick={() => toggle(k)}
              className={cn(
                "rounded-full border px-2.5 py-1 font-mono text-[11px] transition-opacity",
                KIND_STYLE[k],
                hidden.has(k) && "opacity-35 line-through",
              )}
            >
              {k}
            </button>
          ))}
          <span className="ml-auto text-xs text-muted-foreground tabular-nums">
            {events.length} events · {runs} runs · keeps last {LIVE_EVENT_CAP}
            {paused && " · paused"}
          </span>
        </div>

        <div className="max-h-[640px] overflow-y-auto rounded-xl border" data-testid="live-feed">
          <table className="w-full text-left text-[12.5px]">
            <thead className="sticky top-0 bg-card">
              <tr className="text-[11px] tracking-wide text-muted-foreground uppercase">
                <th className="px-3 py-2 font-medium">Time</th>
                <th className="px-3 py-2 font-medium">Event</th>
                <th className="px-3 py-2 font-medium">Run</th>
                <th className="px-3 py-2 font-medium">Attack</th>
                <th className="px-3 py-2 font-medium">Detail</th>
                <th className="px-3 py-2 text-right font-medium">Verdict</th>
                <th className="px-3 py-2 text-right font-medium">Latency</th>
              </tr>
            </thead>
            <tbody>
              {shown.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-3 py-12 text-center text-muted-foreground">
                    No events yet. Fire an attack from the{" "}
                    <Link to="/simulate" className="font-medium text-brand-text hover:underline">
                      Attack Simulator
                    </Link>
                    .
                  </td>
                </tr>
              )}
              {shown.map((e) => {
                const verdict = e.event === "verdict" ? e.final_verdict : e.event === "layer_skipped" ? "SKIPPED" : e.verdict
                const latency = e.event === "verdict" ? e.total_latency_ms : e.latency_ms
                return (
                  <tr key={e.seq} className={cn("border-t align-top", e.event === "verdict" && "bg-surface-2/60")}>
                    <td className="px-3 py-2 font-mono whitespace-nowrap text-muted-foreground tabular-nums">{timeOf(e)}</td>
                    <td className="px-3 py-2">
                      <span className={cn("rounded px-1.5 py-0.5 font-mono text-[11px]", KIND_STYLE[e.event])}>{e.event}</span>
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-subtle-foreground">{e.run_id?.slice(0, 8) ?? "—"}</td>
                    <td className="px-3 py-2 whitespace-nowrap">{e.attack_id ?? "—"}</td>
                    <td className="max-w-[460px] px-3 py-2 text-muted-foreground">
                      <span className="line-clamp-2">{describe(e, layerNames)}</span>
                    </td>
                    <td className="px-3 py-2 text-right">
                      {verdict && (
                        <span className={cn("rounded-full px-2 py-0.5 text-[11px] font-medium", verdictTone(verdict))}>
                          {verdict}
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2 text-right font-mono whitespace-nowrap tabular-nums">
                      {latency != null ? `${latency.toFixed(latency < 10 ? 2 : 0)} ms` : ""}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  )
}
