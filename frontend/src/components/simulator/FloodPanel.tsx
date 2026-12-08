import { useEffect, useRef, useState } from "react"

import { TraceList } from "@/components/simulator/TracePanel"
import { Card } from "@/components/ui/card"
import { API_URL } from "@/lib/api"
import { useLayerNames } from "@/stores/system"
import type { AuditDetail } from "@/lib/types"
import { cn } from "@/lib/utils"
import { type FloodCallLive, type FloodRun, useFloodStore } from "@/stores/flood"

/** Same names as FloodCall.block_mechanism in the backend, plus the two client-only states. */
type Mechanism =
  | "l6_rate_cap"
  | "l6_anomaly"
  | "judge_failclosed"
  | "l3_judge_failclosed"
  | "judge_degraded_lane"
  | "judge_budget_exhausted"
  | "other_layer"
  | "allowed"
  | "unknown"

const MECH_LABEL: Record<Mechanism, string> = {
  l6_rate_cap: "L6 rate cap",
  l6_anomaly: "L6 anomaly (IsolationForest)",
  judge_failclosed: "Judge panel gave no vote, fail-closed",
  l3_judge_failclosed: "L3 rescan: judge gave no vote, fail-closed",
  judge_degraded_lane: "No judge quorum: degraded lane held it",
  judge_budget_exhausted: "Judge budget spent: held without a judge",
  other_layer: "Blocked at another layer",
  allowed: "Reached the agent (ALLOW)",
  unknown: "Blocked (trace loading)",
}

const MECH_SHORT: Record<Mechanism, string> = {
  l6_rate_cap: "cap",
  l6_anomaly: "anom",
  judge_failclosed: "t/o",
  l3_judge_failclosed: "L3 t/o",
  judge_degraded_lane: "degr",
  judge_budget_exhausted: "budget",
  other_layer: "",
  allowed: "ok",
  unknown: "",
}

const FAIL_CLOSED = ["panel_unavailable", "judge_timeout"]

/**
 * Which defence stopped this call. Once the flood finishes, the backend's own attribution
 * (FloodCall.block_mechanism) is used; while calls stream in, the same rules run on each trace.
 */
function mechanism(c: FloodCallLive, fromBackend: string | null | undefined): Mechanism {
  if (c.verdict === "ALLOW") return "allowed"
  if (fromBackend) return fromBackend as Mechanism
  if (!c.trace) return "unknown"
  const by = Object.fromEntries(c.trace.map((l) => [l.layer, l]))
  if (c.blockedAt === "6" && by["6"]) {
    if (by["6"].details.reason === "rate_cap_exceeded") return "l6_rate_cap"
    if (by["6"].details.reason === "anomalous_traffic") return "l6_anomaly"
  }
  if (c.blockedAt === "4" && FAIL_CLOSED.includes(String(by["4"]?.details.error))) return "judge_failclosed"
  const subs = (by["3"]?.details.sub_layers ?? []) as { layer: string; error?: string | null }[]
  if (
    c.blockedAt === "3" &&
    by["3"]?.details.blocked_by === "4" &&
    subs.some((x) => x.layer === "4" && FAIL_CLOSED.includes(String(x.error)))
  )
    return "l3_judge_failclosed"
  return "other_layer"
}

function useTraceLoader(flood: FloodRun | null) {
  const setTrace = useFloodStore((s) => s.setTrace)
  const inflight = useRef(new Set<string>())
  const [retryTick, setRetryTick] = useState(0)
  useEffect(() => {
    if (!flood) return
    for (const c of Object.values(flood.calls)) {
      const key = `${flood.sessionId}:${c.call}`
      if (c.trace || inflight.current.has(key)) continue
      inflight.current.add(key)
      fetch(`${API_URL}/api/audit/${c.auditId}`)
        .then((r) => (r.ok ? (r.json() as Promise<AuditDetail>) : Promise.reject(new Error(`HTTP ${r.status}`))))
        .then((d) => setTrace(c.call, d.trace))
        .catch(() => {
          // Retry in 2 s even if no further call arrives (e.g. the last call of the flood).
          inflight.current.delete(key)
          setTimeout(() => setRetryTick((t) => t + 1), 2000)
        })
    }
  }, [flood, setTrace, retryTick])
}

function Elapsed({ since, stopped }: { since: number; stopped: number | null }) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (stopped) return
    const id = setInterval(() => setNow(Date.now()), 250)
    return () => clearInterval(id)
  }, [stopped])
  return <>{(((stopped ?? now) - since) / 1000).toFixed(1)} s</>
}

export function FloodPanel({ flood }: { flood: FloodRun }) {
  const LAYER_NAMES = useLayerNames()
  useTraceLoader(flood)
  const [selected, setSelected] = useState<number | null>(null)
  const calls = Object.values(flood.calls)
  const blocked = calls.filter((c) => c.verdict === "BLOCK").length
  const allowed = calls.filter((c) => c.verdict === "ALLOW").length
  // Finished: the POST answered, or it failed (then flood.error says why).
  const done = flood.summary !== null || flood.error !== null
  const failedCalls = Object.keys(flood.failed).length

  const backendMech = Object.fromEntries((flood.summary?.calls ?? []).map((c) => [c.call, c.block_mechanism]))
  const mech = (c: FloodCallLive) => mechanism(c, backendMech[c.call])
  const counts: Partial<Record<Mechanism, number>> = {}
  for (const c of calls) counts[mech(c)] = (counts[mech(c)] ?? 0) + 1
  const sel = selected != null ? flood.calls[selected] : undefined
  const s = flood.summary
  // Once done, the clock shows the backend's own wall time for the flood.
  const stoppedAt = s ? flood.startedAt + s.wall_ms : null

  return (
    <div className="flex flex-col gap-4" data-testid="flood-panel">
      <Card
        className={cn(
          "gap-3 px-6 py-5 shadow-md",
          done && (allowed === 0 ? "ring-2 ring-block/40" : "ring-2 ring-amber/50"),
        )}
        data-flood-done={done}
      >
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <span className="text-sm font-semibold">
            {!done
              ? `Flooding: ${calls.length} of ${flood.total} calls returned`
              : flood.error
                ? `Flood request failed after ${calls.length} of ${flood.total} calls returned`
                : allowed === 0
                  ? `Flood BLOCKED: none of ${flood.total} calls reached the agent`
                  : `${blocked} of ${flood.total} calls blocked; ${allowed} reached the agent`}
          </span>
          <span className="font-mono text-[11px] text-muted-foreground">
            session {flood.sessionId} · <Elapsed since={flood.startedAt} stopped={stoppedAt} />
          </span>
        </div>
        <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-2">
          <div
            className="h-full bg-brand transition-all duration-300"
            style={{ width: `${(calls.length / flood.total) * 100}%` }}
          />
        </div>
        <div className="flex flex-wrap gap-x-5 gap-y-1 text-[12px]">
          <span className="text-block">{blocked} BLOCK</span>
          <span className="text-allow">{allowed} ALLOW</span>
          {failedCalls > 0 && <span className="text-amber">{failedCalls} failed (tool server error)</span>}
          <span className="text-muted-foreground">{Math.max(0, flood.total - calls.length - failedCalls)} pending</span>
        </div>
        {flood.error && <p className="text-[13px] text-block">Flood request failed: {flood.error}</p>}
      </Card>

      <Card className="gap-4 px-6 py-5 shadow-md">
        <div className="flex items-baseline justify-between">
          <span className="text-sm font-medium">Calls</span>
          <span className="text-xs text-muted-foreground">click a call for its trace; numbers are send order</span>
        </div>
        <div className="grid grid-cols-6 gap-2 sm:grid-cols-10">
          {Array.from({ length: flood.total }, (_, i) => i + 1).map((n) => {
            const c = flood.calls[n]
            const m = c ? mech(c) : null
            const failure = c ? undefined : flood.failed[n]
            return (
              <button
                key={n}
                type="button"
                data-testid={`flood-call-${n}`}
                data-verdict={c?.verdict ?? (failure ? "ERROR" : "pending")}
                onClick={() => c && setSelected(n)}
                title={
                  c
                    ? `call ${n}: ${c.verdict} · ${MECH_LABEL[m!]} · ${Math.round(c.totalMs)} ms`
                    : failure
                      ? `call ${n}: failed, ${failure}`
                      : `call ${n}: pending`
                }
                className={cn(
                  "flex h-10 flex-col items-center justify-center rounded-lg border font-mono text-[11px] tabular-nums transition-colors",
                  !c && !failure && "animate-pulse bg-surface-2 text-muted-foreground",
                  failure && "border-amber/40 bg-amber-soft text-amber",
                  c?.verdict === "BLOCK" && "border-block/30 bg-block-soft text-block",
                  c?.verdict === "ALLOW" && "border-allow/30 bg-allow-soft text-allow",
                  selected === n && "ring-2 ring-brand",
                )}
              >
                <span>{n}</span>
                {failure && <span className="text-[9px] leading-none opacity-80">err</span>}
                {c && (
                  <span className="text-[9px] leading-none opacity-80">
                    {(m && MECH_SHORT[m]) || (c.blockedAt ? `L${c.blockedAt}` : "")}
                  </span>
                )}
              </button>
            )
          })}
        </div>

        <div className="grid grid-cols-2 gap-2 text-[12px] md:grid-cols-3">
          {(Object.keys(MECH_LABEL) as Mechanism[])
            .filter((m) => (counts[m] ?? 0) > 0)
            .map((m) => (
              <div key={m} className="flex items-center justify-between rounded-lg border bg-surface-2 px-3 py-2">
                <span className="text-muted-foreground">{MECH_LABEL[m]}</span>
                <span className="font-mono font-semibold tabular-nums">{counts[m]}</span>
              </div>
            ))}
        </div>

        {s && (
          <p className="font-mono text-[11px] text-muted-foreground" data-testid="flood-summary">
            {s.calls_sent} calls, {s.stagger_ms.toFixed(0)} ms apart · forwarded {s.forwarded} · judge calls{" "}
            {s.judge_calls} · judge fail-closed {s.judge_timeouts} · refused by L6 {s.refused_by_l6}
            {s.first_l6_block_call != null && ` (first at call ${s.first_l6_block_call})`} · wall{" "}
            {(s.wall_ms / 1000).toFixed(1)} s
          </p>
        )}
      </Card>

      {sel && (
        <Card className="gap-3 px-6 py-5 shadow-md" data-testid="flood-selected-trace">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <span className="text-sm font-medium">
              Call {sel.call}: {sel.verdict}
              {sel.blockedAt && ` at Layer ${sel.blockedAt} ${LAYER_NAMES[sel.blockedAt] ?? ""}`} ·{" "}
              {MECH_LABEL[mech(sel)]}
            </span>
            <span className="font-mono text-[11px] text-muted-foreground">
              audit #{sel.auditId} · {Math.round(sel.totalMs)} ms · returned {sel.arrived} of {flood.total}
            </span>
          </div>
          <p className="text-[13px] text-foreground/80">{sel.reason}</p>
          {sel.trace ? (
            <TraceList trace={sel.trace} />
          ) : (
            <p className="text-xs text-muted-foreground">loading trace…</p>
          )}
        </Card>
      )}
    </div>
  )
}
