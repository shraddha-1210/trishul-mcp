import { create } from "zustand"

import type { FloodResponse, LayerResult, LiveEvent, Verdict } from "@/lib/types"

/** One call of a running flood, filled from its /ws/live verdict frame, then its audit row. */
export interface FloodCallLive {
  call: number
  verdict: Verdict
  blockedAt: string | null
  reason: string
  totalMs: number
  auditId: number
  /** Arrival order on the socket (1 = first call to finish). */
  arrived: number
  /** From GET /api/audit/{auditId}; null until fetched. */
  trace: LayerResult[] | null
}

export interface FloodRun {
  attackId: string
  sessionId: string
  total: number
  startedAt: number
  calls: Record<number, FloodCallLive>
  /** Calls that failed outright (HTTP error from the tool server), by call number. */
  failed: Record<number, string>
  /** The POST /api/simulate/flood body, once every call has finished. */
  summary: FloodResponse | null
  error: string | null
}

interface FloodState {
  flood: FloodRun | null
  start: (attackId: string, sessionId: string, total: number) => void
  /** Called for every /ws/live frame; keeps only verdict frames of the running flood's session. */
  onEvent: (e: LiveEvent) => void
  setTrace: (call: number, trace: LayerResult[]) => void
  finish: (summary: FloodResponse) => void
  fail: (message: string) => void
  clear: () => void
}

export const useFloodStore = create<FloodState>((set, get) => ({
  flood: null,
  start: (attackId, sessionId, total) =>
    set({
      flood: { attackId, sessionId, total, startedAt: Date.now(), calls: {}, failed: {}, summary: null, error: null },
    }),
  onEvent: (e) => {
    const f = get().flood
    if (!f || e.session_id !== f.sessionId || e.step == null) return
    if (e.event === "flood_call_error") {
      set({ flood: { ...f, failed: { ...f.failed, [e.step]: e.error ?? "error" } } })
      return
    }
    if (e.event !== "verdict") return
    if (f.calls[e.step]) return
    const call: FloodCallLive = {
      call: e.step,
      verdict: e.final_verdict as Verdict,
      blockedAt: e.blocked_at_layer ?? null,
      reason: e.reason ?? "",
      totalMs: e.total_latency_ms ?? 0,
      auditId: e.audit_id as number,
      arrived: Object.keys(f.calls).length + 1,
      trace: null,
    }
    set({ flood: { ...f, calls: { ...f.calls, [e.step]: call } } })
  },
  setTrace: (n, trace) => {
    const f = get().flood
    if (!f?.calls[n]) return
    set({ flood: { ...f, calls: { ...f.calls, [n]: { ...f.calls[n], trace } } } })
  },
  finish: (summary) => {
    const f = get().flood
    if (!f || f.sessionId !== summary.session_id) return
    // Calls whose socket frame never arrived (socket down mid-flood) are taken from the POST body.
    const calls = { ...f.calls }
    let arrived = Object.keys(calls).length
    for (const c of summary.calls) {
      if (calls[c.call]) continue
      calls[c.call] = {
        call: c.call,
        verdict: c.final_verdict,
        blockedAt: c.blocked_at_layer,
        reason: c.reason,
        totalMs: c.total_latency_ms,
        auditId: c.audit_id,
        arrived: ++arrived,
        trace: null,
      }
    }
    const failed = { ...f.failed }
    for (const e of summary.errors) failed[e.call] = `HTTP ${e.status}: ${e.detail}`
    set({ flood: { ...f, calls, failed, summary } })
  },
  fail: (message) => {
    const f = get().flood
    if (f) set({ flood: { ...f, error: message } })
  },
  clear: () => set({ flood: null }),
}))
