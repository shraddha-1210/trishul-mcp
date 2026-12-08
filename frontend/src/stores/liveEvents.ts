import { create } from "zustand"

import type { LiveEvent } from "@/lib/types"

/** Newest-last ring buffer of /ws/live frames, kept for the whole browser session. */
export const LIVE_EVENT_CAP = 500

export interface StampedEvent extends LiveEvent {
  /** Monotonic arrival number, a stable React key and tie-breaker for equal timestamps. */
  seq: number
  /** Browser receive time, used only if the backend frame carries no `ts`. */
  received: string
}

interface LiveEventsState {
  events: StampedEvent[]
  paused: boolean
  push: (e: LiveEvent) => void
  clear: () => void
  setPaused: (paused: boolean) => void
}

let seq = 0

export const useLiveEventsStore = create<LiveEventsState>((set, get) => ({
  events: [],
  paused: false,
  push: (e) => {
    if (get().paused) return
    const next = [...get().events, { ...e, seq: ++seq, received: new Date().toISOString() }]
    set({ events: next.length > LIVE_EVENT_CAP ? next.slice(-LIVE_EVENT_CAP) : next })
  },
  clear: () => set({ events: [] }),
  setPaused: (paused) => set({ paused }),
}))
