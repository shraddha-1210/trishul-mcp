import { create } from "zustand"

import { API_URL } from "@/lib/api"
import type { LiveConfig, SystemStatus } from "@/lib/types"

/** How often the sidebar, top bar and dashboard re-probe /api/status. */
export const STATUS_REFRESH_MS = 10_000

/**
 * Live system state shared by every page: GET /api/status (which components exist and whether
 * they are running right now) and GET /api/config (the numbers the layers actually use).
 * Polled from AppLayout; pages only read.
 */
interface SystemState {
  status: SystemStatus | null
  config: LiveConfig | null
  error: string | null
  refresh: () => Promise<void>
}

async function getJson<T>(path: string): Promise<T> {
  const r = await fetch(`${API_URL}${path}`)
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`)
  return r.json() as Promise<T>
}

/** Layer id -> short name ("2a" -> "Patterns"), from GET /api/status. Empty until it answers. */
export function useLayerNames(): Record<string, string> {
  const status = useSystemStore((s) => s.status)
  return Object.fromEntries((status?.components ?? []).map((c) => [c.key, c.name]))
}

export const useSystemStore = create<SystemState>((set) => ({
  status: null,
  config: null,
  error: null,
  refresh: async () => {
    try {
      const [status, config] = await Promise.all([
        getJson<SystemStatus>("/api/status"),
        getJson<LiveConfig>("/api/config"),
      ])
      set({ status, config, error: null })
    } catch (e) {
      // Keep the last good values on screen but say the backend stopped answering.
      set({ error: e instanceof Error ? e.message : String(e) })
    }
  },
}))
