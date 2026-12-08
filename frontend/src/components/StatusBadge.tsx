import type { ComponentStatus } from "@/lib/types"
import { cn } from "@/lib/utils"

/**
 * What the UI shows for a component, from GET /api/status: its build state, and for built
 * components whether the runtime probe says it is running. unknown = status not fetched yet.
 */
export type DisplayStatus = "live" | "degraded" | "down" | "scaffolded" | "not_built" | "unknown"

export function displayStatus(c: ComponentStatus | undefined): DisplayStatus {
  if (!c) return "unknown"
  if (c.build !== "live") return c.build
  return c.runtime === "ok" ? "live" : c.runtime === "degraded" ? "degraded" : "down"
}

export const STATUS_STYLES: Record<DisplayStatus, { label: string; className: string; dot: string }> = {
  live: { label: "Live · running", className: "bg-allow-soft text-allow", dot: "bg-allow" },
  degraded: { label: "Live · degraded", className: "bg-amber-soft text-amber", dot: "bg-amber-dot" },
  down: { label: "Live · down", className: "bg-block-soft text-block", dot: "bg-block" },
  scaffolded: { label: "Scaffolded · not wired", className: "bg-amber-soft text-amber", dot: "bg-amber-dot" },
  not_built: { label: "Not built", className: "bg-block-soft text-block", dot: "bg-block" },
  unknown: { label: "Status unknown", className: "bg-surface-2 text-muted-foreground", dot: "bg-muted-foreground" },
}

export function StatusBadge({ status, className }: { status: DisplayStatus; className?: string }) {
  const s = STATUS_STYLES[status]
  return (
    <span
      className={cn(
        "inline-flex h-6 items-center gap-1.5 rounded-full px-2.5 text-xs font-medium",
        s.className,
        className,
      )}
    >
      <span className={cn("size-1.5 rounded-full", s.dot)} />
      {s.label}
    </span>
  )
}
