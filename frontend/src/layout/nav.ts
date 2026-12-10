import { Activity, Gauge, type LucideIcon, Radio, ScrollText, Settings, ShieldCheck, Swords } from "lucide-react"

export interface NavItem {
  label: string
  to: string
  icon: LucideIcon
}

export const MAIN_NAV: NavItem[] = [
  { label: "Dashboard", to: "/", icon: Gauge },
  { label: "Attack Simulator", to: "/simulate", icon: Swords },
  { label: "Live Traffic", to: "/live", icon: Radio },
]

export const SYSTEM_NAV: NavItem[] = [
  { label: "System Health", to: "/health", icon: Activity },
  { label: "Tool Approvals", to: "/approvals", icon: ShieldCheck },
  { label: "Audit Log", to: "/audit", icon: ScrollText },
  { label: "Settings", to: "/settings", icon: Settings },
]

// Top-bar titles, including routes that are not in the sidebar.
export const PAGE_TITLES: Record<string, string> = {
  "/": "Dashboard",
  "/simulate": "Attack Simulator",
  "/live": "Live Traffic",
  "/audit": "Audit Log",
  "/health": "System Health",
  "/approvals": "Tool Approvals",
  "/settings": "Settings",
}
