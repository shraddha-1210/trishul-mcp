import { Link, NavLink, useLocation } from "react-router-dom"

import { Logo } from "@/components/brand/Logo"
import { cn } from "@/lib/utils"
import { type DisplayStatus, displayStatus, STATUS_STYLES } from "@/components/StatusBadge"
import { useSystemStore } from "@/stores/system"
import { MAIN_NAV, type NavItem, SYSTEM_NAV } from "./nav"

const itemBase =
  "group flex h-11 items-center gap-3 rounded-lg px-3 text-sm transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-(--sidebar-bg)"
const itemIdle = "text-muted-foreground hover:bg-surface-2 hover:text-foreground"
// Light: soft green fill + green text. Dark: raised fill, primary text; icon green in both.
const itemActive =
  "bg-(--nav-active) font-medium text-foreground [&_svg]:text-brand-text [:root:not(.dark)_&]:text-brand-text"

function SectionLabel({ children }: { children: string }) {
  return (
    <div className="mt-6 mb-2 px-3 text-xs font-medium tracking-widest text-muted-foreground uppercase">
      {children}
    </div>
  )
}

/** 8px status dot: running pulses green; every other state is a static dot in its colour. */
export function StatusDot({ status }: { status: DisplayStatus }) {
  if (status !== "live") {
    return <span aria-hidden="true" className={cn("size-2 shrink-0 rounded-full", STATUS_STYLES[status].dot)} />
  }
  return (
    <span aria-hidden="true" className="relative flex size-2 shrink-0">
      <span className="absolute inline-flex size-full animate-ping rounded-full bg-allow opacity-60" />
      <span className="relative inline-flex size-2 rounded-full bg-allow" />
    </span>
  )
}

function useIsHashActive() {
  const { pathname, hash } = useLocation()
  return (to: string) => {
    const [path, anchor] = to.split("#")
    return pathname === path && hash === `#${anchor}`
  }
}

function RouteItem({ item }: { item: NavItem }) {
  const isHashActive = useIsHashActive()
  const Icon = item.icon
  const content = (
    <>
      <Icon className="size-4 shrink-0" strokeWidth={1.75} />
      <span className="truncate">{item.label}</span>
    </>
  )
  if (item.to.includes("#")) {
    return (
      <Link to={item.to} className={cn(itemBase, isHashActive(item.to) ? itemActive : itemIdle)}>
        {content}
      </Link>
    )
  }
  return (
    <NavLink to={item.to} end className={({ isActive }) => cn(itemBase, isActive ? itemActive : itemIdle)}>
      {content}
    </NavLink>
  )
}

export function Sidebar() {
  const status = useSystemStore((s) => s.status)
  const statusError = useSystemStore((s) => s.error)
  const caps = (status?.components ?? []).map((c) => ({ status: displayStatus(c) }))
  const count = (...s: DisplayStatus[]) => caps.filter((c) => s.includes(c.status)).length

  return (
    <aside className="sticky top-0 flex h-screen w-(--sidebar-width) shrink-0 flex-col border-r bg-(--sidebar-bg)">
      <div className="flex h-(--topbar-height) items-center px-5">
        <Link
          to="/"
          aria-label="Trishul home"
          className="rounded-lg outline-none focus-visible:ring-2 focus-visible:ring-ring/60"
        >
          <Logo />
        </Link>
      </div>

      <nav className="flex flex-1 flex-col overflow-y-auto px-3 pb-6">
        <div>
          <SectionLabel>Main</SectionLabel>
          <div className="flex flex-col gap-0.5">
            {MAIN_NAV.map((item) => (
              <RouteItem key={item.to} item={item} />
            ))}
          </div>
        </div>

        <div>
          <SectionLabel>System</SectionLabel>
          <div className="flex flex-col gap-0.5">
            {SYSTEM_NAV.map((item) => (
              <RouteItem key={item.to} item={item} />
            ))}
          </div>
        </div>
      </nav>

      <Link
        to="/health"
        title={statusError ? `status unavailable: ${statusError}` : "Open System Health"}
        className="flex items-center gap-1.5 border-t px-5 py-3.5 text-xs whitespace-nowrap text-muted-foreground transition-colors hover:text-foreground"
      >
        <StatusDot status="live" />
        <span>{count("live")} running</span>
        <span className="ml-2" />
        <StatusDot status="scaffolded" />
        <span>{count("scaffolded", "degraded")} amber</span>
        <span className="ml-2" />
        <StatusDot status="not_built" />
        <span>{count("not_built", "down")} red</span>
      </Link>
    </aside>
  )
}
