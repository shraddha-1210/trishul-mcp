import { Bell, Moon, Search, Sun, User } from "lucide-react"
import { useState } from "react"
import { useLocation, useNavigate } from "react-router-dom"

import { Button } from "@/components/ui/button"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useThemeStore } from "@/stores/theme"
import { CAPABILITIES, MAIN_NAV, PAGE_TITLES, SYSTEM_NAV } from "./nav"

// Jump targets for the search box: every sidebar destination, matched by label.
const TARGETS = [...MAIN_NAV, ...CAPABILITIES, ...SYSTEM_NAV].map((i) => ({ label: i.label, to: i.to }))

export function TopBar() {
  const { pathname } = useLocation()
  const navigate = useNavigate()
  const theme = useThemeStore((s) => s.theme)
  const toggle = useThemeStore((s) => s.toggle)
  const next = theme === "dark" ? "light" : "dark"
  const [query, setQuery] = useState("")

  const jump = () => {
    const q = query.trim().toLowerCase()
    const hit = q && TARGETS.find((t) => t.label.toLowerCase().includes(q))
    if (hit) {
      navigate(hit.to)
      setQuery("")
    }
  }

  return (
    <header className="sticky top-0 z-20 grid h-(--topbar-height) grid-cols-[1fr_minmax(0,28rem)_1fr] items-center gap-4 border-b bg-background/80 px-8 backdrop-blur-md">
      <div className="flex items-center gap-2 text-sm">
        <span className="text-muted-foreground">Trishul</span>
        <span className="text-muted-foreground/50">/</span>
        <span className="font-medium">{PAGE_TITLES[pathname] ?? "Not found"}</span>
      </div>

      <label className="relative block">
        <span className="sr-only">Jump to a page or layer</span>
        <Search
          className="pointer-events-none absolute top-1/2 left-3.5 size-4 -translate-y-1/2 text-subtle-foreground"
          strokeWidth={1.75}
        />
        <input
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && jump()}
          placeholder="Jump to a page or layer"
          list="topbar-targets"
          className="h-10 w-full rounded-full border bg-surface pr-4 pl-10 text-sm transition-colors outline-none placeholder:text-subtle-foreground hover:border-border-strong focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background"
        />
        <datalist id="topbar-targets">
          {TARGETS.map((t) => (
            <option key={t.to} value={t.label} />
          ))}
        </datalist>
      </label>

      <div className="flex items-center justify-end gap-1.5">
        <Tooltip>
          <TooltipTrigger asChild>
            <Button
              variant="ghost"
              size="icon-lg"
              onClick={toggle}
              aria-label={`Switch to ${next} theme`}
              data-testid="theme-toggle"
              className="rounded-full text-muted-foreground hover:text-foreground"
            >
              {theme === "dark" ? <Sun strokeWidth={1.75} /> : <Moon strokeWidth={1.75} />}
            </Button>
          </TooltipTrigger>
          <TooltipContent>Switch to {next} theme</TooltipContent>
        </Tooltip>
        <Tooltip>
          <TooltipTrigger asChild>
            <Button
              variant="ghost"
              size="icon-lg"
              aria-label="Notifications"
              className="rounded-full text-muted-foreground hover:text-foreground"
            >
              <Bell strokeWidth={1.75} />
            </Button>
          </TooltipTrigger>
          <TooltipContent>No notifications</TooltipContent>
        </Tooltip>
        <span
          aria-label="Operator"
          className="ml-1.5 flex size-9 items-center justify-center rounded-full border bg-surface-2 text-muted-foreground"
        >
          <User className="size-4" strokeWidth={1.75} />
        </span>
      </div>
    </header>
  )
}
