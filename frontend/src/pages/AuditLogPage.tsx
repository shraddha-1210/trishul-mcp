import { ChevronLeft, ChevronRight, Link2, Link2Off, RefreshCw, ShieldCheck, ShieldX } from "lucide-react"
import { useCallback, useEffect, useState } from "react"

import { PageHeader } from "@/components/PageHeader"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { API_URL } from "@/lib/api"
import { useLayerNames } from "@/stores/system"
import type { AuditDetail, AuditPage, AuditRowChained, AuditVerify } from "@/lib/types"
import { cn } from "@/lib/utils"

const PAGE = 50

interface Filters {
  attackId: string
  decision: "" | "ALLOW" | "BLOCK"
  since: string // yyyy-mm-dd (local date input)
  until: string
  includeSeeded: boolean
}

/** Local calendar date -> UTC ISO bound for the backend's string comparison. */
function dayBound(date: string, end: boolean): string {
  const d = new Date(`${date}T${end ? "23:59:59.999" : "00:00:00.000"}`)
  return d.toISOString()
}

function VerifyBadge({ v, loading, onVerify }: { v: AuditVerify | null; loading: boolean; onVerify: () => void }) {
  const tone = !v ? "bg-surface-2 text-muted-foreground" : v.ok ? "bg-allow-soft text-allow" : "bg-block-soft text-block"
  const Icon = !v || v.ok ? ShieldCheck : ShieldX
  return (
    <div className="flex flex-wrap items-center gap-3" data-testid="hmac-badge">
      <span className={cn("inline-flex h-8 items-center gap-2 rounded-full px-3 text-[13px] font-medium", tone)}>
        <Icon className="size-4" />
        {!v
          ? "HMAC chain not verified yet"
          : v.ok
            ? `HMAC chain intact · ${v.checked} rows verified`
            : `HMAC chain BROKEN at row ${v.first_bad_id}`}
      </span>
      {v && (
        <span className="text-xs text-muted-foreground">
          {v.ok ? "" : `${v.reason}. `}
          {v.legacy_unchained > 0 && `${v.legacy_unchained} legacy rows predate the chain (not verified). `}
          key {v.key_id}
          {v.head && <> · head {v.head.slice(0, 12)}…</>}
        </span>
      )}
      <Button variant="outline" size="sm" onClick={onVerify} disabled={loading}>
        <RefreshCw className={cn("size-3.5", loading && "animate-spin")} />
        Verify now
      </Button>
    </div>
  )
}

function TraceDetail({ id }: { id: number }) {
  const LAYER_NAMES = useLayerNames()
  const [d, setD] = useState<AuditDetail | null>(null)
  const [err, setErr] = useState<string | null>(null)
  useEffect(() => {
    fetch(`${API_URL}/api/audit/${id}`)
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then(setD)
      .catch((e: Error) => setErr(e.message))
  }, [id])
  if (err) return <p className="text-xs text-block">Could not load row {id}: {err}</p>
  if (!d) return <p className="text-xs text-muted-foreground">Loading trace…</p>
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap gap-2">
        {d.trace.map((l, i) => (
          <span
            key={`${l.layer}-${i}`}
            className={cn(
              "inline-flex items-center gap-1.5 rounded-lg px-2 py-1 text-[11px] font-medium",
              l.verdict === "BLOCK" ? "bg-block-soft text-block" : l.verdict === "ESCALATE" ? "bg-amber-soft text-amber" : "bg-allow-soft text-allow",
            )}
          >
            L{l.layer} {LAYER_NAMES[l.layer] ?? l.name} · {l.verdict} · {l.latency_ms.toFixed(l.latency_ms < 10 ? 2 : 0)} ms
          </span>
        ))}
      </div>
      <p className="text-[12px] text-muted-foreground">{d.reason}</p>
      <p className="font-mono text-[10.5px] break-all text-subtle-foreground">
        prev {d.prev_hmac ?? "—"}
        <br />
        hmac {d.row_hmac ?? "— (legacy row, written before the chain)"}
      </p>
    </div>
  )
}

export function AuditLogPage() {
  const [filters, setFilters] = useState<Filters>({ attackId: "", decision: "", since: "", until: "", includeSeeded: false })
  const [offset, setOffset] = useState(0)
  const [page, setPage] = useState<AuditPage | null>(null)
  const [attackIds, setAttackIds] = useState<string[]>([])
  const [verify, setVerify] = useState<AuditVerify | null>(null)
  const [verifying, setVerifying] = useState(false)
  const [open, setOpen] = useState<number | null>(null)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    const q = new URLSearchParams({ limit: String(PAGE), offset: String(offset), include_seeded: String(filters.includeSeeded) })
    if (filters.attackId) q.set("attack_id", filters.attackId)
    if (filters.decision) q.set("decision", filters.decision)
    if (filters.since) q.set("since", dayBound(filters.since, false))
    if (filters.until) q.set("until", dayBound(filters.until, true))
    try {
      const r = await fetch(`${API_URL}/api/audit?${q}`)
      if (!r.ok) throw new Error(`HTTP ${r.status}`)
      setPage(await r.json())
      setError(null)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }, [filters, offset])

  const runVerify = useCallback(async () => {
    setVerifying(true)
    try {
      const r = await fetch(`${API_URL}/api/audit/verify`)
      if (!r.ok) throw new Error(`HTTP ${r.status}`)
      setVerify(await r.json())
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setVerifying(false)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])
  useEffect(() => {
    runVerify()
    fetch(`${API_URL}/api/audit/attack-ids`)
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`attack ids: HTTP ${r.status}`))))
      .then(setAttackIds)
      // Say so instead of showing an empty filter list as if there were no attacks.
      .catch((e: Error) => setError(e.message))
  }, [runVerify])

  const set = <K extends keyof Filters>(k: K, v: Filters[K]) => {
    setOffset(0)
    setFilters((f) => ({ ...f, [k]: v }))
  }
  const items = (page?.items ?? []) as AuditRowChained[]
  const selectCls = "h-8 rounded-lg border bg-background px-2 text-[13px]"

  return (
    <>
      <PageHeader title="Audit Log" subtitle="Every verdict the pipeline wrote, newest first. Click a row for its per-layer trace." />

      <Card className="gap-4 px-6 py-5 shadow-md">
        <VerifyBadge v={verify} loading={verifying} onVerify={runVerify} />

        <div className="flex flex-wrap items-end gap-3 border-t pt-4">
          <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
            Attack
            <select className={selectCls} value={filters.attackId} onChange={(e) => set("attackId", e.target.value)}>
              <option value="">all</option>
              {attackIds.map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
            Verdict
            <select className={selectCls} value={filters.decision} onChange={(e) => set("decision", e.target.value as Filters["decision"])}>
              <option value="">all</option>
              <option value="BLOCK">BLOCK</option>
              <option value="ALLOW">ALLOW</option>
            </select>
          </label>
          <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
            From
            <Input type="date" className="h-8 w-40" value={filters.since} onChange={(e) => set("since", e.target.value)} />
          </label>
          <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
            To
            <Input type="date" className="h-8 w-40" value={filters.until} onChange={(e) => set("until", e.target.value)} />
          </label>
          <label className="flex h-8 items-center gap-2 text-[13px]">
            <input type="checkbox" checked={filters.includeSeeded} onChange={(e) => set("includeSeeded", e.target.checked)} />
            include seeded demo history
          </label>
          <span className="ml-auto text-xs text-muted-foreground tabular-nums">
            {error ? <span className="text-block">backend unreachable: {error}</span> : page ? `${page.total} rows` : "loading…"}
          </span>
        </div>

        <table className="w-full text-left text-[13px]">
          <thead>
            <tr className="text-[11px] tracking-wide text-muted-foreground uppercase">
              <th className="py-2 font-medium">#</th>
              <th className="py-2 font-medium">Time (local)</th>
              <th className="py-2 font-medium">Attack / tool</th>
              <th className="py-2 font-medium">Layer</th>
              <th className="py-2 text-right font-medium">Latency</th>
              <th className="py-2 text-right font-medium">Verdict</th>
              <th className="py-2 text-right font-medium">Chain</th>
            </tr>
          </thead>
          <tbody>
            {page && items.length === 0 && (
              <tr>
                <td colSpan={7} className="py-10 text-center text-muted-foreground">
                  No rows match these filters
                </td>
              </tr>
            )}
            {items.map((r) => (
              <FragmentRow key={r.id} row={r} open={open === r.id} onToggle={() => setOpen(open === r.id ? null : r.id)} />
            ))}
          </tbody>
        </table>

        <div className="flex items-center justify-end gap-2">
          <Button variant="outline" size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
            <ChevronLeft className="size-3.5" /> Newer
          </Button>
          <span className="text-xs text-muted-foreground tabular-nums">
            {page && page.total > 0 ? `${offset + 1}–${Math.min(offset + PAGE, page.total)} of ${page.total}` : ""}
          </span>
          <Button variant="outline" size="sm" disabled={!page || offset + PAGE >= page.total} onClick={() => setOffset(offset + PAGE)}>
            Older <ChevronRight className="size-3.5" />
          </Button>
        </div>
      </Card>
    </>
  )
}

function FragmentRow({ row, open, onToggle }: { row: AuditRowChained; open: boolean; onToggle: () => void }) {
  const LAYER_NAMES = useLayerNames()
  const block = row.decision === "BLOCK"
  return (
    <>
      <tr onClick={onToggle} className={cn("h-12 cursor-pointer border-t transition-colors hover:bg-surface-2", open && "bg-surface-2")}>
        <td className="font-mono text-[12px] text-muted-foreground tabular-nums">{row.id}</td>
        <td className="font-mono text-[12px] whitespace-nowrap text-muted-foreground tabular-nums">
          {new Date(row.timestamp).toLocaleString([], { hour12: false })}
        </td>
        <td>
          <div className="leading-tight">
            <span className="font-semibold">{row.attack_id}</span>
            {row.seeded && <span className="ml-2 rounded bg-amber-soft px-1.5 py-0.5 text-[10px] font-medium text-amber">seeded</span>}
            <div className="text-[12px] text-subtle-foreground">{row.tool_name}</div>
          </div>
        </td>
        <td>
          {row.blocked_at_layer ? `Layer ${row.blocked_at_layer}` : "—"}
          <span className="ml-1.5 text-[11px] text-muted-foreground">{row.blocked_at_layer ? LAYER_NAMES[row.blocked_at_layer] : ""}</span>
        </td>
        <td className="text-right font-mono tabular-nums">{Math.round(row.total_latency_ms)} ms</td>
        <td className="text-right">
          <span className={cn("inline-flex rounded-full px-2.5 py-1 text-[11px] font-medium", block ? "bg-block-soft text-block" : "bg-allow-soft text-allow")}>
            {row.decision}
          </span>
        </td>
        <td className="text-right">
          {row.chained ? (
            <Link2 className="ml-auto size-4 text-allow" aria-label="chained" />
          ) : (
            <Link2Off className="ml-auto size-4 text-subtle-foreground" aria-label="legacy, not chained" />
          )}
        </td>
      </tr>
      {open && (
        <tr className="bg-surface-2">
          <td />
          <td colSpan={6} className="pt-1 pb-4">
            <TraceDetail id={row.id} />
          </td>
        </tr>
      )}
    </>
  )
}
