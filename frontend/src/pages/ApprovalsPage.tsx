import { useCallback, useEffect, useState } from "react"
import { toast } from "sonner"

import { PageHeader } from "@/components/PageHeader"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { API_URL } from "@/lib/api"
import { cn } from "@/lib/utils"

const REFRESH_MS = 5000
const TOKEN_KEY = "trishul-admin-token"

interface Finding {
  layer: string
  finding: string
  detail: string
  hidden_text?: string
}

interface Pending {
  tool_name: string
  manifest: { name?: string; description?: string; inputSchema?: unknown }
  hash: string
  first_seen: string
  last_seen: string
  attempts: number
  findings: Finding[]
}

interface AdminEvent {
  id: number
  timestamp: string
  actor: string
  action: string
  tool_name: string
  manifest_hash: string
  note: string
  row_hmac: string
  details: { findings?: Finding[] }
}

interface Approved {
  tool_name: string
  hash: string
  approved_at: string
}

interface SchemaState {
  trust_on_first_use: boolean
  approval_enabled: boolean
  approved_tools: Approved[]
  pending: Pending[]
  events: AdminEvent[]
  chain: { ok: boolean; checked: number; first_bad_id: number | null; reason: string | null }
}

function when(iso: string) {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString()
}

// Invisible Unicode tag characters (U+E0000..U+E007F) shown as a visible marker.
function visible(text: string) {
  return text.replace(/[\u{E0000}-\u{E007F}]+/gu, (m) => ` [${[...m].length} hidden chars] `)
}

function FindingList({ findings }: { findings: Finding[] }) {
  if (findings.length === 0)
    return <p className="text-sm text-allow">Review scan: nothing flagged by Layers 1.5, 2a or 2b.</p>
  return (
    <ul className="space-y-1.5">
      {findings.map((f, i) => (
        <li key={i} className="rounded-md bg-block-soft px-3 py-2 text-sm">
          <span className="font-semibold text-block">Layer {f.layer}</span>{" "}
          <span className="text-muted-foreground">{f.finding.replaceAll("_", " ")}:</span> {f.detail}
          {f.hidden_text && (
            <div className="mt-1 text-xs">
              hidden text revealed: <code className="font-mono">{f.hidden_text}</code>
            </div>
          )}
        </li>
      ))}
    </ul>
  )
}

function PendingCard({
  p,
  token,
  enabled,
  onDone,
}: {
  p: Pending
  token: string
  enabled: boolean
  onDone: () => void
}) {
  const [note, setNote] = useState("")
  const [busy, setBusy] = useState(false)

  const decide = async (decision: "approve" | "reject") => {
    setBusy(true)
    try {
      const r = await fetch(`${API_URL}/api/schema/pending/${encodeURIComponent(p.tool_name)}/${decision}`, {
        method: "POST",
        headers: { "content-type": "application/json", "X-Trishul-Admin-Token": token },
        body: JSON.stringify({ hash: p.hash, note }),
      })
      const body = await r.json().catch(() => ({}))
      if (!r.ok) toast.error(`${r.status}: ${body.detail ?? "request failed"}`)
      else toast.success(`${p.tool_name} ${decision === "approve" ? "approved" : "rejected"}; logged in the audit chain`)
      onDone()
    } catch (e) {
      toast.error(String(e))
    } finally {
      setBusy(false)
    }
  }

  const flagged = p.findings.length > 0
  return (
    <Card className={cn("gap-3 px-6 py-5 shadow-md", flagged && "ring-1 ring-block/40")}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <h3 className="font-mono text-base font-semibold">{p.tool_name}</h3>
        <span
          className={cn(
            "rounded-full px-2 py-0.5 text-xs font-medium",
            flagged ? "bg-block-soft text-block" : "bg-amber-soft text-amber",
          )}
        >
          {flagged ? "flagged by review scan" : "awaiting review"}
        </span>
        <span className="ml-auto text-xs text-muted-foreground">
          first seen {when(p.first_seen)} · refused {p.attempts}×
        </span>
      </div>
      <div className="text-sm">
        <div className="mb-1 text-xs text-muted-foreground">Description (as the agent would read it)</div>
        <p className="rounded-md bg-muted px-3 py-2 break-words">{visible(p.manifest.description ?? "")}</p>
      </div>
      <details className="text-sm">
        <summary className="cursor-pointer text-xs text-muted-foreground">Input schema</summary>
        <pre className="mt-1 overflow-x-auto rounded-md bg-muted px-3 py-2 text-xs">
          {JSON.stringify(p.manifest.inputSchema, null, 2)}
        </pre>
      </details>
      <FindingList findings={p.findings} />
      <div className="text-xs text-muted-foreground">
        manifest hash (BLAKE3) <code className="font-mono">{p.hash.slice(0, 24)}…</code>: the approval is
        bound to exactly this manifest
      </div>
      <div className="flex flex-col gap-2 md:flex-row md:items-center">
        <Input placeholder="Review note (optional)" value={note} onChange={(e) => setNote(e.target.value)} />
        <div className="flex shrink-0 gap-2">
          <Button disabled={!enabled || !token || busy} onClick={() => decide("approve")}>
            Approve
          </Button>
          <Button variant="destructive" disabled={!enabled || !token || busy} onClick={() => decide("reject")}>
            Reject
          </Button>
        </div>
      </div>
    </Card>
  )
}

/**
 * Layer 5 tool approvals. A tool Trishul has never seen is refused (unapproved_tool) and held here
 * until an administrator approves the exact manifest they reviewed. Decisions are HMAC-chained.
 */
export function ApprovalsPage() {
  const [state, setState] = useState<SchemaState | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [token, setToken] = useState(() => sessionStorage.getItem(TOKEN_KEY) ?? "")

  const load = useCallback(async () => {
    try {
      const r = await fetch(`${API_URL}/api/schema/pending`)
      if (!r.ok) throw new Error(`HTTP ${r.status}`)
      setState((await r.json()) as SchemaState)
      setError(null)
    } catch (e) {
      setError(String(e))
    }
  }, [])

  useEffect(() => {
    load()
    const id = setInterval(load, REFRESH_MS)
    return () => clearInterval(id)
  }, [load])

  const saveToken = (v: string) => {
    setToken(v)
    sessionStorage.setItem(TOKEN_KEY, v)
  }

  const simulate = async (variant: "poisoned" | "clean") => {
    const r = await fetch(`${API_URL}/api/schema/demo/new-tool/${variant}`, { method: "POST" })
    const body = await r.json().catch(() => ({}))
    if (r.ok) toast(`${body.tool_name}: Layer 5 ${body.verdict} (${body.status})`)
    else toast.error(`HTTP ${r.status}`)
    load()
  }

  const enabled = state?.approval_enabled ?? false

  return (
    <>
      <PageHeader
        title="Tool Approvals"
        subtitle="Layer 5 refuses any tool nobody has approved. Review what the detection layers found, then approve or reject the exact manifest."
        actions={error && <span className="text-sm text-block">backend unreachable: {error}</span>}
      />

      <div className="grid gap-4 md:grid-cols-3">
        <Card className="gap-2 px-6 py-5 shadow-md">
          <span className="text-sm text-muted-foreground">New tools</span>
          <span className={cn("text-lg font-semibold", state?.trust_on_first_use ? "text-block" : "text-allow")}>
            {state ? (state.trust_on_first_use ? "Trusted on first use" : "Held for approval") : "—"}
          </span>
          <span className="text-xs text-muted-foreground">config/layer5.yaml trust_on_first_use</span>
        </Card>
        <Card className="gap-2 px-6 py-5 shadow-md">
          <span className="text-sm text-muted-foreground">Approved tools</span>
          <span className="text-3xl leading-none font-bold tabular-nums">{state?.approved_tools.length ?? "—"}</span>
          <span className="text-xs text-muted-foreground">guarded against rug pulls by Layer 5</span>
        </Card>
        <Card className="gap-2 px-6 py-5 shadow-md">
          <span className="text-sm text-muted-foreground">Decision log (HMAC chain)</span>
          <span className={cn("text-lg font-semibold", state && !state.chain.ok ? "text-block" : "text-allow")}>
            {state ? (state.chain.ok ? `intact, ${state.chain.checked} verified` : `broken at row ${state.chain.first_bad_id}`) : "—"}
          </span>
          <span className="text-xs text-muted-foreground">same key as the audit log, separate chain</span>
        </Card>
      </div>

      <Card className="mt-4 gap-3 px-6 py-5 shadow-md">
        <div className="flex flex-col gap-3 md:flex-row md:items-center">
          <div className="flex-1">
            <div className="text-sm font-medium">Administrator token</div>
            <div className="text-xs text-muted-foreground">
              {enabled
                ? "Sent as X-Trishul-Admin-Token; kept only in this browser tab."
                : "Approvals are disabled: the backend has no TRISHUL_ADMIN_TOKEN set."}
            </div>
          </div>
          <Input
            type="password"
            className="md:w-72"
            placeholder="admin token"
            value={token}
            disabled={!enabled}
            onChange={(e) => saveToken(e.target.value)}
          />
        </div>
        <div className="flex flex-wrap items-center gap-2 border-t pt-3">
          <span className="text-xs text-muted-foreground">Demo: a tool server publishes a tool Trishul has never seen</span>
          <Button size="sm" variant="outline" onClick={() => simulate("poisoned")}>
            New poisoned tool
          </Button>
          <Button size="sm" variant="outline" onClick={() => simulate("clean")}>
            New clean tool
          </Button>
        </div>
      </Card>

      <h2 className="mt-8 mb-3 text-base font-semibold">Pending review ({state?.pending.length ?? 0})</h2>
      {state && state.pending.length === 0 && (
        <p className="text-sm text-muted-foreground">No tool is waiting. Every tool the agent can call is approved.</p>
      )}
      <div className="space-y-4">
        {state?.pending.map((p) => (
          <PendingCard key={`${p.tool_name}:${p.hash}`} p={p} token={token} enabled={enabled} onDone={load} />
        ))}
      </div>

      <h2 className="mt-8 mb-3 text-base font-semibold">Decision history</h2>
      <Card className="overflow-x-auto px-0 py-0 shadow-md">
        <table className="w-full text-sm">
          <thead className="text-left text-xs text-muted-foreground">
            <tr className="border-b">
              <th className="px-4 py-2">#</th>
              <th className="px-4 py-2">Time</th>
              <th className="px-4 py-2">Tool</th>
              <th className="px-4 py-2">Decision</th>
              <th className="px-4 py-2">By</th>
              <th className="px-4 py-2">Note</th>
              <th className="px-4 py-2">Row HMAC</th>
            </tr>
          </thead>
          <tbody>
            {state?.events.length === 0 && (
              <tr>
                <td colSpan={7} className="px-4 py-4 text-muted-foreground">
                  No decisions yet.
                </td>
              </tr>
            )}
            {state?.events.map((e) => (
              <tr key={e.id} className="border-b last:border-0">
                <td className="px-4 py-2 tabular-nums">{e.id}</td>
                <td className="px-4 py-2 whitespace-nowrap">{when(e.timestamp)}</td>
                <td className="px-4 py-2 font-mono">{e.tool_name}</td>
                <td className={cn("px-4 py-2 font-medium", e.action === "tool_reject" || e.action === "agent_revoke" ? "text-block" : "text-allow")}>
                  {e.action === "agent_register" ? "agent registered" : e.action === "agent_revoke" ? "agent revoked" : e.action === "tool_approve" ? "approved" : "rejected"}
                </td>
                <td className="px-4 py-2">{e.actor}</td>
                <td className="px-4 py-2 break-words">{e.note || "—"}</td>
                <td className="px-4 py-2 font-mono text-xs">{e.row_hmac?.slice(0, 12)}…</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </>
  )
}
