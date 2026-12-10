import { useEffect, useState } from "react"
import { toast } from "sonner"

import { PageHeader } from "@/components/PageHeader"
import { AttackCard } from "@/components/simulator/AttackCard"
import { FloodPanel } from "@/components/simulator/FloodPanel"
import { Pipeline } from "@/components/simulator/Pipeline"
import { TracePanel } from "@/components/simulator/TracePanel"
import { VerdictBanner } from "@/components/simulator/VerdictBanner"
import { Card } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { API_URL } from "@/lib/api"
import type { AttackInfo, FloodResponse, SimulateResponse } from "@/lib/types"
import { cn } from "@/lib/utils"
import { useAttacksStore } from "@/stores/attacks"
import { useFloodStore } from "@/stores/flood"
import { useVerdictsStore } from "@/stores/verdicts"

function ConnectionDot({ connected }: { connected: boolean }) {
  return (
    <span className="flex items-center gap-2 text-xs text-muted-foreground">
      <span
        className={cn(
          "size-1.5 rounded-full",
          connected ? "bg-allow shadow-[0_0_0_3px_var(--allow-soft)]" : "bg-block",
        )}
      />
      {connected ? "live feed connected" : "live feed offline"}
    </span>
  )
}

export function SimulatorPage() {
  const { attacks, setAttacks } = useAttacksStore()
  const { firing, run, connected, startRun, finishRun, failRun } = useVerdictsStore()
  const [loadError, setLoadError] = useState<string | null>(null)
  const flood = useFloodStore((s) => s.flood)
  const [flooding, setFlooding] = useState(false)
  const busy = firing || flooding

  useEffect(() => {
    if (attacks.length) return
    fetch(`${API_URL}/api/attacks`)
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then((data: AttackInfo[]) => setAttacks(data))
      .catch((e: Error) => setLoadError(e.message))
  }, [attacks.length, setAttacks])

  /**
   * A flood attack (mode "flood" in GET /api/attacks: denial_of_wallet) is one POST to
   * /api/simulate/flood, which fires every call concurrently in one session on the backend.
   * Each call's verdict frame arrives on /ws/live (matched by our session id) as it finishes,
   * so the grid fills in while the POST is still open.
   */
  async function fireFlood(attack: AttackInfo) {
    const sessionId = `ui-flood-${Date.now().toString(36)}`
    const { start, finish, fail } = useFloodStore.getState()
    start(attack.id, sessionId, attack.steps)
    setFlooding(true)
    try {
      const res = await fetch(`${API_URL}/api/simulate/flood`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ attack_id: attack.id, session_id: sessionId }),
      })
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`)
      const body: FloodResponse = await res.json()
      finish(body)
      const allowed = body.calls.filter((c) => c.final_verdict === "ALLOW").length
      toast.message(`Flood finished: ${body.calls_sent - allowed} of ${body.calls_sent} blocked`, {
        description: `${body.refused_by_l6} refused by Layer 6, ${body.judge_timeouts} judge fail-closed, ${allowed} reached the agent`,
      })
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e)
      fail(message)
      toast.error("Flood failed", { description: message })
    } finally {
      setFlooding(false)
    }
  }

  async function fire(attack: AttackInfo) {
    if (attack.mode === "flood") return fireFlood(attack)
    useFloodStore.getState().clear()
    // A multi-call attack (split payload) is fired call by call in one session, so Layer 3
    // sees every response. It stops at the first call that is blocked.
    const steps = attack.steps ?? 1
    const sessionId = steps > 1 ? `ui-${attack.id}-${Date.now().toString(36)}` : undefined
    for (let step = 1; step <= steps; step++) {
      startRun(attack.id)
      try {
        const res = await fetch(`${API_URL}/api/simulate`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(
            sessionId ? { attack_id: attack.id, session_id: sessionId, step } : { attack_id: attack.id },
          ),
        })
        if (!res.ok) {
          const body = await res.text()
          throw new Error(`HTTP ${res.status}: ${body.slice(0, 200)}`)
        }
        const result: SimulateResponse = await res.json()
        finishRun(result)
        if (steps > 1) {
          toast.message(`Call ${step} of ${steps}: ${result.final_verdict}`, {
            description: result.blocked_at_layer ? `blocked at ${result.blocked_at_layer}` : "allowed alone",
          })
        }
        if (result.final_verdict === "BLOCK") return
        if (step < steps) await new Promise((r) => setTimeout(r, 1200)) // let the allowed run be read
      } catch (e) {
        const message = e instanceof Error ? e.message : String(e)
        failRun(message)
        // Keep the pipeline state on screen; the toast explains what broke.
        toast.error("Simulation failed", { description: message })
        return
      }
    }
  }

  return (
    <>
      <PageHeader
        title="Attack Simulator"
        subtitle="Fire a real attack at a live MCP tool and watch every layer inspect it."
        actions={<ConnectionDot connected={connected} />}
      />

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(320px,1fr)_minmax(0,2fr)]">
        <div className="flex flex-col gap-3">
          {loadError && (
            <Card className="gap-1 px-5 py-4 text-sm shadow-md">
              <span className="font-medium text-block">Could not load attacks</span>
              <span className="text-muted-foreground">
                {loadError} — is the backend running on {API_URL}?
              </span>
            </Card>
          )}
          {!attacks.length && !loadError
            ? Array.from({ length: 4 }, (_, i) => (
                <Card key={i} className="gap-3 px-5 py-5 shadow-md">
                  <Skeleton className="h-9 w-full" />
                  <Skeleton className="h-3.5 w-3/4" />
                </Card>
              ))
            : attacks.map((attack) => (
                <AttackCard
                  key={attack.id}
                  attack={attack}
                  firing={(firing && run?.attackId === attack.id) || (flooding && flood?.attackId === attack.id)}
                  disabled={busy}
                  onFire={() => fire(attack)}
                />
              ))}
        </div>

        <div className="flex min-w-0 flex-col gap-4">
          {flood ? (
            <FloodPanel flood={flood} />
          ) : (
            <div className="flex flex-col gap-4 md:flex-row md:items-start">
              <Card className="w-full shrink-0 gap-5 px-5 py-5 shadow-md md:sticky md:top-4 md:w-[250px]">
                <div className="flex items-center justify-between gap-2">
                  <span className="shrink-0 text-sm font-medium">Pipeline</span>
                  {run && (
                    <span className="truncate font-mono text-xs text-muted-foreground" title={run.runId ?? undefined}>
                      {run.runId ? `run ${run.runId}` : "starting…"}
                    </span>
                  )}
                </div>
                <Pipeline run={run} />
              </Card>

              <div className="flex min-w-0 flex-1 flex-col gap-4">
                {run?.result ? (
                  <>
                    <VerdictBanner result={run.result} />
                    <TracePanel run={run} />
                  </>
                ) : (
                  <Card className="items-center justify-center px-6 py-14 text-sm text-muted-foreground shadow-md">
                    {firing ? "Inspecting…" : "Fire an attack to see the verdict"}
                  </Card>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </>
  )
}
