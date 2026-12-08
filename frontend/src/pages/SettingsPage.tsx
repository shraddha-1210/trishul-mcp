import { useEffect, useState } from "react"

import { PageHeader } from "@/components/PageHeader"
import { Card } from "@/components/ui/card"
import { API_URL } from "@/lib/api"

type Section = Record<string, unknown>

const TITLES: Record<string, string> = {
  layer1: "Layer 1 — Media Extraction",
  layer2a: "Layer 2a — Patterns",
  layer2b: "Layer 2b — Semantic Similarity",
  layer3: "Layer 3 — Cross-Call Aggregator",
  layer4: "Layer 4 — Judge Panel",
  layer5: "Layer 5 — Schema Drift",
  layer6: "Layer 6 — Rate and Anomaly",
  capability: "Capability Layer",
  audit: "Audit Log",
}

function show(v: unknown): string {
  if (v === null || v === undefined) return "—"
  if (typeof v === "object") return Object.entries(v as Section).map(([k, x]) => `${k}: ${x}`).join(", ")
  return String(v)
}

export function SettingsPage() {
  const [cfg, setCfg] = useState<Record<string, Section> | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    fetch(`${API_URL}/api/config`)
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then(setCfg)
      .catch((e: Error) => setError(e.message))
  }, [])

  return (
    <>
      <PageHeader
        title="Settings"
        subtitle="Read-only. Values come from GET /api/config, which reads the same loaders the live layers use. Edit config/*.yaml and restart the backend to change them."
      />
      {error && <p className="text-sm text-block">backend unreachable: {error}</p>}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2" data-testid="settings-grid">
        {cfg &&
          Object.entries(cfg).map(([key, section]) => (
            <Card key={key} className="gap-3 px-6 py-5 shadow-md">
              <span className="text-sm font-medium">{TITLES[key] ?? key}</span>
              <dl className="grid grid-cols-[minmax(0,auto)_1fr] gap-x-6 gap-y-1.5 text-[13px]">
                {Object.entries(section).map(([k, v]) => (
                  <div key={k} className="contents">
                    <dt className="text-muted-foreground">{k}</dt>
                    <dd className="font-mono text-[12px] break-all">{show(v)}</dd>
                  </div>
                ))}
              </dl>
            </Card>
          ))}
      </div>
    </>
  )
}
