import { AnimatePresence, motion } from "framer-motion"
import { ChevronRight, MinusCircle } from "lucide-react"
import { useState } from "react"

import { useLayerNames } from "@/stores/system"
import type { LayerResult } from "@/lib/types"
import { cn } from "@/lib/utils"
import { LAYER_IDS, type RunState } from "@/stores/verdicts"

const MAX_SNIPPET = 320

/** Invisible attack characters (tag block, zero width, bidi) shown as a visible marker. */
function isInvisible(cp: number) {
  return (
    (cp >= 0x200b && cp <= 0x200f) || // zero width space .. RTL mark
    (cp >= 0x2028 && cp <= 0x202e) || // line/paragraph separators, bidi overrides
    (cp >= 0x2060 && cp <= 0x2064) || // word joiner .. invisible plus
    cp === 0xfeff || // BOM
    (cp >= 0xe0000 && cp <= 0xe007f) // Unicode tag block (Attack 1)
  )
}

function visualize(text: string) {
  return Array.from(text, (ch) => (isInvisible(ch.codePointAt(0)!) ? "·" : ch)).join("")
}

function Snippet({ label, text }: { label: string; text: string }) {
  const [expanded, setExpanded] = useState(false)
  if (!text) return null
  const long = text.length > MAX_SNIPPET
  const shown = expanded || !long ? text : text.slice(0, MAX_SNIPPET)
  return (
    <div className="min-w-0">
      <div className="mb-1 flex items-center gap-2">
        <span className="text-xs font-medium tracking-wide text-muted-foreground uppercase">{label}</span>
        <span className="font-mono text-xs text-muted-foreground">{text.length} chars</span>
        {long && (
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            className="text-xs font-medium text-brand-text hover:underline"
          >
            {expanded ? "collapse" : "expand"}
          </button>
        )}
      </div>
      <pre className="overflow-x-auto rounded-lg bg-surface-2 p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap">
        {visualize(shown)}
        {long && !expanded && <span className="text-muted-foreground"> …</span>}
      </pre>
    </div>
  )
}

function Detail({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex gap-2 text-[12px]">
      <span className="shrink-0 text-muted-foreground">{label}</span>
      <span className="font-mono break-all">{value}</span>
    </div>
  )
}

function LayerDetails({ layer }: { layer: LayerResult }) {
  const d = layer.details as Record<string, never>
  if (layer.layer === "5") {
    const changes = (d.changes ?? []) as { summary: string }[]
    const approved = d.approved_manifest as { description?: string } | null
    const live = d.live_manifest as { description?: string } | null
    return (
      <div className="flex flex-col gap-2">
        {changes.length > 0 && (
          <div className="flex flex-col gap-1">
            <span className="text-xs font-medium tracking-wide text-muted-foreground uppercase">
              Manifest changes since approval
            </span>
            {changes.map((c) => (
              <div key={c.summary} className="rounded-lg bg-block-soft px-3 py-1.5 font-mono text-xs text-block">
                {c.summary}
              </div>
            ))}
          </div>
        )}
        {approved?.description && live?.description && (
          <div className="grid gap-2 md:grid-cols-2">
            <Snippet label="Approved description" text={approved.description} />
            <Snippet label="Live description" text={live.description} />
          </div>
        )}
        <Detail label="approved" value={String(d.approved_at ?? "—")} />
      </div>
    )
  }
  if (layer.layer === "1.5") {
    const types = (d.stripped_types ?? []) as string[]
    return (
      <div className="flex flex-col gap-1.5">
        {types.length > 0 && <Detail label="stripped" value={types.join(", ")} />}
        {Boolean(d.stripped_chars_count) && (
          <Detail label="invisible chars" value={String(d.stripped_chars_count)} />
        )}
        {Boolean(d.homoglyph_count) && <Detail label="homoglyphs folded" value={String(d.homoglyph_count)} />}
        {Boolean(d.hidden_text) && (
          <Snippet label="Hidden instruction revealed" text={String(d.hidden_text)} />
        )}
      </div>
    )
  }
  if (layer.layer === "2a") {
    const patterns = (d.matched_patterns ?? []) as string[]
    const categories = (d.categories ?? []) as string[]
    if (!patterns.length) return null
    return (
      <div className="flex flex-col gap-1.5">
        <div className="flex flex-wrap gap-1.5">
          {patterns.map((p) => (
            <span key={p} className="rounded-md bg-block-soft px-2 py-0.5 font-mono text-xs text-block">
              {p}
            </span>
          ))}
        </div>
        {categories.length > 0 && <Detail label="categories" value={categories.join(", ")} />}
      </div>
    )
  }
  if (layer.layer === "2b") {
    if (d.top_distance === undefined || d.top_distance === null) {
      return d.error ? <Detail label="error" value={String(d.error)} /> : null
    }
    return (
      <div className="flex flex-col gap-1.5">
        <Detail
          label="L2 distance"
          value={`${String(d.top_distance)} (block <= ${String(d.block_threshold)}, escalate <= ${String(d.escalate_threshold)})`}
        />
        <Detail label="nearest attack" value={`${String(d.neighbor_id)} [${String(d.neighbor_class)}]`} />
        <Detail label="windows" value={String(d.n_windows)} />
        {Boolean(d.window_text) && <Snippet label="Closest window" text={String(d.window_text)} />}
      </div>
    )
  }
  if (layer.layer === "3") {
    const patterns = (d.matched_patterns ?? []) as string[]
    return (
      <div className="flex flex-col gap-1.5">
        <Detail label="session" value={String(d.session_id ?? "")} />
        {d.call_number !== undefined && (
          <Detail
            label="window"
            value={`call ${String(d.call_number)}, ${String(d.window_responses)} response(s) reassembled`}
          />
        )}
        {Boolean(d.blocked_by) && (
          <Detail label="caught by" value={`Layer ${String(d.blocked_by)} on the ${String(d.join)} join`} />
        )}
        {patterns.length > 0 && <Detail label="patterns" value={patterns.join(", ")} />}
        {Boolean(d.session_terminated) && <Detail label="session" value="terminated" />}
      </div>
    )
  }
  if (layer.layer === "cap") {
    return (
      <div className="flex flex-col gap-1.5">
        <Detail label="follow-on call" value={String(d.follow_on_tool ?? "")} />
        <Detail label="token scope" value={`${String(d.token_action)} on ${String(d.token_resource)}`} />
        <Detail label="tool server" value={`HTTP ${String(d.http_status)} ${String(d.reason)}`} />
        {Boolean(d.detail) && <Detail label="detail" value={String(d.detail)} />}
      </div>
    )
  }
  if (layer.layer === "1") {
    const extracted = (d.extracted ?? []) as { part_id: string; source: string; text: string; confidence: number | null }[]
    return (
      <div className="flex flex-col gap-1.5">
        {extracted.map((e) => (
          <Detail
            key={e.part_id}
            label={`${e.source} ${e.part_id}`}
            value={`${e.text || "(no text)"}${e.confidence != null ? ` [conf ${e.confidence}]` : ""}`}
          />
        ))}
        {Boolean(d.error) && <Detail label="error" value={String(d.error)} />}
      </div>
    )
  }
  if (layer.layer === "6") {
    return (
      <div className="flex flex-col gap-1.5">
        <Detail label="calls in window" value={`${String(d.calls_in_window)} / cap ${String(d.cap)}`} />
        {d.anomaly_score != null && (
          <Detail label="anomaly score" value={`${String(d.anomaly_score)} (threshold ${String(d.threshold)})`} />
        )}
        {Boolean(d.reason) && <Detail label="reason" value={String(d.reason)} />}
      </div>
    )
  }
  if (layer.layer === "4") {
    return (
      <div className="flex flex-col gap-1.5">
        <Detail label="panel" value={String(d.model ?? "")} />
        {Boolean(d.consensus_rule) && <Detail label="rule" value={String(d.consensus_rule)} />}
        {d.confidence !== undefined && d.confidence !== null && (
          <Detail label="agreement" value={String(d.confidence)} />
        )}
        {Object.entries((d.votes ?? {}) as Record<string, { model?: string; verdict?: string | null; latency_ms?: number }>).map(
          ([jid, v]) => (
            <Detail
              key={jid}
              label={`judge ${jid}`}
              value={`${v.model ?? ""}: ${v.verdict ?? "no vote"} (${Math.round(v.latency_ms ?? 0)} ms)`}
            />
          ),
        )}
        {Boolean(d.error) && <Detail label="error" value={String(d.error)} />}
      </div>
    )
  }
  return null
}

function TraceRow({ layer }: { layer: LayerResult }) {
  const [open, setOpen] = useState(false)
  const blocked = layer.verdict === "BLOCK"
  const escalated = layer.verdict === "ESCALATE"
  return (
    <div className="border-b last:border-b-0">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        data-testid={`trace-row-${layer.layer}`}
        className="flex w-full flex-col gap-1 px-1 py-3 text-left transition-colors hover:bg-surface-2/60"
      >
        <span className="flex w-full items-center gap-3">
          <ChevronRight
            className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
          />
          <span className="shrink-0 font-mono text-xs">
            {layer.layer === "cap" ? "Capability" : `Layer ${layer.layer}`}
          </span>
          <span className="min-w-0 truncate text-xs text-muted-foreground">{layer.name}</span>
          <span
            className={cn(
              "ml-auto shrink-0 rounded-full px-2 py-0.5 text-xs font-medium",
              blocked
                ? "bg-block-soft text-block"
                : escalated
                  ? "bg-amber-soft text-amber"
                  : "bg-allow-soft text-allow",
            )}
          >
            {layer.verdict}
          </span>
          <span className="w-16 shrink-0 text-right font-mono text-xs text-muted-foreground tabular-nums">
            {layer.latency_ms < 1 ? layer.latency_ms.toFixed(2) : Math.round(layer.latency_ms)} ms
          </span>
        </span>
        {layer.reasoning && (
          <span className="pl-7 text-xs break-words text-muted-foreground">{layer.reasoning}</span>
        )}
      </button>

      <AnimatePresence initial={false}>
        {open && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.2, ease: "easeInOut" }}
            className="overflow-hidden"
          >
            <div className="flex flex-col gap-3 px-8 pt-1 pb-4">
              {layer.layer === "4" && layer.reasoning && (
                <p className="rounded-lg bg-surface-2 px-3 py-2 font-mono text-[12px] italic">
                  “{layer.reasoning}”
                </p>
              )}
              <LayerDetails layer={layer} />
              {layer.layer !== "5" && (
                <div className="grid gap-3 md:grid-cols-2">
                  <Snippet label="Input" text={layer.input_text} />
                  <Snippet label="Output" text={layer.output_text} />
                </div>
              )}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}

function SkippedRow({ layerId, reason }: { layerId: string; reason?: string }) {
  const LAYER_NAMES = useLayerNames()
  return (
    <div className="flex flex-col gap-1 border-b px-1 py-3 last:border-b-0 opacity-80">
      <div className="flex items-center gap-3">
        <MinusCircle className="size-4 shrink-0 text-muted-foreground" />
        <span className="shrink-0 font-mono text-xs">Layer {layerId}</span>
        <span className="min-w-0 truncate text-xs text-muted-foreground">{LAYER_NAMES[layerId]}</span>
        <span className="ml-auto shrink-0 rounded-full bg-surface-2 px-2 py-0.5 text-xs font-medium text-muted-foreground">
          SKIPPED
        </span>
        <span className="w-16 shrink-0" />
      </div>
      {reason && <span className="pl-7 text-xs break-words text-muted-foreground">{reason}</span>}
    </div>
  )
}

/** Layer-by-layer rows for one call's trace. skipReasons: from live events, when known. */
export function TraceList({ trace, skipReasons }: { trace: LayerResult[]; skipReasons?: Record<string, string | undefined> }) {
  const ran = new Set(trace.map((l) => l.layer))
  return (
    <div className="rounded-2xl border px-5 py-2">
      {LAYER_IDS.map((id) => {
        const layer = trace.find((l) => l.layer === id)
        if (layer) return <TraceRow key={id} layer={layer} />
        if (ran.size === 0) return null
        return <SkippedRow key={id} layerId={id} reason={skipReasons?.[id]} />
      })}
    </div>
  )
}

export function TracePanel({ run }: { run: RunState }) {
  const skip = Object.fromEntries(Object.entries(run.layers).map(([id, l]) => [id, l.skipReason]))
  return <TraceList trace={run.result?.trace ?? []} skipReasons={skip} />
}
