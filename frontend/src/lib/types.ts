// Mirrors backend/schemas.py. Keep in sync when the API changes.

export type Verdict = "ALLOW" | "BLOCK"
/** Per-layer verdict. ESCALATE only comes from Layer 2b: "ambiguous, the judge decides". */
export type LayerVerdict = Verdict | "ESCALATE"

export interface LayerResult {
  layer: string // "5" | "6" | "1" | "1.5" | "2a" | "2b" | "4" | "3" | "cap"
  name: string
  verdict: LayerVerdict
  latency_ms: number
  input_text: string
  output_text: string
  reasoning: string | null
  details: Record<string, unknown>
}

export interface SimulateResponse {
  trace: LayerResult[]
  final_verdict: Verdict
  reason: string
  total_latency_ms: number
  blocked_at_layer: string | null
  attack_id: string
  tool_name: string
  timestamp: string
  audit_id: number
  source: "mcp" | "custom_text"
  forwarded: boolean
  session_id: string
  /** Which call of a multi-call attack this was, and how many it has. */
  step: number
  steps_total: number
  /** Capability token minted for the forwarded call; null when nothing was forwarded. */
  capability: {
    token_id: string
    action: string
    resource: string
    invocation_id: string
    ttl_seconds: number
    key_id: string
  } | null
  mcp_latency_ms: number | null
}

export interface AttackInfo {
  id: string
  name: string
  description: string
  severity: "critical" | "high" | "medium" | string
  tool_name: string
  status: string
  /** Calls the attack makes in one session (1 for most). */
  steps: number
}

export interface AuditRow {
  id: number
  timestamp: string
  attack_id: string
  tool_name: string
  is_attack: boolean
  decision: string
  blocked_at_layer: string | null
  total_latency_ms: number
  reason: string
  seeded: boolean
}

export interface AuditPage {
  items: AuditRow[]
  total: number
  limit: number
  offset: number
}

export interface LayerStats {
  inspected: number
  blocks: number
  avg_latency_ms: number
}

export interface CapabilityMetrics {
  tokens_issued: number
  denied_at_tool: number
  expired: number
  containment_catches: number
}

export interface Metrics {
  total_requests: number
  blocks: number
  allows: number
  attack_success_rate: number
  avg_latency_ms: number
  per_layer_stats: Record<string, LayerStats>
  capability: CapabilityMetrics
}
