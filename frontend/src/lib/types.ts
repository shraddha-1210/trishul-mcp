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
  /** single: one call. session: `steps` calls in turn. flood: `steps` calls at once via /api/simulate/flood. */
  mode: "single" | "session" | "flood"
}

/** One call of POST /api/simulate/flood. */
export interface FloodCall {
  call: number
  final_verdict: Verdict
  blocked_at_layer: string | null
  reason: string
  forwarded: boolean
  judge_ran: boolean
  judge_error: string | null
  l6_verdict: string | null
  l6_reason: string | null
  calls_in_window: number | null
  anomaly_score: number | null
  /** What stopped the call, attributed by the backend from its trace; null for ALLOW. */
  block_mechanism: string | null
  total_latency_ms: number
  audit_id: number
}

export interface FloodError {
  call: number
  status: number
  detail: string
}

export interface FloodResponse {
  attack_id: string
  tool_name: string
  session_id: string
  calls_sent: number
  stagger_ms: number
  calls: FloodCall[]
  first_l6_block_call: number | null
  refused_by_l6: number
  forwarded: number
  judge_calls: number
  /** Calls blocked because the judge panel failed closed (Layer 4, or Layer 3's judge rescan). */
  judge_timeouts: number
  /** block_mechanism -> calls, plus "allowed". */
  mechanisms: Record<string, number>
  wall_ms: number
  /** Calls that failed outright on the tool server: no verdict, no audit row. */
  errors: FloodError[]
  shown: SimulateResponse | null
}

// ---------------------------------------------------------------- GET /api/status

export type BuildState = "live" | "scaffolded" | "not_built"
export type RuntimeState = "ok" | "degraded" | "down"

export interface ComponentStatus {
  key: string
  /** Short layer name, the same one the pipeline writes into each trace entry. */
  name: string
  label: string
  build: BuildState
  /** Probed at request time; null for components that are not built. */
  runtime: RuntimeState | null
  detail: string | null
}

export interface SystemStatus {
  components: ComponentStatus[]
  mcp_server: { runtime: RuntimeState; detail: string }
  checked_at: string
}

// ---------------------------------------------------------------- GET /api/config

export interface LiveConfig {
  layer1: { ocr_timeout_ms: number; stt_timeout_ms: number; ocr_rec_model: string; stt_model: string; enable_stt: boolean }
  layer2a: { pattern_file: string; pattern_count: number }
  layer2b: { model: string; index_vectors: number; block_threshold: number; escalate_threshold: number; top_k: number }
  layer3: { window_size: number; ttl_seconds: number; max_buffer_bytes_per_session: number; rescan_with_judge: boolean }
  layer4: { judges: Record<string, string>; consensus_rule: string; timeout_s: number; secret_veto: boolean; max_text_chars: number; ollama_url: string }
  layer5: { approved_tools: number; snapshot_db: string }
  layer6: { window_seconds: number; escalation_rate_cap: number; model_loaded: boolean; threshold: number | null }
  capability: { ttl_seconds: number; key_id: string; alg: string }
  audit: { db: string; hmac_key_id: string; hmac: string }
}

// ---------------------------------------------------------------- GET /api/data-pipeline

export interface SeedClass {
  id: string
  title: string
  count: number
  samples: string[]
}

export interface DataPipeline {
  data_dir: string
  seeds: { total: number; classes: SeedClass[] } | null
  processed: { rows: number; splits: Record<string, number>; sources: Record<string, number> } | null
  synth: {
    generated_rows: number
    generated_classes: number
    png: number
    wav: number
    llm_rows: number
    llm_classes: number
  } | null
  missing: string[]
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

// ---------------------------------------------------------------- final-build routes

export interface AuditRowChained extends AuditRow {
  chained: boolean
}

export interface AuditDetail extends AuditRowChained {
  trace: LayerResult[]
  prev_hmac: string | null
  row_hmac: string | null
}

export interface AuditVerify {
  ok: boolean
  checked: number
  legacy_unchained: number
  first_bad_id: number | null
  reason: string | null
  head: string | null
  key_id: string
  limits: string
}

export interface StatsLayer {
  inspected: number
  blocks: number
  /** Verdicts whose final BLOCK was decided at this layer. */
  catches: number
  p50_ms: number | null
  p95_ms: number | null
}

/** GET /api/stats: real audit rows only (seeded demo history excluded). */
export interface Stats {
  window_minutes: number | null
  since: string | null
  requests: number
  blocks: number
  allows: number
  attacks: number
  attacks_allowed: number
  latency_ms: { p50: number | null; p95: number | null; p99: number | null; mean: number | null }
  per_layer: Record<string, StatsLayer>
  seeded_rows_excluded: number
  capability: CapabilityMetrics
}

/** One /ws/live frame. `ts` is stamped by the backend when it is sent. */
export interface LiveEvent {
  event: "tool_call" | "layer_start" | "layer_complete" | "layer_skipped" | "verdict" | "run_error" | string
  ts?: string
  run_id?: string
  attack_id?: string
  layer?: string
  name?: string
  verdict?: string
  final_verdict?: string
  blocked_at_layer?: string | null
  latency_ms?: number
  total_latency_ms?: number
  reason?: string
  reasoning?: string
  tool_name?: string
  audit_id?: number
  error?: string
  /** verdict frames: the session and call they belong to. */
  session_id?: string
  step?: number
  steps_total?: number
}
