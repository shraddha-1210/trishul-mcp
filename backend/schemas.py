"""Pydantic request/response models for the Trishul demo API."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class AgentRegister(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    public_key: str = Field(max_length=1000)                 # Ed25519 public key, PEM
    allowed_tools: list[str] = Field(min_length=1, max_length=200)
    ttl_days: float = Field(default=30, gt=0, le=365)


class AgentRevoke(BaseModel):
    agent_id: str = Field(min_length=1, max_length=100)
    note: str = Field(default="", max_length=500)


class AgentTokenRequest(BaseModel):
    agent_id: str = Field(min_length=1, max_length=100)
    tool_name: str = Field(min_length=1, max_length=256)
    timestamp: float
    nonce: str = Field(min_length=16, max_length=128)
    signature: str = Field(max_length=200)                   # base64, over capability.auth.signing_payload


class SchemaDecision(BaseModel):
    hash: str = Field(min_length=8, max_length=128)  # hash of the pending manifest that was reviewed
    note: str = Field(default="", max_length=500)


class SimulateRequest(BaseModel):
    attack_id: str
    attack_text: str | None = None
    # Calls that share a session_id are aggregated by Layer 3. Omitted: the call is its own
    # one-call session.
    session_id: str | None = Field(default=None, min_length=1, max_length=128)
    # Multi-call catalog attacks only: which call to make (1-based). Default 1.
    step: int | None = Field(default=None, ge=1)


class LayerResult(BaseModel):
    layer: str  # "5", "6", "1" (media only), "1.5", "2a", "2b", "4", "3", "cap"
    name: str
    # ESCALATE is only ever emitted by Layer 2b: "ambiguous, the judge decides".
    verdict: Literal["ALLOW", "BLOCK", "ESCALATE"]
    latency_ms: float
    input_text: str
    output_text: str
    reasoning: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class SimulateResponse(BaseModel):
    trace: list[LayerResult]
    final_verdict: Literal["ALLOW", "BLOCK"]
    reason: str
    total_latency_ms: float
    blocked_at_layer: str | None
    attack_id: str
    tool_name: str
    timestamp: str
    audit_id: int
    source: Literal["mcp", "custom_text"]  # mcp: response fetched live from the mock MCP server
    forwarded: bool  # False when a request-side layer blocked the call before forwarding
    session_id: str = ""
    step: int = 1          # which call of the attack this was
    steps_total: int = 1   # how many calls the attack has
    # The capability token minted for the forwarded call; None when nothing was forwarded
    # (custom text, or a request-side block).
    capability: dict[str, Any] | None = None
    mcp_latency_ms: float | None  # tools/list + tools/call round trips; None for custom_text


class AttackInfo(BaseModel):
    id: str
    name: str
    description: str
    severity: str
    tool_name: str
    status: str
    steps: int = 1  # calls the attack makes in one session
    # "single": one call. "session": `steps` calls one after another in one session.
    # "flood": `steps` calls fired at once in one session, by POST /api/simulate/flood.
    mode: Literal["single", "session", "flood"] = "single"


class FloodRequest(BaseModel):
    attack_id: str
    # Optional caller-chosen session, so the caller can match the per-call "verdict" frames
    # on /ws/live (they carry session_id and step) while the flood is still running.
    session_id: str | None = Field(default=None, min_length=1, max_length=128)


class FloodCall(BaseModel):
    call: int                          # 1-based position in the flood
    final_verdict: Literal["ALLOW", "BLOCK"]
    blocked_at_layer: str | None
    reason: str
    forwarded: bool
    judge_ran: bool                    # a Layer 4 entry is in this call's trace
    judge_error: str | None            # e.g. "judge_timeout" when the judge failed closed
    l6_verdict: str | None
    l6_reason: str | None
    calls_in_window: int | None
    anomaly_score: float | None
    # What stopped this call, read from its trace: l6_rate_cap | l6_anomaly | judge_failclosed
    # (Layer 4 panel had no vote: every judge timed out or was unreachable) | judge_degraded_lane
    # (no judge quorum; the degraded lane held an ambiguous response) | judge_budget_exhausted
    # (the session's judge-escalation budget was spent; no judge asked) | l3_judge_failclosed
    # (Layer 3's judge rescan failed closed) | other_layer | None (ALLOW).
    block_mechanism: str | None = None
    total_latency_ms: float
    audit_id: int


class FloodError(BaseModel):
    call: int        # 1-based position in the flood
    status: int      # HTTP status /api/simulate gave for it (502: tool server error)
    detail: str


class FloodResponse(BaseModel):
    attack_id: str
    tool_name: str
    session_id: str
    calls_sent: int
    stagger_ms: float
    calls: list[FloodCall]
    first_l6_block_call: int | None    # first call Layer 6 refused; None if it never did
    refused_by_l6: int                 # calls that were never forwarded and never judged
    forwarded: int
    judge_calls: int
    judge_timeouts: int                # forwarded calls blocked because the judge panel failed closed
                                       # (Layer 4 itself, or Layer 3's judge rescan)
    mechanisms: dict[str, int] = {}    # block_mechanism -> count of calls, plus "allowed"
    wall_ms: float
    # Calls that failed outright (no verdict, no audit row), with the error. calls + errors = calls_sent.
    errors: list[FloodError] = []
    # Full response (trace included) of the first call Layer 6 refused, else of the last call
    # that returned; None only if every call failed.
    shown: SimulateResponse | None


class AuditRow(BaseModel):
    id: int
    timestamp: str
    attack_id: str
    tool_name: str
    is_attack: bool
    decision: str
    blocked_at_layer: str | None
    total_latency_ms: float
    reason: str
    seeded: bool
    chained: bool = False  # row carries an HMAC chain link (False = written before the chain)


class AuditPage(BaseModel):
    items: list[AuditRow]
    total: int
    limit: int
    offset: int


class AuditDetail(AuditRow):
    trace: list[dict[str, Any]]
    prev_hmac: str | None
    row_hmac: str | None


class AuditVerify(BaseModel):
    ok: bool
    checked: int
    legacy_unchained: int
    first_bad_id: int | None
    reason: str | None
    head: str | None
    key_id: str
    limits: str


class StatsLayer(BaseModel):
    inspected: int
    blocks: int
    catches: int  # verdicts whose final BLOCK was decided at this layer
    p50_ms: float | None
    p95_ms: float | None


class StatsLatency(BaseModel):
    p50: float | None
    p95: float | None
    p99: float | None
    mean: float | None


class Stats(BaseModel):
    """Rolling aggregates over real audit rows (seeded demo history excluded)."""
    window_minutes: float | None
    since: str | None
    requests: int
    blocks: int
    allows: int
    attacks: int
    attacks_allowed: int
    latency_ms: StatsLatency
    per_layer: dict[str, StatsLayer]
    seeded_rows_excluded: int
    capability: "CapabilityMetrics"


class LayerStats(BaseModel):
    inspected: int
    blocks: int
    avg_latency_ms: float


class CapabilityMetrics(BaseModel):
    tokens_issued: int
    denied_at_tool: int
    expired: int
    containment_catches: int


class Metrics(BaseModel):
    total_requests: int
    blocks: int
    allows: int
    attack_success_rate: float
    avg_latency_ms: float
    per_layer_stats: dict[str, LayerStats]
    capability: CapabilityMetrics


Stats.model_rebuild()
