"""Pydantic request/response models for the Trishul demo API."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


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
    total_latency_ms: float
    audit_id: int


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
    judge_timeouts: int                # forwarded calls whose judge verdict was a fail-closed timeout
    wall_ms: float
    # Full response (trace included) of the first call Layer 6 refused, else of the last call.
    shown: SimulateResponse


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


class AuditPage(BaseModel):
    items: list[AuditRow]
    total: int
    limit: int
    offset: int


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
