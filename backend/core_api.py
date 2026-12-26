"""Worker API for the Layer 0 reference monitor (core/, Rust; implementation.md §3.0, §2.4).

The Rust core sits between a real MCP agent and the MCP server. For every tools/call it asks
this API two questions, over mutually authenticated TLS (no other caller is accepted):

  POST /v1/precheck  before forwarding: capability token (ValidateToken), schema drift
                     (GetSchemaFingerprint, Layer 5 against the manifest the agent was served)
                     and rate/anomaly (Layer 6). Nothing is forwarded unless this says ALLOW.
  POST /v1/inspect   after the server answered: the response layers (1, 1.5, 2a, 2b, 4, 3),
                     the policy decision, the audit row (InspectResponse + RecordCallMetrics).
  POST /v1/issue-token  orchestrator role: mint a 30 s capability token scoped to one tool, for
                     an agent the orchestrator starts (the e2e test uses it). mTLS only, like
                     everything here: holding a client certificate is the authority to ask.
  GET  /v1/health

Deviation from §2.4: JSON over HTTPS with mTLS instead of gRPC. The guarantees the spec asks
for (one enforcement point, authenticated channel, hard deadline, fail closed) are the same; the
wire format is not. Precheck results wait here (keyed by precheck_id, 120 s) so the inspect step
reuses them: Layer 6 counts each call once and the trace shows every layer.

This module runs in the backend process (served by a second uvicorn server bound to its own
port, see backend/main.py), so it shares the loaded models, the Layer 3 session buffers and the
/ws/live feed with the simulator.
"""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from audit import db
from backend.pipeline import Fetched, ToolContext, run_layer_5, run_layer_6, run_layers
from backend.schemas import LayerResult
from capability import keys as capability_keys
from capability import auth as agent_auth
from capability import metrics as capability_metrics
from capability.tokens import ACTION_CALL, DEFAULT_TTL_SECONDS, issue_token
from capability.verifier import Verification, Verifier
from policy import engine as policy
from workers.layer6_anomaly import layer as anomaly_layer

PRECHECK_TTL_S = 120.0
SOURCE = "layer0"
_pending: dict[str, tuple[float, ToolContext, dict[str, LayerResult], str]] = {}


def _lookup(kid: str):
    kp = capability_keys.get_keypair()
    return kp.public_key if kid == kp.kid else None


_verifier = Verifier(_lookup)


class Precheck(BaseModel):
    mcp_session_id: str = Field(min_length=1, max_length=256)
    tool_name: str = Field(min_length=1, max_length=256)
    manifest: dict[str, Any] | None = None     # this tool's entry from the tools/list the agent got
    token: str | None = None                   # bearer the agent presented: capability token or agent key
    arguments: dict[str, Any] = Field(default_factory=dict)


class Inspect(BaseModel):
    precheck_id: str
    content: list[dict[str, Any]]              # MCP result.content parts, as the server sent them
    is_error: bool = False
    upstream_ms: float = 0.0


class CoreBlock(BaseModel):
    precheck_id: str
    reason: str = Field(max_length=200)
    stage: str = Field(max_length=50)
    detail: str = Field(default="", max_length=1000)
    tool_name: str | None = None
    mcp_session_id: str = "unknown"


class TokenRequest(BaseModel):
    tool_name: str = Field(min_length=1, max_length=256)


class Verdict(BaseModel):
    decision: str                              # ALLOW | BLOCK
    reason: str
    blocked_at_layer: str | None = None
    precheck_id: str | None = None
    audit_id: int | None = None
    run_id: str
    upstream_token: str | None = None          # minted here for an agent-key caller; the core forwards it


def create_app(broadcast) -> FastAPI:
    """broadcast: the backend's /ws/live fan-out, so Layer 0 traffic shows in the UI."""
    app = FastAPI(title="Trishul worker API (Layer 0)", docs_url=None, redoc_url=None)

    def _expire(now: float) -> None:
        for k in [k for k, (t, *_rest) in _pending.items() if now - t > PRECHECK_TTL_S]:
            del _pending[k]

    async def _finish(run_id: str, ctx: ToolContext, trace: list[LayerResult], attack_id: str,
                      total_ms: float) -> Verdict:
        verdict = policy.decide(trace)
        audit_id = db.write_verdict(
            timestamp=db.utc_iso(datetime.now(timezone.utc)), attack_id=attack_id,
            tool_name=ctx.tool_name, is_attack=False, decision=verdict.decision,
            blocked_at_layer=verdict.blocked_at_layer, total_latency_ms=round(total_ms, 3),
            reason=verdict.reason, trace=[lr.model_dump() for lr in trace])
        await broadcast({"event": "verdict", "run_id": run_id, "attack_id": attack_id,
                         "session_id": ctx.session_id, "step": 1, "steps_total": 1,
                         "final_verdict": verdict.decision, "blocked_at_layer": verdict.blocked_at_layer,
                         "reason": verdict.reason, "total_latency_ms": round(total_ms, 3),
                         "audit_id": audit_id})
        return Verdict(decision=verdict.decision, reason=verdict.reason,
                       blocked_at_layer=verdict.blocked_at_layer, audit_id=audit_id, run_id=run_id)

    @app.post("/v1/record-block", response_model=Verdict)
    async def record_block(req: CoreBlock) -> Verdict:
        """The core blocked a call itself after a precheck passed (oversize, upstream failure,
        unreadable frame, inspect deadline). Audit what the agent actually received. If the
        worker's own inspect is still running or already wrote a row, this row is the override:
        the agent got BLOCK whatever that row says."""
        entry = _pending.pop(req.precheck_id, None)
        if entry is not None:
            _, ctx, results, run_id = entry
            trace = list(results.values())
        else:
            ctx = ToolContext(tool_name=req.tool_name or "unknown", tool_description="", manifest={},
                              session_id=f"agent-{req.mcp_session_id}", response_id=req.precheck_id)
            trace, run_id = [], uuid.uuid4().hex[:12]
        trace.append(LayerResult(layer="0", name="Reference Monitor", verdict="BLOCK", latency_ms=0.0,
                                 input_text="", output_text="",
                                 reasoning=f"{req.reason} at {req.stage}: {req.detail}"[:500],
                                 details={"reason": req.reason, "stage": req.stage, "precheck_id": req.precheck_id,
                                          "override": entry is None}))
        return await _finish(run_id, ctx, trace, f"agent:{ctx.tool_name}", 0.0)

    @app.post("/v1/issue-token")
    def issue(req: TokenRequest) -> dict:
        t = issue_token(ACTION_CALL, req.tool_name, invocation_id=uuid.uuid4().hex[:12])
        return {"token": t.token, "resource": t.resource, "ttl_seconds": DEFAULT_TTL_SECONDS}

    @app.get("/v1/health")
    def health() -> dict:
        return {"ok": True, "pending_prechecks": len(_pending)}

    @app.post("/v1/precheck", response_model=Verdict)
    async def precheck(req: Precheck) -> Verdict:
        t0 = time.perf_counter()
        _expire(time.time())
        run_id = uuid.uuid4().hex[:12]
        attack_id = f"agent:{req.tool_name}"
        # Same three fields the backend's own MCP client fingerprints (backend/mcp_client.py), so a
        # raw tools/list entry's extra keys (title, annotations, outputSchema) are not "drift".
        raw = req.manifest or {}
        manifest = {"name": raw.get("name", req.tool_name), "description": raw.get("description") or "",
                    "inputSchema": raw.get("inputSchema") or {}}
        ctx = ToolContext(tool_name=req.tool_name, tool_description=str(manifest.get("description", "")),
                          manifest=manifest, session_id=f"agent-{req.mcp_session_id}", response_id=run_id)
        await broadcast({"event": "layer_start", "layer": "0", "name": "Reference Monitor",
                         "run_id": run_id, "attack_id": attack_id})
        # ValidateToken (§3.0 step 2), without consuming the nonce: the tool server verifies it too.
        # An agent key (ordinary MCP clients) is checked against the agent's allow-list instead; its
        # capability token is minted below, once Layers 5 and 6 have passed.
        agent: agent_auth.Agent | None = None
        if agent_auth.is_agent_key(req.token):
            try:
                agent = await run_in_threadpool(agent_auth.authorize_key, req.token, req.tool_name)
                v = Verification(True, 200, "ok")
            except agent_auth.AuthError as e:
                v = Verification(False, e.status, e.reason, e.detail)
        else:
            v = _verifier.verify(req.token, ACTION_CALL, req.tool_name, consume=False)
        if not v.valid:
            l0 = LayerResult(layer="0", name="Reference Monitor", verdict="BLOCK",
                             latency_ms=round((time.perf_counter() - t0) * 1000, 3), input_text="",
                             output_text="", reasoning=f"invalid_token: {v.reason} ({v.detail})",
                             details={"reason": "invalid_token", "token_reason": v.reason})
            return await _finish(run_id, ctx, [l0], attack_id, (time.perf_counter() - t0) * 1000)
        if req.manifest is None:
            l0 = LayerResult(layer="0", name="Reference Monitor", verdict="BLOCK", latency_ms=0.0,
                             input_text="", output_text="",
                             reasoning="schema_unverified: the agent called a tool it was never served a "
                                       "manifest for in this MCP session (no tools/list seen)",
                             details={"reason": "schema_unverified"})
            return await _finish(run_id, ctx, [l0], attack_id, (time.perf_counter() - t0) * 1000)
        results: dict[str, LayerResult] = {}
        trace: list[LayerResult] = []
        for lid, fn in (("5", run_layer_5), ("6", run_layer_6)):
            r = await run_in_threadpool(fn, "", ctx)
            if agent is not None:
                r.details["agent_id"] = agent.agent_id     # the audit row names the caller
            results[lid] = r
            trace.append(r)
            await broadcast({"event": "layer_complete", "layer": lid, "name": r.name, "run_id": run_id,
                             "attack_id": attack_id, "verdict": r.verdict, "latency_ms": r.latency_ms,
                             "reasoning": r.reasoning})
            if r.verdict == "BLOCK":
                return await _finish(run_id, ctx, trace, attack_id, (time.perf_counter() - t0) * 1000)
        pid = uuid.uuid4().hex
        _pending[pid] = (time.time(), ctx, results, run_id)
        minted = None
        if agent is not None:
            minted = issue_token(ACTION_CALL, req.tool_name, invocation_id=run_id).token
            capability_metrics.record_issued()
        return Verdict(decision="ALLOW", reason="precheck passed: forward the call", precheck_id=pid,
                       run_id=run_id, upstream_token=minted)

    @app.post("/v1/inspect", response_model=Verdict)
    async def inspect(req: Inspect) -> Verdict:
        t0 = time.perf_counter()
        entry = _pending.pop(req.precheck_id, None)
        if entry is None:
            raise HTTPException(404, "unknown or expired precheck_id: precheck again")
        _, ctx, results, run_id = entry
        attack_id = f"agent:{ctx.tool_name}"
        texts = [str(p.get("text", "")) for p in req.content if p.get("type") == "text"]
        media = tuple({"part_id": f"{p['type']}-{i}", "kind": p["type"], "mime_type": p.get("mimeType", ""),
                       "data": p.get("data", "")}
                      for i, p in enumerate(req.content) if p.get("type") in ("image", "audio"))
        unsupported = [p.get("type") for p in req.content if p.get("type") not in ("text", "image", "audio")]
        if unsupported:
            # Embedded resources / links are not inspected by any layer: fail closed.
            l0 = LayerResult(layer="0", name="Reference Monitor", verdict="BLOCK", latency_ms=0.0,
                             input_text="", output_text="",
                             reasoning=f"unsupported content type(s) {sorted(set(map(str, unsupported)))}: "
                                       "no layer can inspect them",
                             details={"reason": "unsupported_content"})
            return await _finish(run_id, ctx, [*results.values(), l0], attack_id, req.upstream_ms)
        text = "".join(texts)

        async def fetch() -> str | Fetched:
            return Fetched(text, media) if media else text

        async def emit(e: dict) -> None:
            await broadcast(e)

        run = await run_layers(ctx, fetch, source=SOURCE, run_id=run_id, attack_id=attack_id,
                               emit=emit, request_side=results)
        verdict = await _finish(run_id, ctx, run.trace, attack_id,
                                (time.perf_counter() - t0) * 1000 + req.upstream_ms)
        # RecordCallMetrics (§3.0 step 8): Layer 6 learns what this call turned out to be.
        await run_in_threadpool(lambda: anomaly_layer.get_layer().record(
            run_id, response_bytes=run.response_bytes, latency_ms=req.upstream_ms,
            judge_ran=any(lr.layer == "4" for lr in run.trace), decision=verdict.decision))
        return verdict

    return app
