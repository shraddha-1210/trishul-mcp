"""Trishul demo backend. Run: uvicorn backend.main:app --port 8002"""
from __future__ import annotations

import logging
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

import httpx
from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from starlette.concurrency import run_in_threadpool

from attacks.catalog import ATTACKS
from attacks.manifests import APPROVED, custom_manifest
from audit import db
from capability import keys as capability_keys
from capability import metrics as capability_metrics
from capability.tokens import ACTION_CALL, DEFAULT_TTL_SECONDS, IssuedToken, issue_token
from policy import engine as policy
from workers.layer2b_semantic import layer as semantic_layer
from workers.layer3_aggregator import layer as aggregator_layer
from workers.layer4_judges import layer as judge_layer
from workers.layer5_schema import layer as schema_layer
from backend import mcp_client
from backend.pipeline import ToolContext, run_layers
from backend.schemas import (AttackInfo, AuditPage, LayerResult, Metrics, SimulateRequest,
                             SimulateResponse)

log = logging.getLogger("trishul.backend")


class LiveHub:
    """Fan-out of pipeline events to every connected /ws/live client."""

    def __init__(self) -> None:
        self._clients: set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._clients.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._clients.discard(ws)

    async def broadcast(self, message: dict) -> None:
        for ws in list(self._clients):
            try:
                await ws.send_json(message)
            except (WebSocketDisconnect, RuntimeError) as e:
                # A client that went away must not fail the simulation for others.
                log.warning("dropping /ws/live client: %r", e)
                self.disconnect(ws)


hub = LiveHub()


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Capability Layer: one Ed25519 keypair per process, generated now. Tool servers fetch
    # the public half from /api/capability/public-key.
    kp = capability_keys.get_keypair()
    log.warning("capability layer: Ed25519 key %s, %ds scoped tokens", kp.kid, DEFAULT_TTL_SECONDS)
    inserted = db.seed_if_needed()
    log.warning("audit db %s: seeded %d demo-history rows", db.db_path(), inserted)
    # Operator approval of the connected tools' manifests (Layer 5 snapshots). Raises
    # if the snapshot store is unusable: without snapshots every call would drift-check
    # against nothing, so refuse to start.
    for tool_name, manifest in APPROVED.items():
        schema_layer.approve(tool_name, manifest)
    log.warning("schema store %s: approved %d tool manifests", schema_layer.db_path(), len(APPROVED))
    # Layer 2b: load the MiniLM model and the FAISS index now. A missing index, model or
    # config raises here, so the backend refuses to start (implementation.md §3.4).
    sem = await run_in_threadpool(semantic_layer.get_layer)
    await run_in_threadpool(sem.score, "warm up the embedding model")
    log.warning("layer 2b: %d attack vectors, block <= %g, escalate <= %g (L2 distance)",
                sem.index.ntotal, sem.config.block_threshold, sem.config.escalate_threshold)
    # The mock MCP server is not required to start (custom text still works), but
    # without it every catalog attack returns 502, so say so loudly.
    try:
        await mcp_client.fetch_manifest(next(iter(APPROVED)))
        log.warning("mock MCP server reachable at %s", mcp_client.server_url())
    except mcp_client.ToolServerError as e:
        log.error("mock MCP server NOT reachable (%s): catalog attacks will return 502", e)
    # Preload the judge model so no demo request pays the ~16 s cold load inside
    # the judge's 15 s budget. If Ollama is down the server still starts; every
    # judge call then fails closed to BLOCK with error "judge_unavailable".
    try:
        secs = await run_in_threadpool(judge_layer.warmup)
        log.warning("judge model %s loaded in %.1fs", judge_layer.MODEL, secs)
    except httpx.HTTPError as e:
        log.error("judge warmup FAILED (%r): Layer 4 will fail closed to BLOCK", e)
    yield


app = FastAPI(title="Trishul", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/attacks", response_model=list[AttackInfo])
def list_attacks():
    return [AttackInfo(id=a.id, name=a.name, description=a.description, severity=a.severity,
                       tool_name=a.tool_name, status=a.status, steps=a.n_steps)
            for a in ATTACKS.values()]


@app.get("/api/capability/public-key")
def capability_public_key():
    """The public half of this process's capability signing key, for tool servers."""
    kp = capability_keys.get_keypair()
    return {"kid": kp.kid, "alg": "EdDSA", "public_key_pem": kp.public_pem}


async def attempt_follow_on(attack, issued: IssuedToken, *, run_id: str) -> LayerResult:
    """Simulate the compromised agent: it makes the call the injected text asked for,
    presenting the only token it holds (scoped to the tool it was allowed to call).
    Returns the Capability Layer's trace entry: BLOCK if the tool server refused the call,
    ALLOW if the server accepted it (containment failed)."""
    fo = attack.follow_on
    await hub.broadcast({"event": "layer_start", "layer": "cap", "name": "Capability",
                         "run_id": run_id, "attack_id": attack.id})
    t0 = time.perf_counter()
    details = {"follow_on_tool": fo.tool_name, "follow_on_args": fo.call_args,
               "follow_on_description": fo.description,
               "token_action": issued.action, "token_resource": issued.resource,
               "token_id": issued.jti, "invocation_id": issued.invocation_id}
    try:
        text, _ = await mcp_client.call_tool(fo.tool_name, fo.call_args, token=issued.token)
    except mcp_client.CapabilityDenied as e:
        capability_metrics.record_denied(e.reason, detection_passed=True)
        verdict = "BLOCK"
        reasoning = (f"agent called {fo.tool_name} with its token for {issued.resource}; "
                     f"tool server refused: HTTP {e.status} {e.reason}")
        details.update(denied=True, http_status=e.status, reason=e.reason, detail=e.detail)
    else:
        verdict = "ALLOW"
        reasoning = (f"CONTAINMENT FAILED: tool server accepted {fo.tool_name} with a token "
                     f"scoped to {issued.resource}")
        details.update(denied=False, http_status=200, reason="accepted", response_preview=text[:120])
    result = LayerResult(layer="cap", name="Capability", verdict=verdict,
                         latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                         input_text=f"tools/call {fo.tool_name} {fo.call_args}", output_text="",
                         reasoning=reasoning, details=details)
    await hub.broadcast({"event": "layer_complete", "layer": "cap", "name": "Capability",
                         "run_id": run_id, "attack_id": attack.id, "verdict": verdict,
                         "latency_ms": result.latency_ms, "reasoning": reasoning})
    return result


@app.post("/api/simulate", response_model=SimulateResponse)
async def simulate(req: SimulateRequest):
    """Live mode (catalog attack, no attack_text): fetch the tool's manifest from the
    MCP server, run Layer 5, and only then forward the call and inspect the real
    response. Custom mode (attack_text given): no server involved; the text is
    inspected as if it were the tool response."""
    attack = ATTACKS.get(req.attack_id)
    if attack is None and req.attack_text is None:
        raise HTTPException(404, f"unknown attack_id {req.attack_id!r} and no attack_text given")
    tool_name = attack.tool_name if attack else "custom"
    run_id = uuid.uuid4().hex[:12]
    timestamp = db.utc_iso(datetime.now(timezone.utc))
    step = req.step or 1
    steps_total = attack.n_steps if attack and req.attack_text is None else 1
    if step > steps_total:
        raise HTTPException(422, f"attack {req.attack_id!r} has {steps_total} step(s), got step {step}")
    # No session given: this call is a session of one, so nothing is aggregated with it.
    session_id = req.session_id or f"auto-{run_id}"

    # A session the aggregator terminated stays terminated: refuse before forwarding anything.
    ended = aggregator_layer.get_aggregator().session_terminated(session_id)
    if ended is not None:
        why, at_call = ended
        blocked = LayerResult(
            layer="3", name="Aggregator", verdict="BLOCK", latency_ms=0.0, input_text="", output_text="",
            reasoning=f"Session terminated earlier ({why}): call refused before forwarding",
            details={"reason": "session_terminated", "session_id": session_id,
                     "terminated_at_call": at_call, "session_terminated": True, "error": None})
        await hub.broadcast({"event": "layer_complete", "layer": "3", "name": "Aggregator",
                             "run_id": run_id, "attack_id": req.attack_id, "verdict": "BLOCK",
                             "latency_ms": 0.0, "reasoning": blocked.reasoning})
        verdict = policy.decide([blocked])
        audit_id = db.write_verdict(
            timestamp=timestamp, attack_id=req.attack_id, tool_name=tool_name,
            is_attack=attack is not None, decision=verdict.decision, blocked_at_layer="3",
            total_latency_ms=0.0, reason=verdict.reason, trace=[blocked.model_dump()])
        await hub.broadcast({"event": "verdict", "run_id": run_id, "attack_id": req.attack_id,
                             "final_verdict": "BLOCK", "blocked_at_layer": "3",
                             "reason": verdict.reason, "total_latency_ms": 0.0, "audit_id": audit_id})
        return SimulateResponse(
            trace=[blocked], final_verdict="BLOCK", reason=verdict.reason, total_latency_ms=0.0,
            blocked_at_layer="3", attack_id=req.attack_id, tool_name=tool_name, timestamp=timestamp,
            audit_id=audit_id, source="custom_text" if req.attack_text is not None else "mcp",
            forwarded=False, mcp_latency_ms=None, session_id=session_id, step=step,
            steps_total=steps_total, capability=None)
    mcp_ms = 0.0
    issued: IssuedToken | None = None

    if req.attack_text is None:
        source = "mcp"
        try:
            manifest, mcp_ms = await mcp_client.fetch_manifest(tool_name)
        except mcp_client.ToolServerError as e:
            raise HTTPException(502, str(e)) from e

        async def fetch_response() -> str:
            # Called only after the request-side layers passed. Mint a token scoped to
            # exactly this call (30 s, single use) and present it to the tool server.
            nonlocal mcp_ms, issued
            issued = issue_token(ACTION_CALL, tool_name, invocation_id=run_id)
            capability_metrics.record_issued()
            try:
                text, ms = await mcp_client.call_tool(tool_name, attack.args_for_step(step),
                                                      token=issued.token)
            except mcp_client.CapabilityDenied as e:
                # The backend's own, correctly scoped call was refused: a deployment fault
                # (for example the tool server cannot fetch our public key), not a verdict.
                capability_metrics.record_denied(e.reason, detection_passed=False)
                raise mcp_client.ToolServerError(
                    f"MCP server refused the capability token for {tool_name!r}: "
                    f"HTTP {e.status} {e.reason}") from e
            mcp_ms += ms
            return text
    else:
        source = "custom_text"
        manifest = attack.manifest if attack else custom_manifest(
            "Unknown tool (custom text submitted to the simulator).")

        async def fetch_response() -> str:
            return req.attack_text

    ctx = ToolContext(tool_name=tool_name, tool_description=manifest["description"],
                      manifest=manifest, session_id=session_id, response_id=run_id)
    t0 = time.perf_counter()
    try:
        run = await run_layers(ctx, fetch_response, source=source, run_id=run_id,
                               attack_id=req.attack_id, emit=hub.broadcast)
    except mcp_client.ToolServerError as e:
        raise HTTPException(502, str(e)) from e
    # Trishul's own time: wall clock minus waiting on the upstream tool.
    total_ms = round((time.perf_counter() - t0) * 1000 - (run.tool_call_ms or 0.0), 3)
    trace = run.trace
    verdict = policy.decide(trace)
    # Containment step: detection allowed the response, and this attack carries a follow-on
    # call. The compromised agent now attempts it with the token it holds.
    if (verdict.decision == "ALLOW" and source == "mcp" and attack is not None
            and attack.follow_on is not None and issued is not None):
        try:
            trace.append(await attempt_follow_on(attack, issued, run_id=run_id))
        except mcp_client.ToolServerError as e:
            raise HTTPException(502, str(e)) from e
        verdict = policy.decide(trace)
    decision, blocked_at, reason = verdict.decision, verdict.blocked_at_layer, verdict.reason

    audit_id = db.write_verdict(
        timestamp=timestamp, attack_id=req.attack_id, tool_name=tool_name,
        is_attack=attack is not None, decision=decision, blocked_at_layer=blocked_at,
        total_latency_ms=total_ms, reason=reason,
        trace=[lr.model_dump() for lr in trace],
    )
    await hub.broadcast({"event": "verdict", "run_id": run_id, "attack_id": req.attack_id,
                         "final_verdict": decision, "blocked_at_layer": blocked_at,
                         "reason": reason, "total_latency_ms": total_ms, "audit_id": audit_id})
    return SimulateResponse(trace=trace, final_verdict=decision, reason=reason,
                            total_latency_ms=total_ms, blocked_at_layer=blocked_at,
                            attack_id=req.attack_id, tool_name=tool_name,
                            timestamp=timestamp, audit_id=audit_id, source=source,
                            forwarded=run.tool_call_ms is not None,
                            session_id=session_id, step=step, steps_total=steps_total,
                            capability=None if issued is None else {
                                "token_id": issued.jti, "action": issued.action,
                                "resource": issued.resource,
                                "invocation_id": issued.invocation_id,
                                "ttl_seconds": round(issued.expires_at - issued.issued_at, 3),
                                "key_id": capability_keys.get_keypair().kid},
                            mcp_latency_ms=round(mcp_ms, 3) if source == "mcp" else None)


@app.get("/api/audit", response_model=AuditPage)
def audit(limit: int = Query(25, ge=1, le=500), offset: int = Query(0, ge=0)):
    items, total = db.list_verdicts(limit, offset)
    return AuditPage(items=items, total=total, limit=limit, offset=offset)


@app.get("/api/metrics", response_model=Metrics)
def metrics():
    return {**db.metrics(), "capability": capability_metrics.snapshot()}


@app.websocket("/ws/live")
async def live(ws: WebSocket):
    await hub.connect(ws)
    try:
        while True:
            await ws.receive_text()  # clients don't send; this just detects disconnect
    except WebSocketDisconnect:
        hub.disconnect(ws)
