"""Inspection pipeline: runs the layers in order and emits live events.

Layer 5 (request side: is the tool manifest still the approved one?) ->
Layer 6 (request side: is this session flooding?) ->
Layer 1.5 -> Layer 2a -> Layer 2b -> Layer 4 -> Layer 3 (response side).
The final ALLOW/BLOCK is made by policy/engine.py from the returned trace.

The first BLOCK from any layer ends the run (owner decision 2026-12-10: no wasted work after
the verdict is settled). The remaining layers get a layer_skipped event and are absent from the
trace; the policy engine returns on the first BLOCK, so a missing later layer is not an issue.
Layer 2b ESCALATE and ALLOW both still run Layer 4 (owner decision 2026-11-13: Layer 2b never
lets a response skip the judge).

Layer 3 (cross-call aggregator) runs last and only for a response that no per-response
layer blocked: an allowed response is what the agent will read, so it is sealed into the
session buffer and the session window is rescanned. A blocked response never reaches the
agent and is not buffered. The aggregator's verdict is its own trace entry.

The tool response is fetched (the call is "forwarded") only after Layers 5 and 6
pass, and a tool_call event marks that moment. A Layer 5 or Layer 6 BLOCK stops
the run: the call is never forwarded, so there is no response to inspect and the
judge is never consulted. The skipped layers get a layer_skipped event.

Layers run in a worker thread (the judge blocks ~8 s on CPU) so the event loop
keeps streaming /ws/live events while a simulation is in flight.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Awaitable, Callable

from starlette.concurrency import run_in_threadpool

from backend.schemas import LayerResult
from workers.layer1_extraction import layer as media_layer
from workers.layer1_5_normalize.layer import NormalizationError, normalize
from workers.layer2a_patterns.layer import PatternScanError, scan
from workers.layer2b_semantic import layer as semantic
from workers.layer3_aggregator import layer as aggregator
from workers.layer4_judges.consensus import panel as judge_panel
from workers.layer5_schema import layer as schema
from workers.layer6_anomaly import layer as anomaly

@dataclass(frozen=True)
class Fetched:
    """A tool response with media parts (images, audio) for Layer 1. A plain str is a
    text-only response, and Layer 1 is then skipped and absent from the trace."""
    text: str
    media: tuple[dict, ...] = ()   # {"part_id", "kind", "mime_type", "data" (base64)}


Emit = Callable[[dict], Awaitable[None]]
FetchResponse = Callable[[], Awaitable["str | Fetched"]]
REQUEST_SIDE = frozenset({"5", "6"})  # inspect the call/manifest; don't transform the response


@dataclass(frozen=True)
class ToolContext:
    tool_name: str
    tool_description: str
    manifest: dict  # manifest served at call time
    session_id: str = ""   # Layer 3 aggregates the responses of one session
    response_id: str = ""  # unique id of this response inside the session


def run_layer_5(text: str, ctx: ToolContext) -> LayerResult:
    # Inspects the manifest, not the response: input/output are the live manifest.
    # The response is never touched here (it may not even be valid UTF-8 yet).
    c = schema.check(ctx.tool_name, ctx.manifest)
    if c.status == "drift":
        reasoning = f"Schema drift since approval: {c.summary}"
    elif c.status == "store_error":
        reasoning = f"Fail-closed: {c.error}"
    elif c.status == "first_sight":
        reasoning = "First sight of this tool: snapshot recorded (trust on first use)"
    elif c.status == "unapproved":
        found = "; ".join(f"L{f['layer']} {f['detail']}" for f in c.findings) or "nothing flagged"
        reasoning = (f"Unapproved tool: held for administrator approval (review scan: {found})")
    elif c.status == "cosmetic":
        reasoning = "Manifest matches approved snapshot (whitespace-only difference ignored)"
    else:
        reasoning = "Manifest matches approved snapshot"
    manifest_json = json.dumps(ctx.manifest, indent=2, ensure_ascii=False)
    return LayerResult(
        layer="5", name="Schema Drift", verdict=c.verdict,
        latency_ms=round(c.latency_ms, 3),
        input_text=manifest_json, output_text=manifest_json, reasoning=reasoning,
        details={
            "status": c.status,
            "reason": {"drift": "schema_drift", "store_error": "schema_store_unavailable",
                       "unapproved": "unapproved_tool"}.get(c.status),
            "findings": c.findings,
            "error": c.error and "schema_store_unavailable",
            "tool_name": c.tool_name,
            "live_hash": c.live_hash,
            "approved_hash": c.approved_hash,
            "approved_at": c.approved_at,
            "field_count": c.field_count,
            "changes": [{"path": ch.path, "kind": ch.kind, "old": ch.old, "new": ch.new,
                         "summary": ch.describe()} for ch in c.changes],
            "approved_manifest": c.approved_manifest,
            "live_manifest": ctx.manifest,
        },
    )


def run_layer_6(text: str, ctx: ToolContext) -> LayerResult:
    # Inspects the session's call pattern, not the response (which is not fetched yet).
    r = anomaly.get_layer().check(ctx.session_id, ctx.response_id, ctx.tool_name)
    return LayerResult(
        layer="6", name="Anomaly", verdict=r.verdict, latency_ms=round(r.latency_ms, 3),
        input_text="", output_text="", reasoning=r.reasoning,
        details={
            "reason": r.reason, "session_id": ctx.session_id,
            "calls_in_window": r.calls_in_window, "cap": r.cap,
            "anomaly_score": r.anomaly_score, "threshold": r.threshold,
            "features": r.features, "model_loaded": r.model_loaded, "store_ok": r.store_ok,
            "error": None,
        },
    )


def run_layer_1(text: str, media: tuple[dict, ...]) -> LayerResult:
    try:
        parts = [media_layer.MediaPart.from_b64(m["part_id"], m["kind"], m["mime_type"], m["data"])
                 for m in media]
        r = media_layer.extract(text, parts)
    except media_layer.MediaError as e:
        r = media_layer.Layer1Result("BLOCK", text, error=e.reason, detail=str(e))
    summary = ", ".join(f"{m['kind']} {m['part_id']} ({m['mime_type']})" for m in media)
    if r.verdict == "BLOCK":
        reasoning = f"Fail-closed ({r.error}): {r.detail}"
    else:
        got = [e for e in r.extracted if e.text]
        reasoning = (f"Extracted text from {len(got)} of {len(media)} media part(s): {summary}"
                     if got else f"No text found in {summary}")
    return LayerResult(
        layer="1", name="Media", verdict=r.verdict, latency_ms=round(r.latency_ms, 3),
        input_text=text, output_text=r.text, reasoning=reasoning,
        details={
            "error": r.error,
            "media": [{"part_id": m["part_id"], "kind": m["kind"], "mime_type": m["mime_type"],
                       "bytes": len(m["data"]) * 3 // 4} for m in media],
            "extracted": [{"part_id": e.part_id, "source": e.source, "text": e.text,
                           "confidence": e.confidence, "latency_ms": round(e.latency_ms, 1)}
                          for e in r.extracted],
        },
    )


def run_layer_1_5(text: str) -> LayerResult:
    # Demo policy: obfuscation is treated as BLOCK at Layer 1.5, so attacks 1 and 2
    # report blocked_at_layer "1.5". (implementation.md §3.2 has it as a signal only.)
    try:
        n = normalize(text)
    except NormalizationError as e:
        # Undecodable text can't be JSON-encoded or stored as-is: keep an escaped copy.
        safe = text.encode("utf-8", "backslashreplace").decode("utf-8")
        return LayerResult(
            layer="1.5", name="Normalize", verdict="BLOCK", latency_ms=0.0,
            input_text=safe, output_text="",
            reasoning=f"Fail-closed: {e.reason}", details={"error": e.reason},
        )
    if n.was_obfuscated:
        parts = [f"{t}" for t in n.stripped_types] or ["base64_non_ascii"]
        reasoning = f"Obfuscation detected ({', '.join(parts)})"
        if n.stripped_chars_count:
            reasoning += f"; {n.stripped_chars_count} invisible chars stripped"
        if n.homoglyph_count:
            reasoning += f"; {n.homoglyph_count} homoglyphs folded to Latin"
        if n.hidden_text:
            reasoning += "; hidden instruction revealed"
    else:
        reasoning = "No obfuscation detected"
    return LayerResult(
        layer="1.5", name="Normalize",
        verdict="BLOCK" if n.was_obfuscated else "ALLOW",
        latency_ms=round(n.latency_ms, 3),
        input_text=text, output_text=n.canonical_text, reasoning=reasoning,
        details={
            "was_obfuscated": n.was_obfuscated,
            "stripped_chars_count": n.stripped_chars_count,
            "stripped_types": n.stripped_types,
            "homoglyph_count": n.homoglyph_count,
            "hidden_text": n.hidden_text,
            "transformations": n.transformations,
        },
    )


def run_layer_2a(text: str) -> LayerResult:
    try:
        s = scan(text)
    except PatternScanError as e:
        return LayerResult(
            layer="2a", name="Patterns", verdict="BLOCK", latency_ms=0.0,
            input_text=text, output_text=text,
            reasoning=f"Fail-closed: {e}", details={"error": "scan_error"},
        )
    if s.matched:
        reasoning = (f"Matched {len(s.matched_patterns)} known-attack pattern(s) "
                     f"[{', '.join(s.categories)}]: " + ", ".join(repr(p) for p in s.matched_patterns))
    else:
        reasoning = "No known-attack patterns matched"
    return LayerResult(
        layer="2a", name="Patterns",
        verdict="BLOCK" if s.matched else "ALLOW",
        latency_ms=round(s.latency_ms, 3),
        input_text=text, output_text=text, reasoning=reasoning,
        details={
            "matched": s.matched,
            "matched_spans": s.matched_spans,
            "matched_patterns": s.matched_patterns,
            "matched_text": [text[a:b] for a, b in s.matched_spans],
            "categories": s.categories,
        },
    )


def run_layer_2b(text: str) -> LayerResult:
    cfg = semantic.get_layer().config
    base = {"metric": "l2_distance", "block_threshold": cfg.block_threshold,
            "escalate_threshold": cfg.escalate_threshold}
    try:
        s = semantic.scan(text)
    except semantic.SemanticScanError as e:
        return LayerResult(
            layer="2b", name="Semantic", verdict="BLOCK", latency_ms=0.0,
            input_text=text, output_text=text,
            reasoning=f"Fail-closed: {e}", details={**base, "error": "scan_error"},
        )
    if s.error == "semantic_timeout":
        reasoning = (f"Semantic scan exceeded {cfg.timeout_ms:g} ms ({s.n_windows} windows): "
                     "escalated to the judge")
    elif s.top_distance is None:
        reasoning = "Empty response: nothing to compare"
    else:
        near = (f"nearest known attack {s.neighbor_id} [{s.neighbor_class}] at L2 distance "
                f"{s.top_distance:.3f} (cosine {s.top_similarity:.3f})")
        if s.verdict == "BLOCK":
            reasoning = f"Semantically close to a known attack: {near} <= {cfg.block_threshold:g}"
        elif s.verdict == "ESCALATE":
            reasoning = (f"Ambiguous: {near}, inside the escalate band "
                         f"({cfg.block_threshold:g}, {cfg.escalate_threshold:g}]")
        else:
            reasoning = f"Not close to any known attack: {near} > {cfg.escalate_threshold:g}"
    return LayerResult(
        layer="2b", name="Semantic", verdict=s.verdict,
        latency_ms=round(s.latency_ms, 3),
        input_text=text, output_text=text, reasoning=reasoning,
        details={**base, "top_distance": s.top_distance, "top_similarity": s.top_similarity,
                 "neighbor_class": s.neighbor_class, "neighbor_id": s.neighbor_id,
                 "neighbor_source": s.neighbor_source, "window_text": s.window_text,
                 "n_windows": s.n_windows, "error": s.error},
    )


def run_layer_4(text: str, ctx: ToolContext, ambiguous: bool = True) -> LayerResult:
    # ambiguous: Layer 2b escalated (degraded lane only). Each real judge call spends this
    # session's judge-escalation budget (Layer 6, §3.8 step 4); a cached verdict is free.
    j = judge_panel(text, ctx.tool_name, ctx.tool_description, ambiguous=ambiguous,
                    budget=lambda: anomaly.get_layer().consume_judge_escalation(ctx.session_id))
    return LayerResult(
        layer="4", name="Judge", verdict=j.verdict,
        latency_ms=round(j.latency_ms, 3),
        input_text=text, output_text=text, reasoning=j.reasoning,
        details={
            "confidence": j.confidence,          # agreement ratio across the panel
            "model": " + ".join(j.models),
            "error": j.error,
            "raw_response": j.raw_response,
            "consensus_rule": j.rule,
            "votes": {jid: v.as_dict() for jid, v in j.votes.items()},
            "dropouts": j.dropouts,
            "secret_scan": j.secret_scan,
        },
    )


def run_layer_3(text: str, ctx: ToolContext) -> LayerResult:
    r = aggregator.get_aggregator().check(ctx.session_id, ctx.response_id, text)
    return LayerResult(
        layer="3", name="Aggregator", verdict=r.verdict,
        latency_ms=round(r.latency_ms, 3),
        input_text=text, output_text=text, reasoning=r.reasoning,
        details={
            "reason": r.reason, "session_id": ctx.session_id, "call_number": r.call_number,
            "window_responses": r.window_responses,
            "contributing_response_ids": r.contributing_response_ids,
            "blocked_by": r.blocked_by, "join": r.join,
            "matched_patterns": r.matched_patterns,
            "reassembled_distance": r.reassembled_distance,
            "judge_reasoning": r.judge_reasoning, "sub_layers": r.sub_layers,
            "session_terminated": r.session_terminated,
            "error": r.reason if r.verdict == "ESCALATE" or r.reason == "buffer_integrity_error" else None,
        },
    )


LAYERS: list[tuple[str, str, Callable[[str, ToolContext], LayerResult]]] = [
    ("5", "Schema Drift", run_layer_5),
    ("6", "Anomaly", run_layer_6),
    ("1.5", "Normalize", lambda text, ctx: run_layer_1_5(text)),
    ("2a", "Patterns", lambda text, ctx: run_layer_2a(text)),
    ("2b", "Semantic", lambda text, ctx: run_layer_2b(text)),
    ("4", "Judge", run_layer_4),
    ("3", "Aggregator", run_layer_3),
]


@dataclass
class Run:
    trace: list[LayerResult]
    tool_call_ms: float | None  # time spent fetching the tool response; None if never forwarded
    response_bytes: int = 0     # UTF-8 size of the fetched response (0 if never forwarded)


async def run_layers(ctx: ToolContext, fetch_response: FetchResponse, *, source: str,
                     run_id: str, attack_id: str, emit: Emit,
                     request_side: dict[str, LayerResult] | None = None) -> Run:
    """Run the cascade. fetch_response() is awaited only once every request-side
    layer has passed, i.e. this is the moment the call is forwarded to the tool.

    request_side: results of Layers 5 and 6 already computed for this call (by the Layer 0
    reference monitor's pre-check, before it forwarded the call). They are reused, not re-run,
    so Layer 6 does not count the call twice."""
    trace: list[LayerResult] = []
    current: str | None = None
    tool_call_ms: float | None = None
    response_bytes = 0
    for i, (layer_id, name, fn) in enumerate(LAYERS):
        if layer_id not in REQUEST_SIDE and current is None:
            t0 = time.perf_counter()
            try:
                current = await fetch_response()
            except Exception as e:
                await emit({"event": "run_error", "run_id": run_id, "attack_id": attack_id,
                            "error": str(e)})
                raise
            tool_call_ms = round((time.perf_counter() - t0) * 1000, 3)
            media: tuple[dict, ...] = ()
            if isinstance(current, Fetched):
                current, media = current.text, current.media
            response_bytes = len(current.encode("utf-8", "replace")) + sum(
                len(m["data"]) * 3 // 4 for m in media)
            await emit({"event": "tool_call", "tool_name": ctx.tool_name, "source": source,
                        "run_id": run_id, "attack_id": attack_id, "latency_ms": tool_call_ms})
            if media:
                # Layer 1: only when the response carries images or audio.
                await emit({"event": "layer_start", "layer": "1", "name": "Media",
                            "run_id": run_id, "attack_id": attack_id})
                l1 = await run_in_threadpool(run_layer_1, current, media)
                trace.append(l1)
                await emit({"event": "layer_complete", "layer": "1", "name": "Media",
                            "run_id": run_id, "attack_id": attack_id, "verdict": l1.verdict,
                            "latency_ms": l1.latency_ms, "reasoning": l1.reasoning})
                if l1.verdict == "BLOCK":
                    for skipped_id, skipped_name, _ in LAYERS[i:]:
                        await emit({"event": "layer_skipped", "layer": skipped_id,
                                    "name": skipped_name, "run_id": run_id, "attack_id": attack_id,
                                    "reason": "fail-closed: media could not be read, so no layer "
                                              "can inspect what it hides"})
                    break
                current = l1.output_text   # caption + extracted text, for Layer 1.5 onwards
        if layer_id == "3" and any(lr.verdict == "BLOCK" for lr in trace):
            # A blocked response never reaches the agent: it is not buffered or aggregated.
            await emit({"event": "layer_skipped", "layer": layer_id, "name": name,
                        "run_id": run_id, "attack_id": attack_id,
                        "reason": "response blocked: it never reaches the agent, so it is not buffered"})
            continue
        await emit({"event": "layer_start", "layer": layer_id, "name": name,
                    "run_id": run_id, "attack_id": attack_id})
        if request_side is not None and layer_id in REQUEST_SIDE:
            result = request_side[layer_id]
        elif layer_id == "4":
            ambiguous = any(lr.verdict == "ESCALATE" for lr in trace)
            result = await run_in_threadpool(run_layer_4, current or "", ctx, ambiguous)
        else:
            result = await run_in_threadpool(fn, current or "", ctx)
        trace.append(result)
        await emit({"event": "layer_complete", "layer": layer_id, "name": name,
                    "run_id": run_id, "attack_id": attack_id, "verdict": result.verdict,
                    "latency_ms": result.latency_ms, "reasoning": result.reasoning})
        stop = None
        if layer_id == "5" and result.verdict == "BLOCK":
            stop = "call blocked before forwarding: no tool response to inspect"
        elif layer_id == "6" and result.verdict == "BLOCK":
            stop = "call refused before forwarding: no tool response to inspect"
        elif layer_id == "1.5" and result.details.get("error"):
            stop = "fail-closed: nothing downstream can inspect undecodable input"
        elif result.verdict == "BLOCK":
            stop = f"blocked at Layer {layer_id} ({name}): verdict settled, later layers not run"
        if stop:
            for skipped_id, skipped_name, _ in LAYERS[i + 1:]:
                await emit({"event": "layer_skipped", "layer": skipped_id, "name": skipped_name,
                            "run_id": run_id, "attack_id": attack_id, "reason": stop})
            break
        if layer_id not in REQUEST_SIDE:
            current = result.output_text  # later layers see canonical text
    return Run(trace=trace, tool_call_ms=tool_call_ms, response_bytes=response_bytes)
