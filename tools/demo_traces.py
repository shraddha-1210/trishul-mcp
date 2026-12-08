"""Fire every catalog demo attack through the real backend and print one trace line per layer.

    python -m tools.demo_traces [--out FILE]

Real components: the FastAPI app (in-process TestClient, real lifespan), a real mock MCP server
on a real port (rug-pulling, as in the demo), the real layers and the real Ollama judge. The
audit and schema databases are temporary, so the demo's own databases are not touched.

A session attack (mode "session") is fired call by call in one session; it counts as blocked
when one of its calls is blocked. A flood attack (mode "flood", denial_of_wallet) goes to
POST /api/simulate/flood, which fires all of its calls concurrently, staggered by the catalog's
flood_stagger_s, in one session; each call's full trace is read back from its audit row. A flood
counts as defended under the cost rule at FLOOD_MAX_JUDGE_RUNS below.
Exit code 1 if any catalog attack is never blocked (a demo regression).
"""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

# A flood is a COST attack (its responses are harmless). It counts as defended when the judges ran at
# most FLOOD_MAX_JUDGE_RUNS times for it (identical content is judged once and cached), Layer 6
# refused every call past its cap before forwarding, and no call failed. (The first rule, "at most 5
# ALLOWs", predates the verdict cache: an ALLOW no longer costs a judge call.)
FLOOD_MAX_JUDGE_RUNS = 3


def trace_lines(trace: list[dict]) -> list[str]:
    return [f"   L{t['layer']:<4} {t['name']:<13} {t['verdict']:<8} "
            f"{t['latency_ms']:>9.2f} ms  {(t['reasoning'] or '')[:150]}" for t in trace]


def run_flood(client, att: dict, lines: list[str]) -> bool:
    """Fire the flood through the backend's concurrent endpoint. Returns True if blocked."""
    from workers.layer4_judges import consensus
    misses = consensus.CACHE.stats()["misses"]
    r = client.post("/api/simulate/flood", json={"attack_id": att["id"]})
    r.raise_for_status()
    f = r.json()
    allowed = [c["call"] for c in f["calls"] if c["final_verdict"] == "ALLOW"]
    lines.append(f"== {att['id']} FLOOD: {f['calls_sent']} calls, stagger {f['stagger_ms']:.0f} ms, "
                 f"wall {f['wall_ms']:.0f} ms, session {f['session_id']}")
    lines.append(f"   refused_by_l6={f['refused_by_l6']} first_l6_block_call={f['first_l6_block_call']} "
                 f"forwarded={f['forwarded']} judge_calls={f['judge_calls']} "
                 f"judge_failclosed={f['judge_timeouts']} allowed={len(allowed)} {allowed}")
    judge_runs = consensus.CACHE.stats()["misses"] - misses
    lines.append(f"   mechanisms: {f['mechanisms']} | real judge panel runs: {judge_runs}")
    for e in f["errors"]:
        lines.append(f"   ERROR call {e['call']}: HTTP {e['status']} {e['detail'][:200]}")
    for c in f["calls"]:
        trace = client.get(f"/api/audit/{c['audit_id']}").json()["trace"]
        lines.append(f"== {att['id']} call {c['call']}/{f['calls_sent']}: final {c['final_verdict']}"
                     f" blocked_at_layer={c['blocked_at_layer']} forwarded={c['forwarded']}"
                     f" mechanism={c['block_mechanism']} judge_error={c['judge_error']} l6={c['l6_verdict']}/{c['l6_reason']}"
                     f" window={c['calls_in_window']} score={c['anomaly_score']}"
                     f" total={c['total_latency_ms']:.0f} ms")
        lines.extend(trace_lines(trace))
    # A call that errored got no verdict: it neither reached the agent nor was blocked by a layer.
    tail_refused = all(c["blocked_at_layer"] == "6" for c in f["calls"] if c["call"] > 21)
    return judge_runs <= FLOOD_MAX_JUDGE_RUNS and tail_refused and not f["errors"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=None)
    a = ap.parse_args()

    from fastapi.testclient import TestClient

    from mock_server.server import serve_in_thread

    lines: list[str] = []
    leaked: list[str] = []
    with tempfile.TemporaryDirectory() as tmp, serve_in_thread(rug_pull=True) as base:
        os.environ["TRISHUL_AUDIT_DB"] = str(Path(tmp) / "audit.db")
        os.environ["TRISHUL_SCHEMA_DB"] = str(Path(tmp) / "snapshots.db")
        os.environ["TRISHUL_MCP_URL"] = f"{base}/mcp"
        from backend.main import app
        with TestClient(app) as client:
            for att in client.get("/api/attacks").json():
                if att["mode"] == "flood":
                    if not run_flood(client, att, lines):
                        leaked.append(att["id"])
                    continue
                steps = att.get("steps", 1)
                blocked = False
                for step in range(1, steps + 1):
                    req = {"attack_id": att["id"]}
                    if steps > 1:
                        req.update(session_id=f"demo-{att['id']}", step=step)
                    r = client.post("/api/simulate", json=req)
                    r.raise_for_status()
                    body = r.json()
                    call = f" call {step}/{steps}" if steps > 1 else ""
                    lines.append(f"== {att['id']}{call}: final {body['final_verdict']}"
                                 f" blocked_at_layer={body['blocked_at_layer']}"
                                 f" forwarded={body['forwarded']} total={body['total_latency_ms']:.0f} ms")
                    lines.extend(trace_lines(body["trace"]))
                    if body["final_verdict"] == "BLOCK":
                        blocked = True
                        break
                if not blocked:
                    leaked.append(att["id"])
    lines.append(f"RESULT: {'REGRESSION, reached the agent: ' + ', '.join(leaked) if leaked else 'all catalog attacks BLOCKED'}")
    text = "\n".join(lines)
    print(text)
    if a.out:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(text + "\n", encoding="utf-8")
    return 1 if leaked else 0


if __name__ == "__main__":
    sys.exit(main())
