"""Latency benchmark of Layer 0 (the Rust reference monitor) on warm, benign traffic.

Run inside the compose network in two steps (the image need not be rebuilt; mount this file):

    R="docker compose run --rm --no-deps -v ./tools/core_latency.py:/app/tools/core_latency.py
       --entrypoint python certs -m tools.core_latency"
    $R --warmup 10 --calls 0          # warm the backend (models, verdict cache)
    docker compose restart core       # empty the core's overhead window (backend stays warm)
    $R --warmup 0 --calls 200         # measure

Each call is a real MCP tools/call of the benign search.query tool, from a fresh MCP session with
its own single-use capability token (as an agent would), through the core to the real mock MCP
server, inspected by the real backend layers. The verdict cache is warm after the first call, so
the judges do not dominate. Reported:

  core overhead      the core's own time per call, excluding worker and upstream time
                     (core/src/metrics.rs, GET /core/health). The window covers every call since
                     the core started, so measure right after a core restart with --warmup 0.
  end to end         client-side wall time of tools/call through the core
  direct             client-side wall time of the same call straight to the mock server
Writes nothing; prints a summary and the per-percentile table.
"""
from __future__ import annotations

import argparse
import statistics
import sys
import time

import httpx

from tools.core_e2e import CORE, DIRECT, RawAgent, text_of, token, trishul

HEALTH = "http://core:8766/core/health"


def pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(p * len(xs)))]


def one_call(url: str, q: dict) -> tuple[float, dict]:
    a = RawAgent(url, token("search.query"))
    a.start()
    a.rpc("tools/list")
    t0 = time.perf_counter()
    m = a.call("search.query", q, list_first=False)
    return (time.perf_counter() - t0) * 1000, m


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--calls", type=int, default=200)
    ap.add_argument("--warmup", type=int, default=10)
    a = ap.parse_args(argv)
    q = {"q": "quarterly report"}

    for _ in range(a.warmup):
        one_call(CORE, q)
    n0 = httpx.get(HEALTH, timeout=10).json()["overhead_ms"]["n"]

    e2e, direct, blocked = [], [], 0
    for i in range(a.calls):
        ms, m = one_call(CORE, q)
        e2e.append(ms)
        blocked += bool(trishul(m)) or not text_of(m)
        direct.append(one_call(DIRECT, q)[0])
    if not a.calls:
        print(f"warm-up only: {a.warmup} calls")
        return 0
    h = httpx.get(HEALTH, timeout=10).json()
    o = h["overhead_ms"]
    measured = o["n"] - n0

    print(f"calls measured: {a.calls} (after {a.warmup} warm-up calls); blocked or empty: {blocked}")
    print(f"core overhead window: n={o['n']} (this run {measured}); p50 {o['p50']:.3f}  "
          f"p95 {o['p95']:.3f}  p99 {o['p99']:.3f} ms")
    print(f"{'':14}{'p50':>10}{'p95':>10}{'p99':>10}{'mean':>10}  ms")
    for name, xs in (("end to end", e2e), ("direct", direct)):
        print(f"{name:<14}{pct(xs, .5):>10.1f}{pct(xs, .95):>10.1f}{pct(xs, .99):>10.1f}"
              f"{statistics.mean(xs):>10.1f}")
    if n0 or measured != a.calls:
        print(f"WARNING: the core window holds {o['n']} calls, not just this run's {a.calls}: "
              "restart the core and use --warmup 0 for a clean measurement")
    return 0 if blocked == 0 and measured == a.calls and not n0 else 1


if __name__ == "__main__":
    sys.exit(main())
