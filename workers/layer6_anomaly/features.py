"""Layer 6 feature vector: one row per incoming call, computed from the session's sliding window.

The same function builds the training rows (training/train_l6_isoforest.py replays synthetic
sessions through it) and the live rows (layer.py), so there is one definition of every feature.

The window is the session's calls of the last `window_seconds`, INCLUDING the call being
scored. A call that has not completed yet (the one being scored, or one still being inspected)
has no response size, latency or judge flag; the three completion features are computed over
the completed calls only and are 0.0 when there are none.

Feature list: the specification's three (implementation.md §3.8: count, escalate ratio,
latency spread) plus the owner's five defaults (request rate per tool, response size,
tool-mix entropy, time-of-day, session duration). Time-of-day is two columns (sin, cos).
Request rate per tool is measured at two horizons: the whole window and the last few seconds.
The short horizon was added after the first calibration (eval/results/l6_calibration_20261115_r1.json)
showed that the window-level features alone never beat the static cap.
"""
from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass

FEATURE_NAMES: tuple[str, ...] = (
    "calls_in_window",        # spec "count": calls of this session inside the window
    "tool_calls_in_window",   # request rate per tool: calls to the current tool inside the window
    "tool_calls_in_burst",    # the same rate at a short horizon: calls to the current tool in the
                              # last burst_seconds (implementor choice, see config/layer6.yaml)
    "tool_mix_entropy",       # Shannon entropy (bits) of the tools called inside the window
    "mean_response_bytes",    # mean response size of the completed calls inside the window
    "escalate_ratio",         # spec: share of completed calls that were sent to the judge
    "latency_spread_ms",      # spec: population std of the completed calls' tool latency
    "hour_sin",               # time-of-day, 24 h cycle
    "hour_cos",
    "session_duration_s",     # seconds since the session's first call
)


@dataclass(frozen=True)
class CallRecord:
    ts: float                          # arrival time, epoch seconds
    tool: str
    completed_ts: float | None = None  # None: still in flight (or blocked before forwarding)
    response_bytes: int | None = None
    latency_ms: float | None = None    # upstream tool latency
    judge_ran: bool | None = None


def hour_of_day(ts: float, utc_offset_s: float = 0.0) -> float:
    """Fractional hour 0..24 of an epoch timestamp, shifted by a fixed UTC offset."""
    return ((ts + utc_offset_s) % 86400.0) / 3600.0


DEFAULT_BURST_SECONDS = 5.0


def compute(window: list[CallRecord], now: float, tool: str, first_seen: float,
            utc_offset_s: float = 0.0, burst_seconds: float = DEFAULT_BURST_SECONDS) -> list[float]:
    """`window`: this session's calls with now - window_seconds < ts <= now, including the
    current call (ts == now, tool == `tool`). Order does not matter."""
    n = len(window)
    if n == 0:
        raise ValueError("the window must contain at least the call being scored")
    tools = Counter(r.tool for r in window)
    burst = sum(1 for r in window if r.tool == tool and r.ts > now - burst_seconds)
    entropy = -sum((c / n) * math.log2(c / n) for c in tools.values())
    done = [r for r in window if r.completed_ts is not None and r.completed_ts <= now
            and r.response_bytes is not None]
    if done:
        mean_bytes = sum(r.response_bytes for r in done) / len(done)
        esc = sum(1 for r in done if r.judge_ran) / len(done)
        lats = [r.latency_ms or 0.0 for r in done]
        mu = sum(lats) / len(lats)
        spread = math.sqrt(sum((x - mu) ** 2 for x in lats) / len(lats))
    else:
        mean_bytes = esc = spread = 0.0
    angle = 2 * math.pi * hour_of_day(now, utc_offset_s) / 24.0
    return [float(n), float(tools[tool]), float(burst), entropy + 0.0, mean_bytes, esc, spread,
            math.sin(angle), math.cos(angle), max(0.0, now - first_seen)]
