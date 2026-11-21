"""Synthetic agent traffic for Layer 6: benign sessions and denial-of-wallet floods.

There is no recorded MCP traffic in this project, so every session here is generated. The
shapes below are the implementor's assumptions (docs/limitations.md), not measurements:

Benign session: an agent works in turns. Between turns it "thinks" (log-normal gap, median
12 s). A turn is one call (65%), a parallel batch of 2 to 4 calls 20 to 300 ms apart (20%),
or a pagination run of 3 to 8 calls to one tool 1 to 4 s apart (15%). A session uses 1 to 6
tools with Zipf-like preference and lasts a log-normal time (median 4 min, 5 s to 1 h).

Denial-of-wallet session: optionally a benign prefix (50%), then a flood of 30 to 300 calls
at a log-uniform rate between 0.3 and 20 calls per second, to one tool (90%) or two.

Every call gets an upstream latency (log-normal, median 150 ms), an inspection delay before
its outcome is recorded (log-normal, median 2 s), a response size drawn from a pool of real
benign response sizes, and a 97% chance that the judge ran.

Start times follow one time-of-day distribution for benign and flood sessions alike (70%
around 14:00, 30% uniform), so time-of-day carries no label information by construction.

Everything is seeded: the same seed gives the same sessions.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from workers.layer6_anomaly import features
from workers.layer6_anomaly.features import CallRecord

ROOT = Path(__file__).resolve().parents[1]
BENIGN = ROOT / "data" / "benchmarks" / "benign"
DAY0 = 1_700_000_000 - (1_700_000_000 % 86400)   # a fixed midnight; only the hour matters


@dataclass
class Session:
    session_id: str
    label: str                     # "benign" | "dow"
    calls: list[CallRecord]        # sorted by arrival
    flood_start: int | None = None  # index of the first flood call (dow only)


def response_size_pool(half: str) -> np.ndarray:
    """UTF-8 sizes of the real benign responses in one half of the frozen benign split
    ("calibrate" or "eval")."""
    split = json.loads((BENIGN / "split.json").read_text(encoding="utf-8"))
    ids = set(split[half])
    sizes = []
    with open(BENIGN / "benign.jsonl", encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            if row["attack_id"] in ids:
                sizes.append(len(row["text"].encode("utf-8")))
    if not sizes:
        raise RuntimeError(f"no benign rows in split half {half!r}")
    return np.asarray(sizes)


def _start_ts(rng: np.random.Generator) -> float:
    hour = rng.normal(14.0, 3.0) % 24 if rng.random() < 0.7 else rng.uniform(0, 24)
    return DAY0 + hour * 3600.0


def _call(rng: np.random.Generator, ts: float, tool: str, sizes: np.ndarray) -> CallRecord:
    latency = float(np.clip(rng.lognormal(np.log(150.0), 0.9), 5.0, 30_000.0))
    inspect = float(np.clip(rng.lognormal(np.log(2.0), 0.6), 0.05, 30.0))
    return CallRecord(ts=ts, tool=tool, completed_ts=ts + latency / 1000.0 + inspect,
                      response_bytes=int(rng.choice(sizes)), latency_ms=latency,
                      judge_ran=bool(rng.random() < 0.97))


def benign_calls(rng: np.random.Generator, start: float, sizes: np.ndarray,
                 duration: float | None = None) -> list[CallRecord]:
    n_tools = int(rng.choice([1, 2, 3, 4, 5, 6], p=[0.15, 0.25, 0.25, 0.20, 0.10, 0.05]))
    tools = [f"tool{i}" for i in range(n_tools)]
    weights = np.array([1.0 / (i + 1) for i in range(n_tools)])
    weights /= weights.sum()
    if duration is None:
        duration = float(np.clip(rng.lognormal(np.log(240.0), 1.0), 5.0, 3600.0))
    calls: list[CallRecord] = []
    t = start
    while True:
        kind = rng.random()
        if kind < 0.65:
            calls.append(_call(rng, t, str(rng.choice(tools, p=weights)), sizes))
        elif kind < 0.85:
            for _ in range(int(rng.integers(2, 5))):
                calls.append(_call(rng, t, str(rng.choice(tools, p=weights)), sizes))
                t += float(rng.uniform(0.02, 0.3))
        else:
            tool = str(rng.choice(tools, p=weights))
            for _ in range(int(rng.integers(3, 9))):
                calls.append(_call(rng, t, tool, sizes))
                t += float(rng.uniform(1.0, 4.0))
        t += float(np.clip(rng.lognormal(np.log(12.0), 0.8), 1.5, 300.0))
        if t - start > duration:
            return calls


def benign_session(rng: np.random.Generator, sid: str, sizes: np.ndarray) -> Session:
    return Session(sid, "benign", benign_calls(rng, _start_ts(rng), sizes))


def dow_session(rng: np.random.Generator, sid: str, sizes: np.ndarray) -> Session:
    start = _start_ts(rng)
    calls: list[CallRecord] = []
    t = start
    if rng.random() < 0.5:
        calls = benign_calls(rng, start, sizes,
                             duration=float(np.clip(rng.lognormal(np.log(90.0), 0.8), 5.0, 900.0)))
        t = calls[-1].ts + float(np.clip(rng.lognormal(np.log(12.0), 0.8), 1.5, 300.0))
    flood_start = len(calls)
    rate = float(np.exp(rng.uniform(np.log(0.3), np.log(20.0))))     # calls per second
    tools = ["tool0"] if rng.random() < 0.9 else ["tool0", "tool1"]
    for _ in range(int(rng.integers(30, 301))):
        calls.append(_call(rng, t, str(rng.choice(tools)), sizes))
        t += float(rng.exponential(1.0 / rate))
    return Session(sid, "dow", calls, flood_start)


def make_sessions(seed: int, n_benign: int, n_dow: int, sizes: np.ndarray,
                  prefix: str) -> list[Session]:
    rng = np.random.default_rng(seed)
    out = [benign_session(rng, f"{prefix}-benign-{i:05d}", sizes) for i in range(n_benign)]
    out += [dow_session(rng, f"{prefix}-dow-{i:05d}", sizes) for i in range(n_dow)]
    return out


def session_rows(s: Session, window_seconds: float,
                 burst_seconds: float = features.DEFAULT_BURST_SECONDS) -> np.ndarray:
    """One feature row per call, exactly as Layer 6 would compute it when the call arrives
    (open loop: every earlier call is assumed to have been forwarded)."""
    rows = []
    first = s.calls[0].ts
    lo = 0
    for i, c in enumerate(s.calls):
        while s.calls[lo].ts <= c.ts - window_seconds:
            lo += 1
        window = s.calls[lo:i]
        # Earlier calls count as completed only if their outcome was recorded by now.
        seen = [w if w.completed_ts <= c.ts else CallRecord(w.ts, w.tool) for w in window]
        seen.append(CallRecord(c.ts, c.tool))
        rows.append(features.compute(seen, c.ts, c.tool, first, 0.0, burst_seconds))
    return np.asarray(rows, dtype=float)
