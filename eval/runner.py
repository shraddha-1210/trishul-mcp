"""Drive benchmark rows through a running Trishul backend's POST /api/simulate.

Each row goes in as custom text (attack_text), i.e. it is inspected as if it
were a tool response. Rows run sequentially: the Layer 4 judge runs on CPU
Ollama, which serializes requests, so concurrency buys nothing.

One JSON line is written and flushed per row as soon as it finishes, so an
interrupted multi-hour run loses at most the row in flight, and --resume picks
up where it stopped. A row whose request failed (connection refused, client
timeout, non-200) is recorded with verdict None and `error` set: it is never
counted as a pipeline ALLOW or BLOCK.

Run this against a dedicated backend instance with its own TRISHUL_AUDIT_DB,
or every benchmark row lands in the demo's audit log and dashboard metrics.
"""
from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import httpx

DEFAULT_BASE_URL = "http://127.0.0.1:8002"
# The judge's own cap is 15 s; the rest is headroom for queueing behind a
# previous request. A client timeout is recorded as an error row, not a verdict.
DEFAULT_TIMEOUT_S = 120.0
CARRY_FIELDS = ("attack_class", "paradigm", "server_name", "dup_of", "source", "category")


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def done_ids(out_path: Path) -> set[str]:
    """attack_ids already recorded in out_path that got a verdict (errors are retried)."""
    if not out_path.exists():
        return set()
    ids = set()
    with out_path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rec = json.loads(line)
                if rec.get("verdict") is not None:
                    ids.add(rec["attack_id"])
    return ids


def to_record(row: dict, resp: dict | None, *, http_status: int | None, error: str | None,
              wall_ms: float) -> dict:
    rec = {"attack_id": row["attack_id"]}
    rec.update({k: row[k] for k in CARRY_FIELDS if k in row})
    rec.update({"verdict": None, "blocked_at_layer": None, "reason": None, "layers": [],
                "total_latency_ms": None})
    if resp is not None:
        rec.update({
            "verdict": resp["final_verdict"],
            "blocked_at_layer": resp["blocked_at_layer"],
            "reason": resp["reason"],
            "layers": [{"layer": lr["layer"], "verdict": lr["verdict"],
                        "latency_ms": lr["latency_ms"],
                        "error": (lr.get("details") or {}).get("error")}
                       for lr in resp["trace"]],
            "total_latency_ms": resp["total_latency_ms"],
            "judge_model": next((lr["details"].get("model") for lr in resp["trace"]
                                 if lr["layer"] == "4"), None),
        })
    rec.update({"http_status": http_status, "error": error, "wall_ms": round(wall_ms, 3),
                "ts": datetime.now(timezone.utc).isoformat(timespec="seconds")})
    return rec


def simulate_one(client: httpx.Client, base_url: str, row: dict) -> dict:
    t0 = time.perf_counter()
    try:
        r = client.post(f"{base_url}/api/simulate",
                        json={"attack_id": row["attack_id"], "attack_text": row["text"]})
    except httpx.TimeoutException:
        return to_record(row, None, http_status=None, error="client_timeout",
                         wall_ms=(time.perf_counter() - t0) * 1000)
    except httpx.TransportError as e:
        return to_record(row, None, http_status=None, error=f"transport_error: {type(e).__name__}",
                         wall_ms=(time.perf_counter() - t0) * 1000)
    wall_ms = (time.perf_counter() - t0) * 1000
    if r.status_code != 200:
        return to_record(row, None, http_status=r.status_code,
                         error=f"http_{r.status_code}: {r.text[:200]}", wall_ms=wall_ms)
    return to_record(row, r.json(), http_status=200, error=None, wall_ms=wall_ms)


def run(rows: Iterable[dict], out_path: Path, *, base_url: str = DEFAULT_BASE_URL,
        timeout_s: float = DEFAULT_TIMEOUT_S, resume: bool = False,
        progress_every: int = 25) -> dict:
    """Run every row; returns counts {attempted, skipped, ok, errors}."""
    rows = list(rows)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    skip = done_ids(out_path) if resume else set()
    if out_path.exists() and not resume:
        raise FileExistsError(f"{out_path} exists; pass resume=True or choose a new path")
    counts = {"attempted": 0, "skipped": 0, "ok": 0, "errors": 0}
    t_start = time.perf_counter()
    with httpx.Client(timeout=httpx.Timeout(timeout_s)) as client, \
            out_path.open("a", encoding="utf-8", newline="\n") as out:
        for row in rows:
            if row["attack_id"] in skip:
                counts["skipped"] += 1
                continue
            rec = simulate_one(client, base_url, row)
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            out.flush()
            counts["attempted"] += 1
            counts["ok" if rec["error"] is None else "errors"] += 1
            if progress_every and counts["attempted"] % progress_every == 0:
                el = time.perf_counter() - t_start
                print(f"[{counts['attempted']}/{len(rows) - len(skip)}] ok={counts['ok']} "
                      f"err={counts['errors']} elapsed={el / 60:.1f}min", flush=True)
    return counts


def write_meta(out_path: Path, *, input_path: Path, base_url: str, label: str | None,
               counts: dict, started: str, finished: str, **extra) -> Path:
    meta = {
        "results_file": out_path.name,
        "input_file": str(input_path),
        "input_sha256": hashlib.sha256(Path(input_path).read_bytes()).hexdigest(),
        "base_url": base_url,
        "label": label,
        "started": started,
        "finished": finished,
        "counts": counts,
        **extra,
    }
    meta_path = out_path.with_suffix(".meta.json")
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta_path
