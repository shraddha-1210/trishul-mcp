"""Train, calibrate and export the Layer 6 IsolationForest.

    python -m training.train_l6_isoforest                # train + calibrate + export
    python -m training.train_l6_isoforest --run-eval     # score the frozen EVAL traffic once

Data (all synthetic, see training/l6_traffic.py):
  TRAIN      benign sessions only (unsupervised fit)             seed 601
  CALIBRATE  benign + denial-of-wallet sessions (threshold)      seed 602
  EVAL       benign + denial-of-wallet sessions (reported once)  seed 603
TRAIN and CALIBRATE draw response sizes from the CALIBRATE half of the frozen benign split,
EVAL from the EVAL half.

Model: StandardScaler -> IsolationForest(contamination from config/layer6.yaml, 100 trees,
random_state 42). Score = -score_samples (higher is more anomalous). A call is refused when
score >= threshold, or when the session has more than escalation_rate_cap calls in the window.

Threshold: swept over the CALIBRATE scores. A session counts as flagged when any of its calls
is refused; a flood counts as caught when a call of the flood itself is refused. The exported
threshold is the session-level F1 peak (ties: fewest refused benign calls, then the lowest
threshold). The sweep table also
reports the smallest threshold with zero flagged benign CALIBRATE sessions.

Exports models/l6_isoforest.joblib, models/l6_scaler.joblib, models/l6_threshold.json.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

import numpy as np

from training import l6_traffic
from workers.layer6_anomaly import features
from workers.layer6_anomaly.layer import load_config

ROOT = Path(__file__).resolve().parents[1]
SEEDS = {"train": 601, "calibrate": 602, "eval": 603}
SIZES = {"train": (3000, 0), "calibrate": (500, 200), "eval": (500, 200)}   # (benign, dow) sessions
RESULTS = ROOT / "eval" / "results"


def build(split: str, window_seconds: float, burst_seconds: float, n_benign: int | None = None,
          n_dow: int | None = None) -> list[tuple[l6_traffic.Session, np.ndarray]]:
    nb, nd = SIZES[split]
    nb, nd = (nb if n_benign is None else n_benign), (nd if n_dow is None else n_dow)
    pool = l6_traffic.response_size_pool("eval" if split == "eval" else "calibrate")
    sessions = l6_traffic.make_sessions(SEEDS[split], nb, nd, pool, split)
    return [(s, l6_traffic.session_rows(s, window_seconds, burst_seconds)) for s in sessions]


def fit(train_rows: np.ndarray, contamination: float):
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    scaler = StandardScaler().fit(train_rows)
    forest = IsolationForest(n_estimators=100, contamination=contamination, random_state=42)
    forest.fit(scaler.transform(train_rows))
    return forest, scaler


def score_all(forest, scaler, data) -> list[np.ndarray]:
    return [-forest.score_samples(scaler.transform(rows)) for _, rows in data]


def evaluate(data, scores: list[np.ndarray], threshold: float, cap: int) -> dict:
    """Session-level and call-level outcome of 'refuse when score >= threshold or count > cap'."""
    tp = fn = fp = tn = 0
    benign_calls = benign_blocked = prefix_calls = prefix_blocked = 0
    first_block: list[int] = []
    caught_by_model = caught_by_cap = 0
    for (s, rows), sc in zip(data, scores):
        over_cap = rows[:, 0] > cap
        blocked = (sc >= threshold) | over_cap
        if s.label == "benign":
            benign_calls += len(sc)
            benign_blocked += int(blocked.sum())
            fp += bool(blocked.any())
            tn += not blocked.any()
            continue
        k = s.flood_start
        prefix_calls += k
        prefix_blocked += int(blocked[:k].sum())
        flood = blocked[k:]
        if flood.any():
            tp += 1
            i = int(np.argmax(flood))
            first_block.append(i + 1)
            if sc[k + i] >= threshold:
                caught_by_model += 1
            else:
                caught_by_cap += 1
        else:
            fn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fb = np.asarray(first_block) if first_block else np.asarray([0])
    return {
        "threshold": round(float(threshold), 6), "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
        "benign_sessions_flagged_pct": round(100 * fp / (fp + tn), 2) if fp + tn else 0.0,
        "benign_calls": benign_calls, "benign_calls_blocked": benign_blocked,
        "benign_calls_blocked_pct": round(100 * benign_blocked / benign_calls, 3) if benign_calls else 0.0,
        "dow_prefix_calls": prefix_calls, "dow_prefix_calls_blocked": prefix_blocked,
        "first_block_call_median": float(np.median(fb)), "first_block_call_p90": float(np.percentile(fb, 90)),
        "first_block_call_max": int(fb.max()),
        "floods_first_caught_by_model": caught_by_model, "floods_first_caught_by_cap": caught_by_cap,
    }


def sweep(data, scores: list[np.ndarray], cap: int, steps: int = 200) -> list[dict]:
    allsc = np.concatenate(scores)
    grid = np.unique(np.round(np.linspace(allsc.min(), allsc.max() + 1e-6, steps), 6))
    return [evaluate(data, scores, float(t), cap) for t in grid]


def pick_f1_peak(table: list[dict]) -> dict:
    """Highest session-level F1. Ties: fewest refused benign calls, then the LOWEST threshold,
    which at equal F1 and equal benign cost is the one that refuses floods earliest."""
    best = max(r["f1"] for r in table)
    tied = [r for r in table if r["f1"] == best]
    fewest = min(r["benign_calls_blocked"] for r in tied)
    return min((r for r in tied if r["benign_calls_blocked"] == fewest), key=lambda r: r["threshold"])


def pick_zero_benign(table: list[dict]) -> dict | None:
    zero = [r for r in table if r["fp"] == 0]
    return min(zero, key=lambda r: r["threshold"]) if zero else None


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-eval", action="store_true",
                    help="score the frozen EVAL traffic with the exported artifacts")
    ap.add_argument("--threshold-rule", choices=("f1_peak", "zero_benign"), default="f1_peak")
    a = ap.parse_args()
    cfg = load_config()

    if a.run_eval:
        import joblib
        meta = json.loads(cfg.threshold_path.read_text(encoding="utf-8"))
        forest, scaler = joblib.load(cfg.model_path), joblib.load(cfg.scaler_path)
        data = build("eval", cfg.window_seconds, cfg.burst_seconds)
        scores = score_all(forest, scaler, data)
        res = evaluate(data, scores, meta["threshold"], cfg.escalation_rate_cap)
        cap_only = evaluate(data, scores, float("inf"), cfg.escalation_rate_cap)
        out = {"split": "eval", "seed": SEEDS["eval"], "sessions": dict(zip(("benign", "dow"), SIZES["eval"])),
               "model_sha256": _sha(cfg.model_path), "threshold_rule": meta["threshold_rule"],
               "layer6": res, "static_cap_only": cap_only}
        RESULTS.mkdir(parents=True, exist_ok=True)
        path = RESULTS / f"l6_eval_{time.strftime('%Y%m%d')}.json"
        path.write_text(json.dumps(out, indent=1), encoding="utf-8")
        print(json.dumps(out, indent=1))
        print(f"wrote {path}")
        return 0

    t0 = time.time()
    train = build("train", cfg.window_seconds, cfg.burst_seconds)
    train_rows = np.concatenate([rows for _, rows in train])
    forest, scaler = fit(train_rows, cfg.contamination)
    cal = build("calibrate", cfg.window_seconds, cfg.burst_seconds)
    cal_scores = score_all(forest, scaler, cal)
    table = sweep(cal, cal_scores, cfg.escalation_rate_cap)
    peak, zero = pick_f1_peak(table), pick_zero_benign(table)
    chosen = peak if a.threshold_rule == "f1_peak" or zero is None else zero
    cap_only = evaluate(cal, cal_scores, float("inf"), cfg.escalation_rate_cap)
    train_scores = -forest.score_samples(scaler.transform(train_rows))

    import joblib
    import sklearn
    cfg.model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(forest, cfg.model_path)
    joblib.dump(scaler, cfg.scaler_path)
    meta = {
        "threshold": chosen["threshold"], "threshold_rule": a.threshold_rule,
        "score": "-IsolationForest.score_samples (higher is more anomalous); refuse when score >= threshold",
        "feature_names": list(features.FEATURE_NAMES),
        "window_seconds": cfg.window_seconds, "burst_seconds": cfg.burst_seconds, "contamination": cfg.contamination,
        "escalation_rate_cap": cfg.escalation_rate_cap,
        "n_estimators": 100, "random_state": 42, "sklearn": sklearn.__version__,
        "seeds": SEEDS, "sessions": {k: {"benign": b, "dow": d} for k, (b, d) in SIZES.items()},
        "train_rows": int(len(train_rows)),
        "train_score_quantiles": {q: round(float(np.quantile(train_scores, float(q))), 6)
                                  for q in ("0.5", "0.9", "0.98", "0.999", "1.0")},
        "calibrate": {"f1_peak": peak, "zero_benign": zero, "chosen": chosen,
                      "static_cap_only": cap_only},
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "data": "synthetic traffic (training/l6_traffic.py); no recorded MCP traffic exists",
    }
    cfg.threshold_path.write_text(json.dumps(meta, indent=1), encoding="utf-8")
    RESULTS.mkdir(parents=True, exist_ok=True)
    sweep_path = RESULTS / f"l6_calibration_{time.strftime('%Y%m%d')}.json"
    sweep_path.write_text(json.dumps({"meta": meta, "sweep": table}, indent=1), encoding="utf-8")

    print(f"train: {len(train)} benign sessions, {len(train_rows)} calls; "
          f"calibrate: {len(cal)} sessions; {time.time() - t0:.1f} s")
    print("train score quantiles:", meta["train_score_quantiles"])
    for name, r in (("F1 peak", peak), ("zero benign", zero), ("static cap only", cap_only)):
        print(f"{name}: {json.dumps(r)}")
    print(f"exported threshold {chosen['threshold']} ({a.threshold_rule}) -> {cfg.threshold_path}")
    print(f"sweep table -> {sweep_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
