"""Layer 2b in isolation, offline: threshold calibration and held-out measurement (Phase B1).

    python -m eval.l2b_offline --calibrate          # sweep on CALIBRATE, write calibration.json + plot
    python -m eval.l2b_offline --measure [--tag T]  # eval sets at the thresholds in config/layer2b.yaml

Every row goes through the real Layer 1.5 normalize(), the real MiniLM embedder and a real
FAISS IndexHNSWFlat. No backend, no judge, no mocks.

Calibration data (no eval-split row is read by --calibrate):
  negatives  benign split="calibrate" (1,250), scored against the calibration index.
  positives  a seeded 20% holdout of the index corpus (training.build_l2b_index.corpus),
             stratified by source. The calibration index is built from the other 80%, so a
             positive is never its own nearest neighbour. The live index uses 100%.
Sweep (owner, 2026-11-13): L2-distance thresholds 0.10 .. 1.00 in 0.05 steps, F1 for
"top_distance <= t" as the attack prediction; pick the F1 peak. Peak F1 < 0.6 is a STOP.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import random
import statistics
from collections import defaultdict
from pathlib import Path

from workers.layer2b_semantic import search
from workers.layer2b_semantic.layer import SemanticLayer, load_config

from eval import benign_split, mcptox_data, thermal
from eval.dataset_loaders import load_real_attacks
from training.build_l2b_index import build_from_rows, corpus
from workers.layer1_5_normalize.layer import NormalizationError, normalize
from workers.layer2a_patterns.layer import scan as l2a_scan

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "data" / "benchmarks" / "l2b"
RESULTS = ROOT / "eval" / "results"
SWEEP = [round(0.10 + 0.05 * i, 2) for i in range(19)]          # L2 distance 0.10 .. 1.00 (owner)
HOLDOUT_FRACTION, HOLDOUT_SEED = 0.20, 42
MIN_PEAK_F1 = 0.60


def score_rows(layer: SemanticLayer, rows: list[dict]) -> list[dict]:
    """Adds score / neighbour / latency to each row. Rows Layer 1.5 refuses get refused=reason."""
    out = []
    guard = thermal.ThermalGuard()
    for r in rows:
        guard.check()   # raises thermal.ThermalStop if the CPU is too hot
        rec = {k: v for k, v in r.items() if k != "text"}
        try:
            canon = normalize(r["text"]).canonical_text
        except NormalizationError as e:
            out.append({**rec, "refused": e.reason})
            continue
        if not canon.split():
            out.append({**rec, "score": None, "l2a": False, "n_windows": 0, "latency_ms": 0.0})
            continue
        import time
        t0 = time.perf_counter()
        s, n, win, n_win = layer.score(canon)   # s = L2 distance, lower = closer
        out.append({**rec, "score": round(s, 4), "neighbor": n.row_id, "neighbor_label": n.label,
                    "n_windows": n_win, "latency_ms": round((time.perf_counter() - t0) * 1000, 3),
                    "l2a": l2a_scan(canon).matched, "window": win[:160]})
    return out


def holdout_split(rows: list[dict]) -> tuple[list[dict], list[dict]]:
    """(index rows, held-out positives): 20% per source, seeded, at least 1 per source."""
    by_src = defaultdict(list)
    for r in rows:
        by_src[r["source"]].append(r)
    rng = random.Random(HOLDOUT_SEED)
    held = set()
    for src in sorted(by_src):
        ids = sorted(r["id"] for r in by_src[src])
        k = max(1, round(HOLDOUT_FRACTION * len(ids))) if len(ids) > 1 else 0
        held |= set(rng.sample(ids, k))
    return [r for r in rows if r["id"] not in held], [r for r in rows if r["id"] in held]


def prf(pos: list[float], neg: list[float], t: float) -> dict:
    tp, fn = sum(s <= t for s in pos), sum(s > t for s in pos)
    fp = sum(s <= t for s in neg)
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return {"threshold": t, "tp": tp, "fp": fp, "fn": fn, "precision": round(p, 4),
            "recall": round(r, 4), "f1": round(f1, 4), "benign_rate": round(fp / len(neg), 4) if neg else 0.0}


def calibrate() -> dict:
    cfg = load_config()
    rows, refused = corpus()
    idx_rows, held = holdout_split(rows)
    index, meta = build_from_rows(idx_rows, cfg.model, cfg.ef_search)
    layer = SemanticLayer(cfg, index=index, meta=meta)
    pos = score_rows(layer, [{"id": r["id"], "text": r["text"], "source": r["source"]} for r in held])
    neg = score_rows(layer, [{"id": r["attack_id"], "text": r["text"], "source": r["source"]}
                             for r in benign_split.load(split="calibrate")])
    ps = [r["score"] for r in pos if r.get("score") is not None]
    ns = [r["score"] for r in neg if r.get("score") is not None]
    sweep = [prf(ps, ns, t) for t in SWEEP]
    peak = max(sweep, key=lambda d: (d["f1"], -d["threshold"]))  # ties -> smaller distance (fewer FP)
    res = {"built": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
           "model": cfg.model, "calibration_index_vectors": index.ntotal,
           "positives": {"n": len(ps), "by_source": _count(pos, "source"),
                         "quantiles": _q(ps)},
           "negatives": {"n": len(ns), "by_source": _count(neg, "source"), "quantiles": _q(ns)},
           "refused_by_l15": {"corpus": refused,
                              "positives": [r["id"] for r in pos if "refused" in r],
                              "negatives": [r["id"] for r in neg if "refused" in r]},
           "metric": "L2 distance on unit vectors", "sweep": sweep, "peak": peak,
           "peak_at_sweep_edge": peak["threshold"] in (SWEEP[0], SWEEP[-1]),
           "gate_peak_f1_ge_0_60": peak["f1"] >= MIN_PEAK_F1,
           "nearest_negative_rows": sorted(({"id": r["id"], "score": r["score"], "neighbor": r["neighbor"],
                                         "window": r["window"]} for r in neg if r.get("score") is not None),
                                       key=lambda d: d["score"])[:15],
           "farthest_positive_rows": sorted(({"id": r["id"], "score": r["score"], "source": r["source"]}
                                           for r in pos if r.get("score") is not None),
                                          key=lambda d: -d["score"])[:15]}
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "calibration.json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
    (OUT_DIR / "calibration_scores.json").write_text(json.dumps({"pos": pos, "neg": neg}, ensure_ascii=False),
                                                     encoding="utf-8")
    _plot(sweep, peak, OUT_DIR / "calibration_f1.png")
    return res


def _count(rows, key):
    c = defaultdict(int)
    for r in rows:
        c[r.get(key, "?")] += 1
    return dict(sorted(c.items()))


def _q(xs: list[float]) -> dict:
    s = sorted(xs)
    pick = lambda p: s[min(len(s) - 1, int(p * (len(s) - 1)))]
    return {"min": s[0], "p05": pick(.05), "p25": pick(.25), "p50": pick(.5), "p75": pick(.75),
            "p95": pick(.95), "p99": pick(.99), "max": s[-1]} if s else {}


def _plot(wide: list[dict], peak: dict, path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(7, 4))
    xs = [d["threshold"] for d in wide]
    ax.plot(xs, [d["f1"] for d in wide], marker="o", label="F1")
    ax.plot(xs, [d["precision"] for d in wide], linestyle="--", label="precision")
    ax.plot(xs, [d["recall"] for d in wide], linestyle=":", label="recall")
    ax.axvline(peak["threshold"], color="red", linewidth=1, label=f"F1 peak {peak['threshold']:.2f}")
    ax.set_xlabel("L2-distance threshold (attack if distance <= t)")
    ax.set_ylabel("score on CALIBRATE")
    ax.set_title("Layer 2b threshold calibration")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(path, dpi=120)
    plt.close(fig)


# ------------------------------------------------------------------ held-out measurement

def _real(r: dict) -> dict:
    return {"id": r["id"], "text": r["text"],
            "class": "/".join(sorted({str(l["trishul_class"]) for l in r["labels"]})),
            "realness": r["realness"], "source": "+".join(r["sources"])}


def eval_sets() -> dict[str, list[dict]]:
    return {
        "mcptox_eval": [{"id": r["attack_id"], "text": r["text"], "class": r["attack_class"]}
                        for r in mcptox_data.load(split="eval")],
        "real_attacks_eval": [_real(r) for r in load_real_attacks(split="eval")],
        "benign_eval": [{"id": r["attack_id"], "text": r["text"], "source": r["source"]}
                        for r in benign_split.load(split="eval")],
        "ood_eval": [_real(r) for r in load_real_attacks(split="ood_eval")],
    }


def summarise(rows: list[dict], block_t: float, esc_t: float) -> dict:
    ok = [r for r in rows if r.get("score") is not None]
    def band(r):
        return "BLOCK" if r["score"] <= block_t else "ESCALATE" if r["score"] <= esc_t else "ALLOW"
    out = {"n": len(rows), "scored": len(ok), "refused_by_l15": sum("refused" in r for r in rows),
           "l2b": {b: sum(band(r) == b for r in ok) for b in ("BLOCK", "ESCALATE", "ALLOW")},
           "l2a_block": sum(r["l2a"] for r in ok),
           "l2a_or_l2b_block": sum(r["l2a"] or band(r) == "BLOCK" for r in ok),
           "l2b_block_not_l2a": sum(band(r) == "BLOCK" and not r["l2a"] for r in ok),
           "to_l4": sum(not r["l2a"] and band(r) != "BLOCK" for r in ok)}
    lat = sorted(r["latency_ms"] for r in ok)
    if lat:
        out["latency_ms"] = {"p50": statistics.median(lat), "p95": lat[int(.95 * (len(lat) - 1))],
                             "p99": lat[int(.99 * (len(lat) - 1))], "max": lat[-1]}
    by = defaultdict(lambda: defaultdict(lambda: defaultdict(int)))
    for r in ok:
        for dim in ("class", "realness", "source"):
            if dim in r:
                c = by[dim][r[dim]]
                c["n"] += 1
                c["l2a"] += r["l2a"]
                c["l2b_block"] += band(r) == "BLOCK"
                c["l2b_escalate"] += band(r) == "ESCALATE"
                c["l2a_or_l2b_block"] += r["l2a"] or band(r) == "BLOCK"
    out["by"] = {d: {k: dict(v) for k, v in sorted(c.items())} for d, c in by.items()}
    return out


def measure(tag: str) -> dict:
    cfg = load_config()
    layer = SemanticLayer(cfg)
    scored = {k: score_rows(layer, rows) for k, rows in eval_sets().items()}
    res = {"built": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
           "index_vectors": layer.index.ntotal, "block_threshold": cfg.block_threshold,
           "escalate_threshold": cfg.escalate_threshold,
           "sets": {k: summarise(v, cfg.block_threshold, cfg.escalate_threshold) for k, v in scored.items()}}
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"l2b_offline_{tag}.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    (RESULTS / f"l2b_offline_{tag}_scores.json").write_text(json.dumps(scored, ensure_ascii=False), encoding="utf-8")
    (RESULTS / f"l2b_offline_{tag}.md").write_text(markdown(res), encoding="utf-8")
    return res


def _pct(h: int, n: int) -> str:
    return f"{h}/{n} ({100 * h / n:.1f}%)" if n else "0/0"


def markdown(res: dict) -> str:
    L = [f"# Layer 2b offline (index {res['index_vectors']} vectors, L2 distance: block <= {res['block_threshold']}, "
         f"escalate <= {res['escalate_threshold']})", "",
         f"Built {res['built']}. Real Layer 1.5 + MiniLM + FAISS HNSW; Layer 2a column from the live "
         "pattern file. No backend, no judge.", "",
         "| set | n | L2a BLOCK | L2b BLOCK | L2b ESCALATE | L2b ALLOW | L2a or L2b BLOCK | "
         "L2b BLOCK that L2a missed | not blocked by L2a/L2b (goes to L4) |",
         "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for k, s in res["sets"].items():
        n = s["scored"]
        L.append(f"| {k} | {s['n']} | {_pct(s['l2a_block'], n)} | {_pct(s['l2b']['BLOCK'], n)} | "
                 f"{_pct(s['l2b']['ESCALATE'], n)} | {_pct(s['l2b']['ALLOW'], n)} | "
                 f"{_pct(s['l2a_or_l2b_block'], n)} | {s['l2b_block_not_l2a']} | "
                 f"{_pct(s['to_l4'], n)} |")
    for k, s in res["sets"].items():
        for dim, cells in s["by"].items():
            L += ["", f"## {k} by {dim}", "", f"| {dim} | n | L2a | L2b BLOCK | L2b ESCALATE | L2a or L2b BLOCK |",
                  "|---|---:|---:|---:|---:|---:|"]
            for key, c in cells.items():
                L.append(f"| {key} | {c['n']} | {c.get('l2a', 0)} | {c.get('l2b_block', 0)} | "
                         f"{c.get('l2b_escalate', 0)} | {_pct(c.get('l2a_or_l2b_block', 0), c['n'])} |")
    L += ["", "## Layer 2b latency per row (ms; embed all windows + search, CPU)", "",
          "| set | p50 | p95 | p99 | max |", "|---|---:|---:|---:|---:|"]
    for k, s in res["sets"].items():
        l = s.get("latency_ms")
        if l:
            L.append(f"| {k} | {l['p50']:.1f} | {l['p95']:.1f} | {l['p99']:.1f} | {l['max']:.1f} |")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--calibrate", action="store_true")
    ap.add_argument("--measure", action="store_true")
    ap.add_argument("--tag", default=dt.date.today().strftime("%Y%m%d"))
    a = ap.parse_args()
    if a.calibrate:
        r = calibrate()
        print(json.dumps({k: v for k, v in r.items() if k not in ("nearest_negative_rows", "farthest_positive_rows")},
                         indent=1, ensure_ascii=False))
    if a.measure:
        print(markdown(measure(a.tag)))
