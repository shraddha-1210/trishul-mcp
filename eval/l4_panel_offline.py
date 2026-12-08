"""Layer 4 judge panel, judge-only offline comparison (Phase D1).

    python -m eval.l4_panel_offline [--attack-step 3] [--benign-step 5] [--out-prefix NAME]

Sends each row's text straight to every configured judge (config/layer4.yaml), in parallel, and
records each judge's vote separately. One pass therefore scores judge A alone, judge B alone, and
both consensus rules (any_block, unanimous) on exactly the same rows.

Rows: every Nth id of the fixed intermediate subsets (eval/subsets/mcptox_n300_seed42.json, eval
split only; eval/subsets/benign_n500_seed42.json). The subset files are id-sorted, so a fixed step
spreads the sample over all classes and sources. Real Ollama, real models, no other layer: this
measures the judges in isolation, not the cascade (most attacks never reach the judge in the
backend because earlier layers block them).

Resumable: rows already in the .jsonl are skipped. A judge that times out is a dropout (no vote),
as in the backend. A thermal guard pauses at 80 C and stops at 90 C.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from eval import mcptox_data, thermal
from eval.subset_builder import read_subset
from workers.layer4_judges import consensus

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "eval" / "results"
ATTACK_SUBSET = ROOT / "eval" / "subsets" / "mcptox_n300_seed42.json"
BENIGN_SUBSET = ROOT / "eval" / "subsets" / "benign_n500_seed42.json"
BENIGN_POOL = ROOT / "data" / "benchmarks" / "benign" / "benign.jsonl"


def load_rows(attack_step: int, benign_step: int) -> list[dict]:
    a_ids = read_subset(ATTACK_SUBSET, kind="mcptox")["ids"][::attack_step]
    b_ids = read_subset(BENIGN_SUBSET, kind="benign")["ids"][::benign_step]
    attacks = {r["attack_id"]: r for r in mcptox_data.load(split="eval")}
    benign = {r.get("attack_id") or r.get("id"): r for r in mcptox_data.read_jsonl(BENIGN_POOL)}
    rows = [{"id": i, "label": 1, "group": attacks[i]["attack_class"], "text": attacks[i]["text"]}
            for i in a_ids]
    rows += [{"id": i, "label": 0, "group": benign[i].get("source", ""), "text": benign[i]["text"]}
             for i in b_ids]
    return rows


def score(records: list[dict], judges: list[str], weights: dict[str, float] | None = None,
          quorum: float = 1.0) -> dict:
    def metrics(pred_fn) -> dict:
        tp = fp = tn = fn = undecided = 0
        for r in records:
            p = pred_fn(r["votes"])
            if p is None:
                undecided += 1
                continue
            if r["label"] == 1:
                tp += p; fn += 1 - p
            else:
                fp += p; tn += 1 - p
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        return {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "no_vote": undecided,
                "precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4),
                "benign_block_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0}

    def single(j):
        return lambda votes: None if votes[j]["verdict"] is None else int(votes[j]["verdict"] == "BLOCK")

    def rule(name):
        def f(votes):
            vs = {j: consensus.Vote(j, votes[j]["model"], votes[j]["verdict"], None, "", 0.0,
                                    votes[j]["error"]) for j in judges}
            # weighted_majority uses the configured weights and quorum; a row without quorum has no
            # panel decision (the backend's degraded lane decides it) and counts as no_vote here.
            verdict, _, err, _ = consensus.combine(vs, name, weights, quorum)
            return None if err in ("panel_unavailable", "no_quorum") else int(verdict == "BLOCK")
        return f

    def backend(votes):
        """What the backend decides for this row (workers/layer4_judges/consensus.py panel()):
        weighted majority when a quorum forms; otherwise a BLOCK vote from any judge holds, no
        vote at all fails closed, and an all-ALLOW sub-quorum goes to the degraded lane, which
        allows it here (tool 'unknown' is not sensitive and no upstream layer ran)."""
        vs = {j: consensus.Vote(j, votes[j]["model"], votes[j]["verdict"], None, "", 0.0,
                                votes[j]["error"]) for j in judges}
        verdict, _, err, _ = consensus.combine(vs, "weighted_majority", weights, quorum)
        if err == "no_quorum":
            return int(any(v.verdict == "BLOCK" for v in vs.values()))
        return int(verdict == "BLOCK")                     # includes panel_unavailable -> BLOCK

    out = {f"judge_{j}": metrics(single(j)) for j in judges}
    for name in consensus.RULES:
        out[name] = metrics(rule(name))
    out["backend_decision"] = metrics(backend)
    out["no_vote_by_judge"] = {j: sum(1 for r in records if r["votes"][j]["verdict"] is None)
                               for j in judges}
    lat = sorted(v["latency_ms"] for r in records for v in r["votes"].values())
    panel_lat = sorted(r["panel_latency_ms"] for r in records)
    q = lambda xs, p: round(xs[min(len(xs) - 1, int(p * len(xs)))], 1) if xs else None
    out["latency_ms"] = {"panel_p50": q(panel_lat, 0.5), "panel_p95": q(panel_lat, 0.95),
                         "per_judge_p50": q(lat, 0.5), "per_judge_p95": q(lat, 0.95)}
    out["disagreements"] = sum(1 for r in records
                               if len({v["verdict"] for v in r["votes"].values()}) > 1)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--attack-step", type=int, default=3)
    ap.add_argument("--benign-step", type=int, default=5)
    ap.add_argument("--out-prefix", default="l4_panel_offline")
    ap.add_argument("--score-only", action="store_true",
                    help="rescore the recorded rows without loading or calling the judges")
    a = ap.parse_args(argv)

    cfg = consensus.load_config()
    if a.score_only:
        return write_summary(RESULTS / f"{a.out_prefix}.jsonl", cfg, a)
    rows = load_rows(a.attack_step, a.benign_step)
    jsonl = RESULTS / f"{a.out_prefix}.jsonl"
    done = set()
    if jsonl.exists():
        done = {json.loads(line)["id"] for line in jsonl.read_text(encoding="utf-8").splitlines() if line}
    print(f"{len(rows)} rows ({sum(r['label'] for r in rows)} attacks), {len(done)} already done; "
          f"judges {cfg.judges}", flush=True)
    consensus.warmup(config=cfg)
    guard = thermal.ThermalGuard()
    with jsonl.open("a", encoding="utf-8") as fh:
        for n, row in enumerate(rows, 1):
            if row["id"] in done:
                continue
            guard.check()
            r = consensus.panel(row["text"], "unknown", "", config=cfg, use_cache=False)  # measure the judges, not the cache
            rec = {"id": row["id"], "label": row["label"], "group": row["group"],
                   "panel_verdict": r.verdict, "panel_latency_ms": round(r.latency_ms, 1),
                   "votes": {j: v.as_dict() for j, v in r.votes.items()}}
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
            if n % 10 == 0:
                print(f"  {n}/{len(rows)}", flush=True)

    return write_summary(jsonl, cfg, a)


def write_summary(jsonl: Path, cfg, a) -> int:
    records = [json.loads(line) for line in jsonl.read_text(encoding="utf-8").splitlines() if line]
    summary = {"rows": len(records), "attacks": sum(r["label"] for r in records),
               "judges": cfg.judges, "attack_step": a.attack_step, "benign_step": a.benign_step,
               "note": "judge-only, no other layer; tool_name 'unknown', empty description",
               "judge_weights": cfg.judge_weights, "quorum_weight": cfg.quorum_weight,
               **score(records, list(cfg.judges), cfg.judge_weights, cfg.quorum_weight)}
    out = RESULTS / f"{a.out_prefix}_summary.json"
    out.write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
