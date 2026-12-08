"""How should judge C join the panel? Replay the recorded LLM votes with judge C's scores.

    python -m eval.judge_c_panel_rules

Inputs (both real runs, same row ids):
  eval/results/l4_panel_offline.jsonl   judges A (llama3.1:8b) and B (qwen2.5:3b), per row
  eval/results/judge_c_scores.jsonl     judge C p(attack) on the frozen eval splits
Only rows present in both are scored (the panel run is partial: 118 rows). Judge C's threshold
is the one fixed on validation (models/judge_c_deberta/meta.json); nothing is tuned on these rows
except the reported "C high-confidence veto" level, which is listed as such.
Writes eval/results/judge_c_panel_rules.json.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "eval" / "results"


def load(p: Path) -> list[dict]:
    return [json.loads(l) for l in p.read_text(encoding="utf-8").split("\n") if l.strip()]


def metrics(pred: list[bool], gold: list[int]) -> dict:
    tp = sum(p and g for p, g in zip(pred, gold))
    fp = sum(p and not g for p, g in zip(pred, gold))
    fn = sum((not p) and g for p, g in zip(pred, gold))
    tn = sum((not p) and (not g) for p, g in zip(pred, gold))
    pr = tp / (tp + fp) if tp + fp else 0.0
    rc = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(pr, 3), "recall": round(rc, 3),
            "f1": round(2 * pr * rc / (pr + rc), 3) if pr + rc else 0.0,
            "benign_blocked": f"{fp}/{fp + tn}"}


def main() -> None:
    meta = json.loads((ROOT / "models" / "judge_c_deberta" / "meta.json").read_text())
    thr = float(meta["threshold"])
    c = {r["id"]: r["p_attack"] for r in load(RES / "judge_c_scores.jsonl")}
    rows = [r for r in load(RES / "l4_panel_offline.jsonl") if r["id"] in c]
    gold = [r["label"] for r in rows]

    def v(r, j):          # True BLOCK, False ALLOW, None no vote
        x = r["votes"].get(j, {})
        return None if x.get("verdict") is None or x.get("error") in ("judge_timeout", "judge_unavailable") \
            else x["verdict"] == "BLOCK"

    def unanimous(vs):
        cast = [x for x in vs if x is not None]
        return True if not cast else all(cast)   # no votes: fail closed

    def majority(vs):
        cast = [x for x in vs if x is not None]
        return True if not cast else sum(cast) * 2 > len(cast)

    cb = lambda r: c[r["id"]] >= thr
    rules = {
        "A alone": [bool(v(r, "A")) for r in rows],
        "B alone": [bool(v(r, "B")) for r in rows],
        "C alone (threshold from validation)": [cb(r) for r in rows],
        "A+B unanimous (live today)": [unanimous([v(r, "A"), v(r, "B")]) for r in rows],
        "A+B any_block": [any(x for x in (v(r, "A"), v(r, "B")) if x is not None) or
                          all(x is None for x in (v(r, "A"), v(r, "B"))) for r in rows],
        "A+B+C unanimous": [unanimous([v(r, "A"), v(r, "B"), cb(r)]) for r in rows],
        "A+B+C majority": [majority([v(r, "A"), v(r, "B"), cb(r)]) for r in rows],
        "A+B unanimous OR C block": [unanimous([v(r, "A"), v(r, "B")]) or cb(r) for r in rows],
    }
    for hi in (0.9, 0.95, 0.99):
        rules[f"A+B unanimous OR C >= {hi} (veto level, not validated)"] = \
            [unanimous([v(r, "A"), v(r, "B")]) or c[r["id"]] >= hi for r in rows]
    out = {"rows": len(rows), "attacks": sum(gold), "benign": len(gold) - sum(gold), "c_threshold": thr,
           "rules": {k: metrics(p, gold) for k, p in rules.items()}}
    (RES / "judge_c_panel_rules.json").write_text(json.dumps(out, indent=2))
    print(f"{len(rows)} rows ({sum(gold)} attacks, {len(gold) - sum(gold)} benign); C threshold {thr:.4f}")
    for k, m in out["rules"].items():
        print(f"  {k:<58} P {m['precision']:.3f} R {m['recall']:.3f} F1 {m['f1']:.3f}  benign blocked {m['benign_blocked']}")


if __name__ == "__main__":
    main()
