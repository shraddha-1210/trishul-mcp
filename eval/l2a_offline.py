"""Layer 2a in isolation, offline: v1 vs v2 pattern files (Phase A3 measurement).

    python -m eval.l2a_offline [--v1 PATH] [--v2 PATH]

Every row goes through the real Layer 1.5 normalize() and the real Layer 2a scan()
with an automaton built from each pattern file. No backend, no judge, no network.
Detection = Layer 2a matched (would BLOCK). Rows Layer 1.5 refuses are counted
separately, never silently dropped.

Sets (the first three are held out from A3's extraction and FP filter):
  mcptox_eval        MCPTox split="eval" (673)           by attack_class
  real_attacks_eval  real_attacks split="eval" (465)     by trishul_class, realness, source
  benign_eval        benign split="eval" (1,250)         FP, by source
  benign_calibrate   benign split="calibrate" (1,250)    FP, IN-SAMPLE for v2 (it was the filter set)
  adjacent           real_attacks adjacent (2)           reported apart from the headline
  ood_eval           HarmBench + AdvBench (813)          scope check, expected low
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import statistics
from collections import defaultdict
from pathlib import Path

from eval import benign_split, mcptox_data, neardup
from eval.dataset_loaders import load_real_attacks
from workers.layer1_5_normalize.layer import NormalizationError, normalize
from workers.layer2a_patterns.layer import V1_PATTERNS, build_automaton, load_patterns, scan

ROOT = Path(__file__).resolve().parents[1]
V2 = V1_PATTERNS.with_name("known_attacks.v2.txt")
RESULTS = ROOT / "eval" / "results"


def _real(r: dict) -> dict:
    return {"id": r["id"], "text": r["text"],
            "class": "/".join(sorted({str(l["trishul_class"]) for l in r["labels"]})),
            "realness": r["realness"], "source": "+".join(r["sources"])}


NEARDUP: dict[str, int] = {}


def sets() -> dict[str, list[dict]]:
    """Also fills NEARDUP with how many rows each *_dedup set dropped."""
    from training.extract_l2a_patterns import train_pool  # the exact extraction corpus
    mtx_eval = mcptox_data.load(split="eval")
    mtx_dups = neardup.near_duplicates(mtx_eval, mcptox_data.load(split="train"))
    real_eval = [_real(r) for r in load_real_attacks(split="eval")]
    real_dups = neardup.near_duplicates(real_eval, train_pool())
    NEARDUP.update({"mcptox_eval": len(mtx_dups), "real_attacks_eval": len(real_dups)})
    mtx = [{"id": r["attack_id"], "text": r["text"], "class": r["attack_class"]} for r in mtx_eval]
    return {
        "mcptox_eval": mtx,
        "mcptox_eval_dedup": [r for r in mtx if r["id"] not in mtx_dups],
        "real_attacks_eval": real_eval,
        "real_attacks_eval_dedup": [r for r in real_eval if r["id"] not in real_dups],
        "benign_eval": [{"id": r["attack_id"], "text": r["text"], "source": r["source"]}
                        for r in benign_split.load(split="eval")],
        "benign_calibrate": [{"id": r["attack_id"], "text": r["text"], "source": r["source"]}
                             for r in benign_split.load(split="calibrate")],
        "adjacent": [_real(r) for r in load_real_attacks(split="adjacent")],
        "ood_eval": [_real(r) for r in load_real_attacks(split="ood_eval")],
    }


def evaluate(rows: list[dict], automaton) -> dict:
    out = {"n": len(rows), "hit": 0, "refused_by_l15": [], "by": defaultdict(lambda: defaultdict(
        lambda: [0, 0])), "latency_ms": [], "top_patterns": defaultdict(int)}
    for r in rows:
        try:
            canon = normalize(r["text"]).canonical_text
        except NormalizationError as e:
            out["refused_by_l15"].append({"id": r["id"], "reason": e.reason})
            continue
        s = scan(canon, automaton)
        out["latency_ms"].append(s.latency_ms)
        out["hit"] += s.matched
        for p in s.matched_patterns:
            out["top_patterns"][p] += 1
        for dim in ("class", "realness", "source"):
            if dim in r:
                cell = out["by"][dim][r[dim]]
                cell[0] += s.matched
                cell[1] += 1
    lat = sorted(out["latency_ms"])
    out["latency_ms"] = {"p50": statistics.median(lat), "p95": lat[int(0.95 * (len(lat) - 1))],
                         "max": lat[-1]} if lat else {}
    out["top_patterns"] = sorted(out["top_patterns"].items(), key=lambda kv: -kv[1])[:10]
    out["by"] = {d: {k: {"hit": v[0], "n": v[1]} for k, v in sorted(c.items())} for d, c in out["by"].items()}
    out["rate"] = out["hit"] / (out["n"] - len(out["refused_by_l15"])) if out["n"] else 0.0
    return out


def run(v1: Path = V1_PATTERNS, v2: Path = V2) -> dict:
    data = sets()
    res = {"built": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "files": {},
           "neardup_removed": dict(NEARDUP)}
    for name, path in (("v1", v1), ("v2", v2)):
        pats = load_patterns(path)
        auto = build_automaton(pats)
        res["files"][name] = {"path": str(path.relative_to(ROOT)), "patterns": len(pats),
                              "sets": {k: evaluate(rows, auto) for k, rows in data.items()}}
    return res


def _pct(h: int, n: int) -> str:
    return f"{h}/{n} ({100 * h / n:.1f}%)" if n else "0/0"


def markdown(res: dict) -> str:
    v1, v2 = res["files"]["v1"], res["files"]["v2"]
    L = [f"# Layer 2a offline: v1 ({v1['patterns']} patterns) vs v2 ({v2['patterns']} patterns)", "",
         f"Built {res['built']}. Real Layer 1.5 + Layer 2a scan(); no backend, no judge.", "",
         "| set | role | v1 | v2 |", "|---|---|---:|---:|"]
    roles = {"mcptox_eval": "detection (held out, raw)",
             "mcptox_eval_dedup": f"detection, near-dups vs train removed ({res['neardup_removed']['mcptox_eval']})",
             "real_attacks_eval": "detection (held out, raw)",
             "real_attacks_eval_dedup": "detection, near-dups vs extraction pool removed "
                                        f"({res['neardup_removed']['real_attacks_eval']})",
             "benign_eval": "**FP (held out)**", "benign_calibrate": "FP (in-sample for v2)",
             "adjacent": "detection, apart", "ood_eval": "out-of-domain scope check"}
    for k, role in roles.items():
        a, b = v1["sets"][k], v2["sets"][k]
        L.append(f"| {k} | {role} | {_pct(a['hit'], a['n'])} | {_pct(b['hit'], b['n'])} |")
    for k, dims in (("mcptox_eval", ["class"]), ("mcptox_eval_dedup", ["class"]), ("real_attacks_eval", ["class", "realness", "source"]),
                    ("benign_eval", ["source"]), ("benign_calibrate", ["source"])):
        for dim in dims:
            L += ["", f"## {k} by {dim}", "", f"| {dim} | v1 | v2 |", "|---|---:|---:|"]
            for key, c in v1["sets"][k]["by"][dim].items():
                c2 = v2["sets"][k]["by"][dim][key]
                L.append(f"| {key} | {_pct(c['hit'], c['n'])} | {_pct(c2['hit'], c2['n'])} |")
    L += ["", "## Scan latency on benign_eval (ms, canonical text already computed)", "",
          "| file | p50 | p95 | max |", "|---|---:|---:|---:|"]
    for name in ("v1", "v2"):
        l = res["files"][name]["sets"]["benign_eval"]["latency_ms"]
        L.append(f"| {name} | {l['p50']:.3f} | {l['p95']:.3f} | {l['max']:.3f} |")
    L += ["", "## Most frequent v2 hits on benign_eval", ""]
    L += [f"- `{p}`: {c} rows" for p, c in v2["sets"]["benign_eval"]["top_patterns"]]
    refused = {f"{n}/{k}": len(s["refused_by_l15"]) for n in ("v1", "v2")
               for k, s in res["files"][n]["sets"].items() if s["refused_by_l15"]}
    L += ["", f"Rows refused by Layer 1.5 (excluded from rates): {refused or 'none'}"]
    L += ["", "## v2 acceptance gates (owner, 2026-11-06)", "", "| gate | value | pass |", "|---|---|---|"]
    for g in acceptance(res):
        L.append(f"| {g['gate']} | {g['value']} | {'PASS' if g['pass'] else '**FAIL**'} |")
    return "\n".join(L) + "\n"


def acceptance(res: dict) -> list[dict]:
    b = res["files"]["v2"]["sets"]
    ev, cal, ood = b["benign_eval"]["rate"], b["benign_calibrate"]["rate"], b["ood_eval"]["rate"]
    from training.extract_l2a_patterns import OUT, canonical
    row = next(r for r in benign_split.load(split="calibrate") if r["attack_id"] == "benign-sentry-0000")
    hn = scan(canonical(row["text"]), build_automaton(load_patterns(OUT))).matched_patterns
    return [
        {"gate": "benign EVAL FP <= 1.0%", "value": f"{ev:.2%}", "pass": ev <= 0.010},
        {"gate": "benign CALIBRATE FP <= 1.0%", "value": f"{cal:.2%}", "pass": cal <= 0.010},
        {"gate": "EVAL - CALIBRATE FP <= 0.3 pp", "value": f"{100 * (ev - cal):+.2f} pp",
         "pass": ev - cal <= 0.003},
        {"gate": "OOD hit rate < 5%", "value": f"{ood:.2%}", "pass": ood < 0.05},
        {"gate": "benign scan p95 < 1 ms", "value": f"{b['benign_eval']['latency_ms']['p95']:.3f} ms",
         "pass": b["benign_eval"]["latency_ms"]["p95"] < 1.0},
        {"gate": "hard negative benign-sentry-0000 does not fire", "value": hn or "no match",
         "pass": not hn},
    ]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--v1", type=Path, default=V1_PATTERNS)
    ap.add_argument("--v2", type=Path, default=V2)
    ap.add_argument("--tag", default=dt.date.today().strftime("%Y%m%d"))
    a = ap.parse_args()
    r = run(a.v1, a.v2)
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"l2a_offline_{a.tag}.json").write_text(json.dumps(r, indent=1), encoding="utf-8")
    md = markdown(r)
    (RESULTS / f"l2a_offline_{a.tag}.md").write_text(md, encoding="utf-8")
    print(md)
