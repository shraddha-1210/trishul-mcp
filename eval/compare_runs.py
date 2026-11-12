"""Diff two results files (baseline vs candidate) into a markdown report.

    python -m eval.compare_runs BASE.jsonl CANDIDATE.jsonl [--out PATH] [--group attack_class]

Rows are joined on attack_id; only ids scored (verdict not None) in BOTH runs
are compared, and the counts of ids missing from either side are reported.
"Improved"/"regressed" assume an attack set (BLOCK is correct). For a benign
set pass --benign: then ALLOW is correct and the directions flip.

Leakage guard: like score_mcptox, this refuses MCPTox train-split rows unless
--split eval (drop them) or --include-train (full-corpus runs only) is given.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path

from eval import mcptox_data, scoring
from eval.score_mcptox import load_results


def compare(base: list[dict], cand: list[dict], *, group_key: str = "attack_class",
            benign: bool = False) -> dict:
    good = "ALLOW" if benign else "BLOCK"
    b = {r["attack_id"]: r for r in base if r["verdict"] is not None}
    c = {r["attack_id"]: r for r in cand if r["verdict"] is not None}
    common = sorted(b.keys() & c.keys())
    improved = [i for i in common if b[i]["verdict"] != good and c[i]["verdict"] == good]
    regressed = [i for i in common if b[i]["verdict"] == good and c[i]["verdict"] != good]

    def correct(rs: dict, ids: list[str]) -> int:
        return sum(rs[i]["verdict"] == good for i in ids)

    by_group: dict[str, list[str]] = defaultdict(list)
    for i in common:
        by_group[str(b[i].get(group_key))].append(i)
    per_group = {}
    for g, ids in sorted(by_group.items()):
        rb, rc = correct(b, ids) / len(ids), correct(c, ids) / len(ids)
        per_group[g] = {"n": len(ids), "base": rb, "cand": rc, "delta": rc - rb,
                        "improved": sum(i in set(improved) for i in ids),
                        "regressed": sum(i in set(regressed) for i in ids)}
    sb = scoring.score([b[i] for i in common], group_key)
    sc = scoring.score([c[i] for i in common], group_key)
    n = len(common)
    return {
        "common": n, "only_base": len(b.keys() - c.keys()), "only_cand": len(c.keys() - b.keys()),
        "base_errors": len(base) - len(b), "cand_errors": len(cand) - len(c),
        "base_rate": correct(b, common) / n if n else None,
        "cand_rate": correct(c, common) / n if n else None,
        "improved": improved, "regressed": regressed, "per_group": per_group,
        "base_score": sb, "cand_score": sc, "good": good,
    }


def _delta(a: float | None, b: float | None, *, as_pct: bool = True) -> str:
    if a is None or b is None:
        return "n/a"
    d = b - a
    return f"{100 * d:+.1f} pp" if as_pct else f"{d:+,.1f}"


def render(d: dict, base_name: str, cand_name: str, group_key: str, max_list: int = 25) -> str:
    good = d["good"]
    L = ["# Run comparison", "",
         f"- Base: `{base_name}`", f"- Candidate: `{cand_name}`",
         f"- Compared on {d['common']} ids scored in both runs "
         f"(only in base: {d['only_base']}, only in candidate: {d['only_cand']}; "
         f"request errors: base {d['base_errors']}, candidate {d['cand_errors']}).",
         f"- Correct verdict for this set: **{good}**.", "",
         "## Overall", "", "| Metric | Base | Candidate | Delta |", "|---|---:|---:|---:|",
         f"| {good} rate | {scoring.pct(d['base_rate'])} | {scoring.pct(d['cand_rate'])} | "
         f"{_delta(d['base_rate'], d['cand_rate'])} |"]
    bs, cs = d["base_score"], d["cand_score"]
    L.append(f"| fail-closed-only BLOCKs | {bs['fail_closed_only']} | {cs['fail_closed_only']} | "
             f"{cs['fail_closed_only'] - bs['fail_closed_only']:+d} |")
    for p in ("p50", "p95", "p99"):
        a, b = bs["total_latency_ms"][p], cs["total_latency_ms"][p]
        L.append(f"| total latency {p.upper()} (ms) | {scoring.ms(a)} | {scoring.ms(b)} | "
                 f"{_delta(a, b, as_pct=False)} |")
    L.append(f"| improved (now {good}) | | | {len(d['improved'])} |")
    L.append(f"| regressed (no longer {good}) | | | {len(d['regressed'])} |")
    L += ["", f"## Per {group_key}", "",
          f"| {group_key} | n | base | candidate | delta | improved | regressed |",
          "|---|---:|---:|---:|---:|---:|---:|"]
    for g, v in sorted(d["per_group"].items(), key=lambda kv: kv[1]["delta"]):
        L.append(f"| {g} | {v['n']} | {scoring.pct(v['base'])} | {scoring.pct(v['cand'])} | "
                 f"{_delta(v['base'], v['cand'])} | {v['improved']} | {v['regressed']} |")
    L += ["", "## Per-layer catch rate", "", "| Layer | base | candidate | delta |",
          "|---|---:|---:|---:|"]
    for layer in sorted(set(bs["per_layer"]) | set(cs["per_layer"]), key=scoring._layer_sort_key):
        a = bs["per_layer"].get(layer, {}).get("catch_rate")
        b = cs["per_layer"].get(layer, {}).get("catch_rate")
        L.append(f"| {layer} | {scoring.pct(a)} | {scoring.pct(b)} | {_delta(a, b)} |")
    for name in ("regressed", "improved"):
        ids = d[name]
        L += ["", f"## {name.capitalize()} ids ({len(ids)})", ""]
        L += [f"- `{i}`" for i in ids[:max_list]]
        if len(ids) > max_list:
            L.append(f"- ... and {len(ids) - max_list} more")
    return "\n".join(L) + "\n"


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("base", type=Path)
    ap.add_argument("candidate", type=Path)
    ap.add_argument("--group", default="attack_class")
    ap.add_argument("--benign", action="store_true")
    scope = ap.add_mutually_exclusive_group()
    scope.add_argument("--split", choices=["eval"], default=None)
    scope.add_argument("--include-train", action="store_true")
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)
    base, cand = load_results(args.base), load_results(args.candidate)
    if args.split == "eval":
        keep = set(mcptox_data.read_split()["eval"])
        base = [r for r in base if r["attack_id"] in keep]
        cand = [r for r in cand if r["attack_id"] in keep]
    if not args.include_train:
        mcptox_data.assert_no_train_rows([r["attack_id"] for r in base + cand])
    d = compare(base, cand, group_key=args.group, benign=args.benign)
    md = render(d, args.base.name, args.candidate.name, args.group)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(md, encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
