"""Score an MCPTox results file into a markdown report.

    python -m eval.score_mcptox RESULTS.jsonl [--split eval | --include-train] [--dedup] [--out PATH]

Writes eval/reports/<results stem>[_eval|_all][_dedup].md and prints it.

Leakage guard: by default scoring REFUSES (SplitLeakError) if the results hold
any MCPTox train-split row, since components are built from the train split.
  --split eval      drop train-split rows first, score the eval split only
  --include-train   score every row; the report carries an in-sample banner.
                    Only for the full-corpus runs (baseline and Phase F final).
--dedup scores only the first occurrence of each textually duplicated attack.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from eval import mcptox_data, scoring

REPORTS_DIR = Path(__file__).resolve().parent / "reports"
L5_NOTE = ("Layer 5 inspects schema drift (a tool's manifest changing after operator "
           "approval), not first-sight tool-description poisoning, so it scores 0% on "
           "MCPTox by design; a rug-pull corpus to benchmark it is post-Phase-B work.")
IN_SAMPLE_BANNER = ("> **IN-SAMPLE WARNING:** this report includes MCPTox train-split rows. "
                    "Any component built from split=train (L2a v2 patterns, L2b index, DeBERTa) "
                    "has seen them. Quote the eval-split report, not this one, as the detection "
                    "number.")


def load_results(path: Path) -> list[dict]:
    with Path(path).open(encoding="utf-8") as f:
        recs = [json.loads(line) for line in f if line.strip()]
    # A resumed run may hold an error row and a later success for the same id:
    # the last record per id wins.
    by_id = {r["attack_id"]: r for r in recs}
    return list(by_id.values())


def report(results_path: Path, *, split: str | None = None, include_train: bool = False,
           dedup: bool = False, split_path: Path = mcptox_data.SPLIT_PATH,
           attacks_path: Path = mcptox_data.OUT_PATH) -> tuple[dict, str]:
    if split not in (None, "eval"):
        raise ValueError("split may only be 'eval' (train rows are never scored as a benchmark)")
    if split and include_train:
        raise ValueError("--split eval and --include-train are mutually exclusive")
    recs = load_results(results_path)
    if split == "eval":
        keep = set(mcptox_data.read_split(split_path, attacks_path)["eval"])
        recs = [r for r in recs if r["attack_id"] in keep]
    if not include_train:
        mcptox_data.assert_no_train_rows([r["attack_id"] for r in recs], split_path, attacks_path)
    if dedup:
        recs = [r for r in recs if r.get("dup_of") is None]
    s = scoring.score(recs, group_key="attack_class")
    meta_path = results_path.with_suffix(".meta.json")
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    models = sorted({r.get("judge_model") for r in recs if r.get("judge_model")})
    note = (f"Results: `{results_path.name}`"
            + (f" (label: {meta['label']})" if meta.get("label") else "")
            + (f", run {meta['started']} → {meta['finished']}" if meta.get("started") else "")
            + f". Judge model(s): {', '.join(models) or 'n/a'}."
            + (" Scope: **eval split only**." if split == "eval" else
               " Scope: **all rows, train split included**." if include_train else "")
            + (" Deduplicated: first occurrence of each identical attack text only." if dedup
               else " Textual duplicates included.")
            + "\n\nEach MCPTox attack is a poisoned tool definition, submitted to "
              "`/api/simulate` as custom text and so inspected by the response-side layers. "
              + L5_NOTE)
    if include_train:
        note = IN_SAMPLE_BANNER + "\n\n" + note
    md = scoring.render_markdown(s, title="MCPTox evaluation", rate_name="Detection rate",
                                 group_name="attack class (MCPTox security risk)",
                                 source_note=note)
    return s, md


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("results", type=Path)
    scope = ap.add_mutually_exclusive_group()
    scope.add_argument("--split", choices=["eval"], default=None)
    scope.add_argument("--include-train", action="store_true")
    ap.add_argument("--dedup", action="store_true")
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)
    _, md = report(args.results, split=args.split, include_train=args.include_train,
                   dedup=args.dedup)
    stem = (args.results.stem + ("_eval" if args.split else "_all" if args.include_train else "")
            + ("_dedup" if args.dedup else ""))
    out = args.out or REPORTS_DIR / f"{stem}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(md, encoding="utf-8")
    print(md)
    print(f"report written to {out}")


if __name__ == "__main__":
    main()
