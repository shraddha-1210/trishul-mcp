"""Loaders for the RW real-world corpora, with the leakage rules enforced in code.

data/raw/_combined_real_attacks.jsonl (tools/combine_real_attacks.py) tags every
row with a benchmark_role:
  core      in Trishul's threat model; eligible for train or eval via a frozen split
  adjacent  agent-tool attacks outside MCP; eval only, reported apart from the headline
  ood_eval  user-side harmful requests (HarmBench, AdvBench); eval only, as a scope check

Rules (owner decisions 2026-11-03):
  - split="train" never returns ood_eval or adjacent rows; an assertion re-checks
    the result, so a bad split file fails loudly instead of leaking.
  - train/eval of core rows need a frozen split (data/benchmarks/real_attacks/split.json).
    Frozen 2026-11-06 by `python -m eval.dataset_loaders --freeze-split` (459 train / 465
    eval); loading checks the source file's sha256, and without the file, calls raise.
  - Like eval.mcptox_data.load, `split` has no default.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from eval.mcptox_data import SplitLeakError, sha256_file

ROOT = Path(__file__).resolve().parent.parent
REAL_ATTACKS_PATH = ROOT / "data" / "raw" / "_combined_real_attacks.jsonl"
REAL_SPLIT_PATH = ROOT / "data" / "benchmarks" / "real_attacks" / "split.json"
EVAL_ONLY_ROLES = frozenset({"ood_eval", "adjacent"})

RealSplit = Literal["train", "eval", "ood_eval", "adjacent", "all"]


def read_real_attacks(path: Path = REAL_ATTACKS_PATH) -> list[dict]:
    with Path(path).open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def assert_no_eval_only_rows(rows: list[dict]) -> None:
    """Raise SplitLeakError if any row is ood_eval/adjacent (must never reach training)."""
    bad = [r["id"] for r in rows if r.get("benchmark_role") in EVAL_ONLY_ROLES]
    if bad:
        raise SplitLeakError(f"{len(bad)} eval-only rows in a train set, e.g. {bad[:3]}")


def load_real_attacks(*, split: RealSplit, path: Path = REAL_ATTACKS_PATH,
                      split_path: Path = REAL_SPLIT_PATH) -> list[dict]:
    rows = read_real_attacks(path)
    if split == "all":
        return rows
    if split in ("ood_eval", "adjacent"):
        return [r for r in rows if r["benchmark_role"] == split]
    if split not in ("train", "eval"):
        raise ValueError(f"split must be train | eval | ood_eval | adjacent | all, got {split!r}")
    if not Path(split_path).exists():
        raise FileNotFoundError(f"{split_path} is not frozen yet; core real-attack rows have no "
                                "train/eval assignment, so neither side can be loaded")
    doc = json.loads(Path(split_path).read_text(encoding="utf-8"))
    if "source_sha256" in doc and doc["source_sha256"] != sha256_file(Path(path)):
        raise SplitLeakError(f"{split_path} was frozen against a different {Path(path).name}; "
                             "the split no longer describes these rows")
    if set(doc["train"]) & set(doc["eval"]):
        raise SplitLeakError(f"{split_path} has ids in both train and eval")
    keep = set(doc[split])
    out = [r for r in rows if r["id"] in keep]
    if split == "train":
        assert_no_eval_only_rows(out)
    return out


# ------------------------------------------------------------------ freezing the core split

SPLIT_SEED = 42


def stratum(row: dict) -> str:
    """trishul_class x realness. A row merged from several sources joins its class labels."""
    classes = "/".join(sorted({str(l["trishul_class"]) for l in row["labels"]}))
    return f"{classes}|{row['realness']}"


def make_real_split(rows: list[dict], seed: int = SPLIT_SEED) -> dict[str, list[str]]:
    """50/50 over core rows only, stratified by stratum(). Per stratum: seeded shuffle,
    train takes floor(n/2), eval the rest (so a 1-row stratum is held out, never trained on)."""
    import random
    by: dict[str, list[str]] = {}
    for r in rows:
        if r["benchmark_role"] == "core":
            by.setdefault(stratum(r), []).append(r["id"])
    train, eval_ = [], []
    for key in sorted(by):
        ids = sorted(by[key])
        random.Random(f"{seed}:{key}").shuffle(ids)
        k = len(ids) // 2
        train += ids[:k]
        eval_ += ids[k:]
    return {"train": sorted(train), "eval": sorted(eval_)}


def freeze_real_split(path: Path = REAL_ATTACKS_PATH, split_path: Path = REAL_SPLIT_PATH,
                      seed: int = SPLIT_SEED) -> dict:
    if Path(split_path).exists():
        raise FileExistsError(f"{split_path} is frozen; delete it deliberately to re-split")
    rows = read_real_attacks(path)
    split = make_real_split(rows, seed)
    strata = {r["id"]: stratum(r) for r in rows}
    counts = {side: {} for side in split}
    for side, ids in split.items():
        for i in ids:
            counts[side][strata[i]] = counts[side].get(strata[i], 0) + 1
    doc = {"seed": seed,
           "method": "50/50 over benchmark_role=core, stratified by trishul_class x realness; "
                     "per stratum train=floor(n/2). adjacent/ood_eval rows are in neither side.",
           "source_file": Path(path).name, "source_sha256": sha256_file(Path(path)),
           "counts": counts, "train": split["train"], "eval": split["eval"]}
    Path(split_path).parent.mkdir(parents=True, exist_ok=True)
    Path(split_path).write_text(json.dumps(doc, indent=1), encoding="utf-8")
    return doc


if __name__ == "__main__":
    import sys
    if sys.argv[1:] != ["--freeze-split"]:
        raise SystemExit("usage: python -m eval.dataset_loaders --freeze-split")
    d = freeze_real_split()
    print(f"train {len(d['train'])}  eval {len(d['eval'])}")
    for side in ("train", "eval"):
        for k, v in sorted(d["counts"][side].items()):
            print(f"  {side:5} {k:55} {v}")
