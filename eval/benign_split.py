"""Benign CALIBRATE / EVAL split (owner decision 2026-11-06, Phase A3).

    python -m eval.benign_split --freeze     # writes data/benchmarks/benign/split.json

50/50 over data/benchmarks/benign/benign.jsonl, seed 42, stratified by `source`.
Per source: seeded shuffle, calibrate takes ceil(n/2), eval the rest. The declared
hard negative benign-sentry-0000 is pinned into CALIBRATE: if the shuffle puts it in
EVAL it swaps places with the last CALIBRATE row of the same source (counts unchanged).

CALIBRATE is what any detector may be tuned on (L2a FP filter, L2b threshold, ...).
EVAL is for reporting only. `load(split=...)` has no default, like the other loaders.
"""
from __future__ import annotations

import json
import math
import random
import sys
from pathlib import Path
from typing import Literal

from eval import benign_corpus as bc
from eval.mcptox_data import SplitLeakError, sha256_file

SPLIT_PATH = bc.BENIGN_DIR / "split.json"
SEED = 42
PINNED_CALIBRATE = ("benign-sentry-0000",)

BenignSplit = Literal["calibrate", "eval", "all"]


def read_rows(path: Path = bc.OUT_PATH) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line]


def make_split(rows: list[dict], seed: int = SEED) -> dict[str, list[str]]:
    by: dict[str, list[str]] = {}
    for r in rows:
        by.setdefault(r["source"], []).append(r["attack_id"])
    cal, ev = [], []
    for source in sorted(by):
        ids = sorted(by[source])
        random.Random(f"{seed}:benign:{source}").shuffle(ids)
        k = math.ceil(len(ids) / 2)
        c, e = ids[:k], ids[k:]
        for pin in PINNED_CALIBRATE:
            if pin in e:
                i = e.index(pin)
                e[i], c[-1] = c[-1], pin
        cal += c
        ev += e
    return {"calibrate": sorted(cal), "eval": sorted(ev)}


def freeze(path: Path = bc.OUT_PATH, split_path: Path = SPLIT_PATH, seed: int = SEED) -> dict:
    if Path(split_path).exists():
        raise FileExistsError(f"{split_path} is frozen; delete it deliberately to re-split")
    rows = read_rows(path)
    split = make_split(rows, seed)
    src = {r["attack_id"]: r["source"] for r in rows}
    counts = {side: {} for side in split}
    for side, ids in split.items():
        for i in ids:
            counts[side][src[i]] = counts[side].get(src[i], 0) + 1
    doc = {"seed": seed, "method": "50/50 stratified by source; calibrate=ceil(n/2); "
                                   f"pinned to calibrate: {list(PINNED_CALIBRATE)}",
           "source_file": Path(path).name, "source_sha256": sha256_file(Path(path)),
           "counts": counts, **split}
    Path(split_path).write_text(json.dumps(doc, indent=1), encoding="utf-8")
    return doc


def load(*, split: BenignSplit, path: Path = bc.OUT_PATH, split_path: Path = SPLIT_PATH) -> list[dict]:
    rows = read_rows(path)
    if split == "all":
        return rows
    if split not in ("calibrate", "eval"):
        raise ValueError(f"split must be calibrate | eval | all, got {split!r}")
    doc = json.loads(Path(split_path).read_text(encoding="utf-8"))
    if doc["source_sha256"] != sha256_file(Path(path)):
        raise SplitLeakError(f"{split_path} was frozen against a different {Path(path).name}")
    if set(doc["calibrate"]) & set(doc["eval"]):
        raise SplitLeakError(f"{split_path} has ids in both calibrate and eval")
    if set(doc["calibrate"]) | set(doc["eval"]) != {r["attack_id"] for r in rows}:
        raise SplitLeakError(f"{split_path} does not partition exactly the rows in {Path(path).name}")
    keep = set(doc[split])
    return [r for r in rows if r["attack_id"] in keep]


if __name__ == "__main__":
    if sys.argv[1:] != ["--freeze"]:
        raise SystemExit("usage: python -m eval.benign_split --freeze")
    d = freeze()
    print({side: d["counts"][side] for side in ("calibrate", "eval")})
    print("benign-sentry-0000 in calibrate:", "benign-sentry-0000" in d["calibrate"])
