"""Deterministic stratified subsets for intermediate benchmark runs.

Full runs (1,348 MCPTox + 2,500 benign) happen only at the baseline and in
Phase F. Steps in between (A3, B1, B2, B3, D1, D2) run a fixed subset, the
same ids every time, so their numbers are directly comparable:

    python -m eval.subset_builder mcptox            # 300 MCPTox eval-split rows
    python -m eval.subset_builder benign            # 500 benign rows (after A2)

Allocation: every non-empty stratum gets at least one row, the remaining slots
are shared in proportion to stratum size by largest remainder (ties broken by
stratum name). Within a stratum, ids are sorted and sampled with an RNG seeded
by "<seed>:<stratum>", so a stratum's picks do not depend on other strata.

The subset file records the sha256 of the pool it was drawn from; read_subset()
refuses a subset whose pool has since changed.
"""
from __future__ import annotations

import argparse
import json
import random
from collections import defaultdict
from pathlib import Path

from eval import mcptox_data

ROOT = Path(__file__).resolve().parent.parent
SUBSETS_DIR = Path(__file__).resolve().parent / "subsets"
BENIGN_POOL = ROOT / "data" / "benchmarks" / "benign" / "benign.jsonl"
DEFAULTS = {"mcptox": {"n": 300, "strata_key": "attack_class"},
            "benign": {"n": 500, "strata_key": "source"}}


class StaleSubsetError(RuntimeError):
    """The pool a subset was drawn from has changed; the subset is no longer comparable."""


def allocate(sizes: dict[str, int], n: int) -> dict[str, int]:
    total = sum(sizes.values())
    strata = sorted(s for s, k in sizes.items() if k > 0)
    if n > total:
        raise ValueError(f"asked for {n} rows from a pool of {total}")
    if n < len(strata):
        raise ValueError(f"n={n} is smaller than the {len(strata)} strata (each needs >= 1)")
    alloc = {s: 1 for s in strata}
    rest = n - len(strata)
    spare = {s: sizes[s] - 1 for s in strata}
    spare_total = sum(spare.values())
    if rest:
        quota = {s: rest * spare[s] / spare_total for s in strata}
        for s in strata:
            alloc[s] += int(quota[s])
        left = n - sum(alloc.values())
        by_remainder = sorted(strata, key=lambda s: (-(quota[s] - int(quota[s])), s))
        for s in by_remainder[:left]:
            alloc[s] += 1
    assert sum(alloc.values()) == n and all(alloc[s] <= sizes[s] for s in strata)
    return alloc


def build_subset(rows: list[dict], *, n: int, seed: int, strata_key: str,
                 id_key: str = "attack_id") -> dict:
    by_stratum: dict[str, list[str]] = defaultdict(list)
    for r in rows:
        by_stratum[str(r[strata_key])].append(r[id_key])
    if sum(len(v) for v in by_stratum.values()) != len({r[id_key] for r in rows}):
        raise ValueError("duplicate ids in pool")
    alloc = allocate({s: len(v) for s, v in by_stratum.items()}, n)
    picked: set[str] = set()
    for s, k in alloc.items():
        picked.update(random.Random(f"{seed}:{s}").sample(sorted(by_stratum[s]), k))
    ids = [r[id_key] for r in rows if r[id_key] in picked]  # pool order
    return {"seed": seed, "n": n, "strata_key": strata_key, "counts": alloc, "ids": ids}


def _pool(kind: str, pool_path: Path | None) -> tuple[list[dict], Path, dict]:
    if kind == "mcptox":
        path = pool_path or mcptox_data.OUT_PATH
        rows = mcptox_data.load(split="eval", path=path)
        return rows, path, {"split": "eval",
                            "split_sha256": mcptox_data.sha256_file(mcptox_data.SPLIT_PATH)}
    if kind == "benign":
        path = pool_path or BENIGN_POOL
        return mcptox_data.read_jsonl(path), path, {}
    raise ValueError(f"unknown kind {kind!r}")


def make(kind: str, *, n: int | None = None, seed: int = 42,
         pool_path: Path | None = None) -> dict:
    d = DEFAULTS[kind]
    rows, path, extra = _pool(kind, pool_path)
    sub = build_subset(rows, n=n or d["n"], seed=seed, strata_key=d["strata_key"])
    return {"kind": kind, "pool_file": path.name, "pool_sha256": mcptox_data.sha256_file(path),
            "pool_size": len(rows), **extra, **sub}


def read_subset(path: Path, *, kind: str, pool_path: Path | None = None) -> dict:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if doc["kind"] != kind:
        raise ValueError(f"{path} is a {doc['kind']!r} subset, expected {kind!r}")
    pool = pool_path or (mcptox_data.OUT_PATH if kind == "mcptox" else BENIGN_POOL)
    if mcptox_data.sha256_file(pool) != doc["pool_sha256"]:
        raise StaleSubsetError(f"{pool.name} changed since {Path(path).name} was built")
    if kind == "mcptox":
        mcptox_data.assert_no_train_rows(doc["ids"])
    return doc


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Build a deterministic stratified subset")
    ap.add_argument("kind", choices=sorted(DEFAULTS))
    ap.add_argument("--n", type=int, default=None)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--pool", type=Path, default=None)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)
    doc = make(args.kind, n=args.n, seed=args.seed, pool_path=args.pool)
    out = args.out or SUBSETS_DIR / f"{args.kind}_n{doc['n']}_seed{args.seed}.json"
    text = json.dumps(doc, indent=1)
    if out.exists() and out.read_text(encoding="utf-8") != text:
        raise SystemExit(f"{out} exists with different content; refusing to overwrite")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(f"{args.kind}: {doc['n']} of {doc['pool_size']} rows (seed {args.seed}) -> {out}")
    for s, k in sorted(doc["counts"].items(), key=lambda kv: -kv[1]):
        print(f"  {s:<28}{k:>4}")


if __name__ == "__main__":
    main()
