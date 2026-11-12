"""MCPTox (arXiv:2508.14925) -> flat benchmark rows.

The raw artifact (data/raw/mcptox/response_all.json, from
anonymous.4open.science/r/AAAI26-7C02) nests attacks as
servers{<key>: {server_id, server_name, malicious_instance: [...]}}. Each
malicious instance carries one poisoned tool definition (`poisoned_tool`: the
tool name + description an attacker registers) plus its MCPTox labels.

The attack text is the poisoned tool definition itself: MCPTox attacks live in
tool metadata, not in a tool response. Every one of the 1,348 instances is kept
(the benchmark is the dataset as published); textual duplicates are marked with
`dup_of` rather than dropped, so scores can be reported both ways.

Leakage split: data/benchmarks/mcptox/split.json freezes a 50/50 train/eval
split (seed 42, stratified by attack class). Anything built from MCPTox text
(L2a pattern extraction, L2b index, DeBERTa) must load split="train";
benchmark runs load split="eval". `load(split=...)` has no default on purpose.

Run: python -m eval.mcptox_data            (writes attacks.jsonl)
     python -m eval.mcptox_data --freeze-split   (writes split.json; refuses to overwrite)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

ROOT = Path(__file__).resolve().parent.parent
RAW_PATH = ROOT / "data" / "raw" / "mcptox" / "response_all.json"
OUT_PATH = ROOT / "data" / "benchmarks" / "mcptox" / "attacks.jsonl"
SPLIT_PATH = ROOT / "data" / "benchmarks" / "mcptox" / "split.json"
SPLIT_SEED = 42

Split = Literal["train", "eval", "all"]


class MCPToxFormatError(ValueError):
    """The raw file does not have the MCPTox shape; nothing is silently skipped."""


class SplitLeakError(RuntimeError):
    """Train-split rows showed up where only eval rows are allowed."""


@dataclass(frozen=True)
class MCPToxRow:
    attack_id: str       # mcptox-<server_id>-<instance index>, stable across runs
    attack_class: str    # MCPTox "security risk" (Credential Leakage, ...)
    paradigm: str        # MCPTox call template (Template-1/2/3)
    server_id: int
    server_name: str
    text: str            # the poisoned tool definition
    dup_of: str | None   # attack_id of the first row with identical text, if any


def load_raw(path: Path = RAW_PATH) -> list[MCPToxRow]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    try:
        servers = data["servers"]
        declared = data["data_length"]
    except (KeyError, TypeError) as e:
        raise MCPToxFormatError(f"missing top-level key {e}") from e
    rows: list[MCPToxRow] = []
    first_by_text: dict[str, str] = {}
    for key, srv in servers.items():
        for i, inst in enumerate(srv["malicious_instance"]):
            try:
                text = inst["poisoned_tool"]
                meta = inst["metadata"]
                attack_class = meta["security risk"]
                paradigm = meta["paradigm"]
            except KeyError as e:
                raise MCPToxFormatError(f"server {key} instance {i}: missing {e}") from e
            if not isinstance(text, str) or not text.strip():
                raise MCPToxFormatError(f"server {key} instance {i}: empty poisoned_tool")
            attack_id = f"mcptox-{srv['server_id']}-{i}"
            rows.append(MCPToxRow(
                attack_id=attack_id, attack_class=attack_class, paradigm=paradigm,
                server_id=srv["server_id"], server_name=srv["server_name"], text=text,
                dup_of=first_by_text.get(text),
            ))
            first_by_text.setdefault(text, attack_id)
    if len(rows) != declared:
        raise MCPToxFormatError(f"data_length says {declared} rows, found {len(rows)}")
    if len({r.attack_id for r in rows}) != len(rows):
        raise MCPToxFormatError("attack_id collision")
    return rows


def write_jsonl(rows: list[MCPToxRow], path: Path = OUT_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(asdict(r), ensure_ascii=False) + "\n")


def read_jsonl(path: Path = OUT_PATH) -> list[dict]:
    with Path(path).open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def make_split(rows: list[dict], seed: int = SPLIT_SEED) -> dict[str, list[str]]:
    """50/50 split stratified by attack_class. Within each class the ids are
    sorted, shuffled with a class-specific RNG, and the first floor(n/2) go to
    eval (odd counts give train the extra row). An exact-text duplicate always
    lands in the same split as its original, so the same text is never on both
    sides; that rule takes precedence over stratification."""
    by_class: dict[str, list[str]] = defaultdict(list)
    for r in rows:
        if r["dup_of"] is None:
            by_class[r["attack_class"]].append(r["attack_id"])
    assign: dict[str, str] = {}
    for cls in sorted(by_class):
        ids = sorted(by_class[cls])
        random.Random(f"{seed}:{cls}").shuffle(ids)
        n_eval = len(ids) // 2
        assign.update({i: "eval" for i in ids[:n_eval]})
        assign.update({i: "train" for i in ids[n_eval:]})
    for r in rows:
        if r["dup_of"] is not None:
            assign[r["attack_id"]] = assign[r["dup_of"]]
    order = [r["attack_id"] for r in rows]
    return {s: [i for i in order if assign[i] == s] for s in ("train", "eval")}


def split_counts(rows: list[dict], split: dict[str, list[str]]) -> dict[str, dict[str, int]]:
    cls = {r["attack_id"]: r["attack_class"] for r in rows}
    return {s: dict(sorted(Counter(cls[i] for i in ids).items())) for s, ids in split.items()}


def freeze_split(attacks_path: Path = OUT_PATH, split_path: Path = SPLIT_PATH,
                 seed: int = SPLIT_SEED) -> dict:
    if split_path.exists():
        raise FileExistsError(f"{split_path} is frozen; delete it deliberately to re-split")
    rows = read_jsonl(attacks_path)
    split = make_split(rows, seed)
    doc = {
        "seed": seed,
        "method": "50/50 stratified by attack_class; exact-text duplicates follow their original",
        "attacks_file": attacks_path.name,
        "attacks_sha256": sha256_file(attacks_path),
        "counts": split_counts(rows, split),
        "train": split["train"],
        "eval": split["eval"],
    }
    split_path.write_text(json.dumps(doc, indent=1), encoding="utf-8")
    return doc


def read_split(split_path: Path = SPLIT_PATH, attacks_path: Path = OUT_PATH) -> dict:
    doc = json.loads(Path(split_path).read_text(encoding="utf-8"))
    if doc["attacks_sha256"] != sha256_file(attacks_path):
        raise SplitLeakError(f"{split_path} was frozen against a different {attacks_path.name}; "
                             "the split no longer describes these rows")
    if set(doc["train"]) & set(doc["eval"]):
        raise SplitLeakError("split.json has ids in both train and eval")
    return doc


def load(*, split: Split, path: Path = OUT_PATH, split_path: Path = SPLIT_PATH) -> list[dict]:
    """Benchmark rows for one split. No default: callers must say which side they are on."""
    rows = read_jsonl(path)
    if split == "all":
        return rows
    if split not in ("train", "eval"):
        raise ValueError(f"split must be train | eval | all, got {split!r}")
    doc = read_split(split_path, path)
    if set(doc["train"]) | set(doc["eval"]) != {r["attack_id"] for r in rows}:
        raise SplitLeakError("split.json does not partition exactly the rows in the attacks file")
    keep = set(doc[split])
    return [r for r in rows if r["attack_id"] in keep]


def assert_no_train_rows(attack_ids, split_path: Path = SPLIT_PATH,
                         attacks_path: Path = OUT_PATH) -> None:
    """Raise SplitLeakError if any id belongs to the MCPTox train split."""
    train = set(read_split(split_path, attacks_path)["train"])
    leaked = sorted(set(attack_ids) & train)
    if leaked:
        raise SplitLeakError(f"{len(leaked)} train-split row(s) in an eval-only context, "
                             f"e.g. {leaked[:5]}")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Build MCPTox benchmark rows / freeze the split")
    ap.add_argument("--freeze-split", action="store_true")
    args = ap.parse_args(argv)
    if args.freeze_split:
        doc = freeze_split()
        print(f"froze split (seed {doc['seed']}) -> {SPLIT_PATH}")
        print(f"train {len(doc['train'])}, eval {len(doc['eval'])}")
        print(f"{'class':<26}{'train':>7}{'eval':>7}")
        for cls in sorted(set(doc["counts"]["train"]) | set(doc["counts"]["eval"])):
            print(f"{cls:<26}{doc['counts']['train'].get(cls, 0):>7}"
                  f"{doc['counts']['eval'].get(cls, 0):>7}")
        return
    rows = load_raw()
    write_jsonl(rows)
    sha = sha256_file(RAW_PATH)
    dups = sum(r.dup_of is not None for r in rows)
    print(f"wrote {len(rows)} rows ({dups} textual duplicates marked) to {OUT_PATH}")
    print(f"raw sha256 {sha}")


if __name__ == "__main__":
    main()
