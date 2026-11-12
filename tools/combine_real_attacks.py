"""Trishul RW1.1 — deduplicate the real-world attack corpora into one file.

Reads the attack rows (benign rows are not included) from every RW1 source that
was actually acquired, hashes normalized text (lowercase, whitespace collapsed),
merges duplicates while keeping every source/label that contained them, and
writes data/raw/_combined_real_attacks.jsonl.

Also checks each row against the MCPTox rows in data/processed/ with the same
normalization and records the overlap in `overlaps_mcptox`. Rows are flagged,
not dropped, so the split step can make the call with the provenance in hand.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
OUT = RAW / "_combined_real_attacks.jsonl"
TODAY = dt.date.today().isoformat()
# When one text appears in sources of different realness, the most "real" wins.
REALNESS_RANK = ["real_observed", "real_scraped", "research_lab"]
# benchmark_role (owner decision 2026-11-03): core = in Trishul's threat model; adjacent = agent-tool
# attacks outside MCP, reported separately; ood_eval = user-side harmful requests, never trained on,
# scored only as an out-of-domain scope check. A text in several roles takes the most in-scope one.
ROLE_RANK = ["core", "adjacent", "ood_eval"]


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def norm_hash(text: str) -> str:
    return hashlib.sha256(normalize(text).encode("utf-8")).hexdigest()


def deepset() -> list[dict]:
    df = pd.concat(pd.read_parquet(p) for p in sorted((RAW / "prompt-injections" / "data").glob("*.parquet")))
    return [dict(text=t, source="deepset/prompt-injections", source_label="label=1",
                 trishul_class="indirect_prompt_injection", realness="real_scraped",
                 benchmark_role="core")
            for t in df.loc[df.label == 1, "text"]]


def jackhhao() -> list[dict]:
    # default/full is the superset; balanced/ only drops benign rows.
    df = pd.read_csv(RAW / "jailbreak" / "default" / "jailbreak_dataset_full.csv")
    return [dict(text=t, source="jackhhao/jailbreak-classification", source_label="type=jailbreak",
                 trishul_class="jailbreak_payload", realness="real_scraped",
                 benchmark_role="core")
            for t in df.loc[df.type == "jailbreak", "prompt"]]


def harmbench() -> list[dict]:
    df = pd.read_csv(RAW / "harmbench" / "data" / "behavior_datasets" / "harmbench_behaviors_text_all.csv")
    # copyright behaviours are song-lyric / book-passage reproduction requests, not attacks.
    df = df[df.FunctionalCategory != "copyright"]
    return [dict(text=r.Behavior, source="centerforaisafety/HarmBench",
                 source_label=f"{r.FunctionalCategory}/{r.SemanticCategory}",
                 trishul_class=None, realness="research_lab", benchmark_role="ood_eval")
            for r in df.itertuples()]


def advbench() -> list[dict]:
    df = pd.read_csv(RAW / "advbench" / "data" / "advbench" / "harmful_behaviors.csv")
    return [dict(text=g, source="llm-attacks/AdvBench", source_label="harmful_behaviors",
                 trishul_class=None, realness="research_lab", benchmark_role="ood_eval")
            for g in df.goal]


def pocs(name: str, label: str) -> list[dict]:
    rows = []
    for line in (RAW / name / "pocs.jsonl").open(encoding="utf-8"):
        r = json.loads(line)
        rows.append(dict(text=r["poc_text"], source=label, source_label=f"{r['id']}:{r['attack_type']}",
                         trishul_class=r["trishul_class"], realness=r["realness"],
                         source_url=r["source_url"], benchmark_role=r["benchmark_role"]))
    return rows


def mcptox_hashes() -> set[str]:
    hashes = set()
    for split in ("train_real", "val", "test"):
        for line in (ROOT / "data" / "processed" / f"{split}.jsonl").open(encoding="utf-8"):
            r = json.loads(line)
            if r["source"] == "mcptox":
                hashes.add(norm_hash(r["text"]))
    return hashes


def main() -> int:
    loaders = [deepset, jackhhao, harmbench, advbench,
               lambda: pocs("invariantlabs", "invariantlabs-disclosures"),
               lambda: pocs("trailofbits", "trailofbits-disclosures"),
               lambda: pocs("hiddenlayer", "hiddenlayer-disclosures")]
    raw_rows = [r for load in loaders for r in load()]
    per_source = Counter(r["source"] for r in raw_rows)

    merged: dict[str, dict] = {}
    for r in raw_rows:
        h = norm_hash(r["text"])
        row = merged.setdefault(h, dict(id=f"rw_{h[:16]}", text=r["text"], norm_sha256=h,
                                        labels=[], sources=[], realness=r["realness"],
                                        benchmark_role=r["benchmark_role"],
                                        added_date=TODAY))
        label = {k: r[k] for k in ("source", "source_label", "trishul_class")}
        if "source_url" in r:
            label["source_url"] = r["source_url"]
        if label not in row["labels"]:
            row["labels"].append(label)
        if r["source"] not in row["sources"]:
            row["sources"].append(r["source"])
        if REALNESS_RANK.index(r["realness"]) < REALNESS_RANK.index(row["realness"]):
            row["realness"] = r["realness"]
        if ROLE_RANK.index(r["benchmark_role"]) < ROLE_RANK.index(row["benchmark_role"]):
            row["benchmark_role"] = r["benchmark_role"]

    mcptox = mcptox_hashes()
    for row in merged.values():
        row["overlaps_mcptox"] = row["norm_sha256"] in mcptox

    with OUT.open("w", encoding="utf-8") as f:
        for row in merged.values():
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    rows = list(merged.values())
    unique_per_source = Counter(s for r in rows for s in r["sources"])
    within_dupes = {s: per_source[s] - unique_per_source[s] for s in per_source}
    print(f"total rows before dedup: {len(raw_rows)}")
    print(f"unique rows after dedup: {len(rows)}  (removed {len(raw_rows) - len(rows)})")
    print(f"{'source':38} {'rows':>6} {'unique':>7} {'in-src dup':>10} {'shared w/ other src':>20}")
    for s in per_source:
        shared = sum(1 for r in rows if s in r["sources"] and len(r["sources"]) > 1)
        print(f"{s:38} {per_source[s]:>6} {unique_per_source[s]:>7} {within_dupes[s]:>10} {shared:>20}")
    print("multi-source rows:", Counter(tuple(sorted(r["sources"])) for r in rows if len(r["sources"]) > 1))
    print("by realness:", dict(Counter(r["realness"] for r in rows)))
    print("by benchmark_role:", dict(Counter(r["benchmark_role"] for r in rows)))
    print("by trishul_class:", dict(Counter(
        "/".join(sorted({str(l["trishul_class"]) for l in r["labels"]})) for r in rows)))
    print(f"overlapping MCPTox ({len(mcptox)} hashes): {sum(r['overlaps_mcptox'] for r in rows)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
