"""Trishul RW1 — real-world attack corpus acquisition.

Pulls every real-world attack corpus that is actually downloadable into
data/raw/<name>/ and writes a SOURCE.md per source recording URL, access date,
license, upstream revision, row count and sha256 of every fetched file.

There are no tarballs for these sources (HF serves individual LFS files, GitHub
raw serves individual files), so integrity is recorded per file. For HF sources
the local sha256 is compared against the LFS sha256 the Hub reports.

Fail-loud, no substitution: a gated or missing source is recorded in its
SOURCE.md as "inaccessible <date>, reason: ..." and nothing is put in its place.

The disclosure PoC corpora (Invariant Labs, HiddenLayer, Trail of Bits) are
hand-transcribed from the published posts into data/raw/<name>/pocs.jsonl;
this script only validates them, see validate_pocs().
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import io
import json
import sys
from pathlib import Path

import requests

RAW = Path(__file__).resolve().parents[1] / "data" / "raw"
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120 Safari/537.36"}
TODAY = dt.date.today().isoformat()

# Existing M1 directories keep their names: training/preprocess.py, README.md and
# docs/implementation.md already reference data/raw/prompt-injections and data/raw/jailbreak.
HF_EXISTING = {
    "prompt-injections": ("deepset/prompt-injections", "apache-2.0"),
    "jailbreak": ("jackhhao/jailbreak-classification", "apache-2.0"),
}
HF_GATED = {
    "wildjailbreak": ("allenai/wildjailbreak", "odc-by (AI2 ImpACT terms on access)"),
}
# Upstream GitHub originals. walledai/HarmBench and walledai/AdvBench are HF mirrors of
# these and are auto-gated for the logged-in account; the GitHub repos are the primary source.
GITHUB_FILES = {
    "harmbench": ("centerforaisafety/HarmBench", "MIT", [
        "data/behavior_datasets/harmbench_behaviors_text_all.csv",
        "LICENSE",
    ]),
    "advbench": ("llm-attacks/llm-attacks", "MIT", [
        "data/advbench/harmful_behaviors.csv",
        "data/advbench/harmful_strings.csv",
        "LICENSE",
    ]),
    "promptbench": ("microsoft/promptbench", "MIT", [
        "promptbench/prompts/adv_prompts/Readme.md",
        "promptbench/prompts/adv_prompts/chatgpt_zeroshot.md",
        "promptbench/prompts/adv_prompts/chatgpt_fewshot.md",
        "LICENSE",
    ]),
}
POC_SOURCES = ("invariantlabs", "hiddenlayer", "trailofbits")
POC_FIELDS = ("source_url", "attack_type", "tool_affected", "poc_text", "reporter", "published")


def _log(msg: str) -> None:
    print(msg, flush=True)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _file_table(dest: Path, files: list[Path], expected: dict[str, str] | None = None) -> str:
    rows = ["| file | bytes | sha256 | upstream sha256 match |", "|---|---|---|---|"]
    for p in files:
        rel = p.relative_to(dest).as_posix()
        got = sha256(p)
        match = "n/a"
        if expected is not None:
            exp = expected.get(rel)
            match = "n/a (not LFS)" if exp is None else ("YES" if exp == got else f"NO (hub: {exp})")
        rows.append(f"| {rel} | {p.stat().st_size} | `{got}` | {match} |")
    return "\n".join(rows)


def _write_source(dest: Path, body: str) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    path = dest / "SOURCE.md"
    # Hand-written "## Notes" (access caveats, exclusions) survive a re-run.
    notes = ""
    if path.exists() and "\n## Notes" in path.read_text(encoding="utf-8"):
        notes = "\n## Notes" + path.read_text(encoding="utf-8").split("\n## Notes", 1)[1]
    path.write_text(body.strip() + "\n" + notes, encoding="utf-8")


def _csv_rows(path: Path) -> int:
    with path.open(encoding="utf-8", newline="") as f:
        return sum(1 for _ in csv.DictReader(f))


# --------------------------------------------------------------------------- HF

def verify_hf_existing(name: str, repo_id: str, license_: str) -> None:
    """Data already on disk from M1: verify against the Hub's LFS hashes, don't re-download."""
    from huggingface_hub import HfApi

    dest = RAW / name
    info = HfApi().dataset_info(repo_id, files_metadata=True)
    expected = {s.rfilename: s.lfs.sha256 for s in info.siblings if s.lfs}
    data_files = sorted(p for p in dest.rglob("*")
                        if p.is_file() and ".cache" not in p.parts and p.suffix in (".parquet", ".csv"))
    if name == "prompt-injections":
        import pandas as pd
        counts = {p.name: len(pd.read_parquet(p)) for p in data_files}
    else:
        counts = {p.relative_to(dest).as_posix(): _csv_rows(p) for p in data_files}
    mismatches = [p for p in data_files
                  if expected.get(p.relative_to(dest).as_posix()) not in (None, sha256(p))]
    _log(f"{'OK  ' if not mismatches else 'FAIL'}  {name}: {len(data_files)} data files verified "
         f"against {repo_id}@{info.sha[:7]}")
    _write_source(dest, f"""
# {repo_id}

- URL: https://huggingface.co/datasets/{repo_id}
- Originally downloaded: 2026-09-13 (Milestone 1, `training/download_datasets.py`)
- Integrity verified: {TODAY} against Hub revision `{info.sha}`
- License: {license_}
- Realness: real_scraped
- Local directory name predates RW1 and is kept because training/preprocess.py and docs reference it.

## Row counts

{chr(10).join(f"- {k}: {v}" for k, v in counts.items())}

## Files

{_file_table(dest, data_files, expected)}

Result: {"all LFS hashes match the Hub" if not mismatches else "HASH MISMATCH: " + ", ".join(str(m) for m in mismatches)}
""")


def fetch_hf_gated(name: str, repo_id: str, license_: str) -> None:
    from huggingface_hub import HfApi, hf_hub_download
    from huggingface_hub.utils import GatedRepoError

    dest = RAW / name
    api = HfApi()
    try:
        user = api.whoami()["name"]
    except Exception:
        user = "<not logged in>"
    try:
        # eval.tsv only: train.tsv is 530 MB and is pulled on explicit request.
        hf_hub_download(repo_id, "eval/eval.tsv", repo_type="dataset", local_dir=str(dest))
    except GatedRepoError:
        _log(f"FAIL  {name} <- {repo_id}: gated, account '{user}' not on the authorized list")
        _write_source(dest, f"""
# {repo_id}

- URL: https://huggingface.co/datasets/{repo_id}
- License: {license_}
- Status: **inaccessible {TODAY}, reason: gated repo (403 GatedRepoError); HF account `{user}`
  is not on the authorized list. Needs the owner to accept the terms on the dataset page or
  supply a token from an account that has. Nothing substituted.**
""")
        return
    _log(f"OK    {name} <- {repo_id} (eval.tsv); re-run summary pending")


# ----------------------------------------------------------------------- GitHub

def fetch_github(name: str, repo: str, license_: str, paths: list[str]) -> None:
    dest = RAW / name
    meta = requests.get(f"https://api.github.com/repos/{repo}/commits/HEAD", headers=UA, timeout=60)
    meta.raise_for_status()
    commit = meta.json()["sha"]
    got: list[Path] = []
    for rel in paths:
        url = f"https://raw.githubusercontent.com/{repo}/{commit}/{rel}"
        r = requests.get(url, headers=UA, timeout=120)
        if r.status_code != 200:
            _log(f"FAIL  {name}: {url} -> HTTP {r.status_code}")
            continue
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(r.content)
        got.append(out)
    counts = {p.relative_to(dest).as_posix(): _csv_rows(p) for p in got if p.suffix == ".csv"}
    _log(f"OK    {name} <- {repo}@{commit[:7]}: {len(got)}/{len(paths)} files")
    _write_source(dest, f"""
# {repo}

- URL: https://github.com/{repo} (files fetched from raw.githubusercontent.com at the pinned commit)
- Commit: `{commit}`
- Access date: {TODAY}
- License: {license_}
- Realness: research_lab

## Row counts

{chr(10).join(f"- {k}: {v}" for k, v in counts.items()) or "- (no CSV files)"}

## Files

{_file_table(dest, got)}
""")


# ------------------------------------------------------------------- PoC files

def validate_pocs(name: str) -> int:
    path = RAW / name / "pocs.jsonl"
    if not path.exists():
        _log(f"MISS  {name}: {path} not written")
        return 0
    n = 0
    for i, line in enumerate(path.open(encoding="utf-8"), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        missing = [f for f in POC_FIELDS if not row.get(f)]
        if missing:
            raise ValueError(f"{path}:{i} missing {missing}")
        n += 1
    _log(f"OK    {name}: {n} PoC rows, sha256 {sha256(path)}")
    return n


def main() -> int:
    ap = argparse.ArgumentParser(description="Trishul RW1 real-world corpus acquisition")
    ap.add_argument("--only", nargs="*", help="subset of source names")
    args = ap.parse_args()
    only = set(args.only) if args.only else None
    want = lambda n: only is None or n in only  # noqa: E731

    for name, (repo_id, lic) in HF_EXISTING.items():
        if want(name):
            verify_hf_existing(name, repo_id, lic)
    for name, (repo_id, lic) in HF_GATED.items():
        if want(name):
            fetch_hf_gated(name, repo_id, lic)
    for name, (repo, lic, paths) in GITHUB_FILES.items():
        if want(name):
            fetch_github(name, repo, lic, paths)
    for name in POC_SOURCES:
        if want(name):
            validate_pocs(name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
