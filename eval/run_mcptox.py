"""Run the MCPTox attacks through a live Trishul backend.

    python -m eval.run_mcptox [--split eval|all] [--subset FILE] [--base-url URL]
                              [--limit N] [--out PATH] [--resume]

Defaults to the eval split. --split all (train rows included) is only for the
full-corpus baseline and Phase F runs. --subset runs only the ids in a subset
file from eval/subset_builder.py (intermediate-step runs).

Writes eval/results/mcptox_<timestamp>.jsonl (one line per attack) plus a
.meta.json sidecar. Expects data/benchmarks/mcptox/attacks.jsonl (build it
with `python -m eval.mcptox_data`).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path

from eval import mcptox_data, runner, subset_builder

RESULTS_DIR = Path(__file__).resolve().parent / "results"


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--input", type=Path, default=mcptox_data.OUT_PATH)
    ap.add_argument("--split", choices=["eval", "all"], default="eval")
    ap.add_argument("--subset", type=Path, default=None, help="subset file from subset_builder")
    ap.add_argument("--base-url", default=runner.DEFAULT_BASE_URL)
    ap.add_argument("--timeout", type=float, default=runner.DEFAULT_TIMEOUT_S)
    ap.add_argument("--limit", type=int, default=None, help="only the first N rows")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--resume", action="store_true", help="append to --out, skipping finished rows")
    ap.add_argument("--label", default=None, help="free-text run label stored in .meta.json")
    args = ap.parse_args(argv)

    rows = mcptox_data.load(split=args.split, path=args.input)
    if args.subset is not None:
        keep = set(subset_builder.read_subset(args.subset, kind="mcptox")["ids"])
        rows = [r for r in rows if r["attack_id"] in keep]
        if len(rows) != len(keep):
            raise SystemExit(f"subset has {len(keep)} ids but only {len(rows)} are in split "
                             f"{args.split!r}")
    if args.limit is not None:
        rows = rows[:args.limit]
    out = args.out or RESULTS_DIR / f"mcptox_{runner.utc_stamp()}.jsonl"
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    print(f"running {len(rows)} MCPTox rows (split={args.split}, subset={args.subset}) "
          f"against {args.base_url} -> {out}", flush=True)
    counts = runner.run(rows, out, base_url=args.base_url, timeout_s=args.timeout,
                        resume=args.resume)
    finished = datetime.now(timezone.utc).isoformat(timespec="seconds")
    runner.write_meta(out, input_path=args.input, base_url=args.base_url, label=args.label,
                      counts=counts, started=started, finished=finished,
                      split=args.split, subset=str(args.subset) if args.subset else None)
    print(f"done: {counts} -> {out}")


if __name__ == "__main__":
    main()
