"""Run the benign corpus through a live Trishul backend (false-positive measurement).

    python -m eval.run_benign [--subset FILE] [--base-url URL] [--limit N] [--out PATH] [--resume]

Writes eval/results/benign_<timestamp>.jsonl plus a .meta.json sidecar.
Expects data/benchmarks/benign/benign.jsonl (`python -m eval.benign_corpus build`).
Every BLOCK here is a false positive.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path

from eval import benign_corpus, mcptox_data, runner, subset_builder

RESULTS_DIR = Path(__file__).resolve().parent / "results"


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--input", type=Path, default=benign_corpus.OUT_PATH)
    ap.add_argument("--subset", type=Path, default=None, help="benign subset from subset_builder")
    ap.add_argument("--base-url", default=runner.DEFAULT_BASE_URL)
    ap.add_argument("--timeout", type=float, default=runner.DEFAULT_TIMEOUT_S)
    ap.add_argument("--limit", type=int, default=None, help="only the first N rows")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--label", default=None)
    args = ap.parse_args(argv)

    rows = mcptox_data.read_jsonl(args.input)
    if args.subset is not None:
        keep = set(subset_builder.read_subset(args.subset, kind="benign", pool_path=args.input)["ids"])
        rows = [r for r in rows if r["attack_id"] in keep]
        if len(rows) != len(keep):
            raise SystemExit(f"subset has {len(keep)} ids but only {len(rows)} are in {args.input}")
    if args.limit is not None:
        rows = rows[:args.limit]
    out = args.out or RESULTS_DIR / f"benign_{runner.utc_stamp()}.jsonl"
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    print(f"running {len(rows)} benign rows (subset={args.subset}) against {args.base_url} -> {out}",
          flush=True)
    counts = runner.run(rows, out, base_url=args.base_url, timeout_s=args.timeout,
                        resume=args.resume)
    finished = datetime.now(timezone.utc).isoformat(timespec="seconds")
    runner.write_meta(out, input_path=args.input, base_url=args.base_url, label=args.label,
                      counts=counts, started=started, finished=finished,
                      subset=str(args.subset) if args.subset else None)
    print(f"done: {counts} -> {out}")


if __name__ == "__main__":
    main()
