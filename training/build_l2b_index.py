"""Phase B1: build the Layer 2b FAISS index (implementation.md §4.4).

    python -m training.build_l2b_index [--limit N] [--out-dir DIR]

Corpus = the Layer 2a extraction pool (training.extract_l2a_patterns.train_pool): MCPTox
split="train" (675) + hand seeds (250) + real_attacks split="train" core rows from the
Invariant Labs, Trail of Bits and HiddenLayer disclosures. No jackhhao, deepset, HarmBench,
AdvBench, adjacent or eval rows. Each row is embedded once, post Layer 1.5 canonicalisation
(case preserved; MiniLM is uncased), with all-MiniLM-L6-v2, and added to an IndexHNSWFlat
(M=32, efConstruction=200, efSearch=64, L2 distance on unit vectors).

Deterministic: rows are sorted by id; HNSW insertion is single-threaded.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from blake3 import blake3

from training.extract_l2a_patterns import train_pool
from workers.layer1_5_normalize.layer import NormalizationError, normalize
from workers.layer2b_semantic import embed, search
from workers.layer2b_semantic.layer import load_config

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "data" / "benchmarks" / "l2b" / "index_report.json"


def corpus(limit: int | None = None) -> tuple[list[dict], list[dict]]:
    """(rows with 'canon', rows Layer 1.5 refused). Sorted by id."""
    rows, refused = [], []
    for r in sorted(train_pool(), key=lambda r: r["id"]):
        try:
            r["canon"] = normalize(r["text"]).canonical_text
        except NormalizationError as e:
            refused.append({"id": r["id"], "reason": e.reason})
            continue
        rows.append(r)
    return (rows[:limit] if limit else rows), refused


def build_from_rows(rows: list[dict], model: str, ef_search: int):
    vecs = embed.embed([r["canon"] for r in rows], model)
    meta = [{"vector_id": i, "row_id": r["id"], "label": r["label"], "source": r["source"],
             "blake3": blake3(r["canon"].encode("utf-8")).hexdigest(),
             "text_preview": r["canon"][:160]} for i, r in enumerate(rows)]
    return search.build(vecs, ef_search), meta


def run(limit: int | None = None, out_dir: Path | None = None) -> dict:
    cfg = load_config()
    index_path = (out_dir / "faiss.index") if out_dir else cfg.index_path
    meta_path = (out_dir / "faiss_meta.jsonl") if out_dir else cfg.meta_path
    rows, refused = corpus(limit)
    index, meta = build_from_rows(rows, cfg.model, cfg.ef_search)
    search.save(index, meta, index_path, meta_path)
    report = {"index_path": str(index_path), "vectors": index.ntotal, "dim": index.d,
              "index_type": type(index).__name__,
              "hnsw": {"M": search.HNSW_M, "efConstruction": index.hnsw.efConstruction,
                       "efSearch": index.hnsw.efSearch},
              "model": cfg.model, "by_source": dict(Counter(r["source"] for r in rows)),
              "by_label": dict(Counter(r["label"] for r in rows)),
              "refused_by_l15": refused, "limit": limit,
              "index_blake3": blake3(index_path.read_bytes()).hexdigest()}
    if not out_dir and not limit:
        REPORT.parent.mkdir(parents=True, exist_ok=True)
        REPORT.write_text(json.dumps(report, indent=1), encoding="utf-8")
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=None, help="smoke test: first N rows only")
    ap.add_argument("--out-dir", type=Path, default=None, help="write somewhere other than config paths")
    a = ap.parse_args()
    print(json.dumps(run(a.limit, a.out_dir), indent=1))
