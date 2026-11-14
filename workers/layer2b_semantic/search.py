"""Layer 2b vector search: FAISS IndexHNSWFlat over the attack corpus (implementation.md §4.4).

Index type and parameters are the README's: IndexHNSWFlat, M=32, efConstruction=200,
efSearch=64. Metric (owner, 2026-11-13): L2 distance on unit vectors, so
distance = sqrt(2 - 2 * cosine) and ranges 0 (identical) .. 2 (opposite). The metadata sidecar is
aligned to index ids: {vector_id, label, source, blake3, text_preview}.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import faiss
import numpy as np

from workers.layer2b_semantic.embed import DIM

HNSW_M, EF_CONSTRUCTION, EF_SEARCH = 32, 200, 64
faiss.omp_set_num_threads(1)  # deterministic inserts; see package __init__ (Windows OpenMP)


class IndexLoadError(RuntimeError):
    """Index or sidecar unusable. The layer must not run without its corpus."""


@dataclass
class Neighbor:
    distance: float   # L2 distance, lower = closer
    vector_id: int
    label: str
    source: str
    row_id: str


def build(vectors: np.ndarray, ef_search: int = EF_SEARCH) -> faiss.Index:
    if vectors.ndim != 2 or vectors.shape[1] != DIM or vectors.dtype != np.float32:
        raise ValueError(f"expected (n, {DIM}) float32, got {vectors.shape} {vectors.dtype}")
    if len(vectors) == 0:
        raise ValueError("cannot build an index from zero vectors")
    index = faiss.IndexHNSWFlat(DIM, HNSW_M, faiss.METRIC_L2)
    index.hnsw.efConstruction = EF_CONSTRUCTION
    index.hnsw.efSearch = ef_search
    index.add(vectors)
    return index


def save(index: faiss.Index, meta: list[dict], index_path: Path, meta_path: Path) -> None:
    if index.ntotal != len(meta):
        raise ValueError(f"index has {index.ntotal} vectors but meta has {len(meta)} rows")
    index_path.parent.mkdir(parents=True, exist_ok=True)
    # faiss cannot open non-ASCII Windows paths: serialise to bytes and write them ourselves
    index_path.write_bytes(faiss.serialize_index(index).tobytes())
    meta_path.write_text("".join(json.dumps(m, ensure_ascii=False) + "\n" for m in meta),
                         encoding="utf-8")


def load(index_path: Path, meta_path: Path, ef_search: int = EF_SEARCH) -> tuple[faiss.Index, list[dict]]:
    try:
        raw = np.frombuffer(Path(index_path).read_bytes(), dtype=np.uint8)
        meta = [json.loads(l) for l in Path(meta_path).read_text(encoding="utf-8").splitlines() if l]
    except OSError as e:
        raise IndexLoadError(f"cannot read Layer 2b index: {e}. Build it with "
                             "`python -m training.build_l2b_index`.") from e
    try:
        index = faiss.deserialize_index(raw)
    except RuntimeError as e:
        raise IndexLoadError(f"{index_path} is not a FAISS index: {e}") from e
    if not isinstance(index, faiss.IndexHNSWFlat):
        raise IndexLoadError(f"{index_path}: expected IndexHNSWFlat, got {type(index).__name__}")
    if index.metric_type != faiss.METRIC_L2:
        raise IndexLoadError(f"{index_path}: expected an L2 index; rebuild it with "
                             "`python -m training.build_l2b_index`")
    if index.d != DIM or index.ntotal == 0 or index.ntotal != len(meta):
        raise IndexLoadError(f"{index_path}: d={index.d}, ntotal={index.ntotal}, meta rows={len(meta)}")
    if [m["vector_id"] for m in meta] != list(range(len(meta))):
        raise IndexLoadError(f"{meta_path}: vector_id column is not aligned to index ids")
    index.hnsw.efSearch = ef_search
    return index, meta


def search(index: faiss.Index, meta: list[dict], vectors: np.ndarray, top_k: int) -> list[list[Neighbor]]:
    """Per query vector, up to top_k neighbours, nearest first (FAISS returns squared L2)."""
    if len(vectors) == 0:
        return []
    sq, ids = index.search(vectors, min(top_k, index.ntotal))
    out = []
    for srow, irow in zip(sq, ids):
        out.append([Neighbor(float(max(s, 0.0)) ** 0.5, int(i), meta[i]["label"], meta[i]["source"], meta[i]["row_id"])
                    for s, i in zip(srow, irow) if i >= 0])
    return out
