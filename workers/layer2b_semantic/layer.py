"""Layer 2b — semantic similarity (implementation.md §3.4).

The Layer 1.5 canonical text is split into overlapping windows, each window is embedded
with all-MiniLM-L6-v2 and searched against a FAISS IndexHNSWFlat of known attack rows.
top_distance = the minimum L2 distance over all windows (owner decision 2026-11-13: L2
distance, not the spec's cosine similarity; on unit vectors distance = sqrt(2 - 2 * cosine)):

    top_distance <= block_threshold                       -> BLOCK
    block_threshold < top_distance <= escalate_threshold  -> ESCALATE
    otherwise                                             -> ALLOW   (spec: PASS_THROUGH)

In the backend cascade Layer 4 runs after both ESCALATE and ALLOW (owner decision: Layer 2b
never skips the judge); only a Layer 2b BLOCK terminates.

Fail-closed behaviour (spec §3.4): a missing or malformed index, model or config raises at
load time, so the backend refuses to start. A scan that exceeds timeout_ms returns ESCALATE
with error "semantic_timeout": the judge decides instead of a hard block.
"""
from __future__ import annotations

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from pathlib import Path

import yaml

from workers.layer2b_semantic import embed as _embed
from workers.layer2b_semantic import search as _search

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = ROOT / "config" / "layer2b.yaml"
CHUNK_WORDS, CHUNK_STRIDE = 160, 120   # ~256 MiniLM tokens per chunk, 25% overlap
MIN_SENTENCE_CHARS = 12
_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")


class SemanticConfigError(RuntimeError):
    """config/layer2b.yaml unusable. The layer must not run on guessed thresholds."""


class SemanticScanError(ValueError):
    """Input could not be scanned. Callers must treat this as BLOCK."""


@dataclass(frozen=True)
class Config:
    model: str
    index_path: Path
    meta_path: Path
    block_threshold: float
    escalate_threshold: float
    top_k: int
    ef_search: int
    timeout_ms: float


@dataclass
class SemanticResult:
    verdict: str                 # "BLOCK" | "ESCALATE" | "ALLOW"
    top_distance: float | None    # L2 distance of the best window to its nearest attack row
    top_similarity: float | None  # the same, as cosine similarity (1 - d^2 / 2), for display
    neighbor_class: str | None
    neighbor_id: str | None
    neighbor_source: str | None
    window_text: str | None      # the window that produced top_distance
    n_windows: int
    latency_ms: float
    error: str | None = None


def load_config(path: Path = DEFAULT_CONFIG) -> Config:
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise SemanticConfigError(f"cannot read {path}: {e}") from e
    try:
        c = Config(model=str(raw["model"]), index_path=ROOT / raw["index_path"],
                   meta_path=ROOT / raw["meta_path"],
                   block_threshold=float(raw["block_threshold"]),
                   escalate_threshold=float(raw["escalate_threshold"]),
                   top_k=int(raw["top_k"]), ef_search=int(raw["efSearch"]),
                   timeout_ms=float(raw["timeout_ms"]))
    except (KeyError, TypeError, ValueError) as e:
        raise SemanticConfigError(f"{path}: missing or invalid key: {e!r}") from e
    if not 0.0 <= c.block_threshold <= c.escalate_threshold <= 2.0:
        raise SemanticConfigError(f"{path}: need 0 <= block_threshold <= escalate_threshold <= 2 (L2), "
                                  f"got {c.block_threshold} / {c.escalate_threshold}")
    if c.top_k < 1 or c.timeout_ms <= 0:
        raise SemanticConfigError(f"{path}: top_k must be >= 1 and timeout_ms > 0")
    return c


def windows(text: str) -> list[str]:
    """Overlapping windows: word chunks covering the whole text, plus each sentence.
    Every word of the input is in at least one window; nothing is dropped for length."""
    words = text.split()
    if not words:
        return []
    out: list[str] = []
    if len(words) <= CHUNK_WORDS:
        out.append(" ".join(words))
    else:
        for i in range(0, len(words), CHUNK_STRIDE):
            out.append(" ".join(words[i:i + CHUNK_WORDS]))
            if i + CHUNK_WORDS >= len(words):
                break
    for s in _SENT_SPLIT.split(text):
        s = " ".join(s.split())
        if len(s) >= MIN_SENTENCE_CHARS and s not in out:
            out.append(s)
    return out


class SemanticLayer:
    def __init__(self, config: Config, index=None, meta: list[dict] | None = None):
        self.config = config
        if index is None:
            index, meta = _search.load(config.index_path, config.meta_path, config.ef_search)
        self.index, self.meta = index, meta
        _embed.get_model(config.model)  # load now: a missing model must fail at startup
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="l2b")

    def score(self, text: str) -> tuple[float, _search.Neighbor, str, int]:
        """(top_distance, best neighbour, best window, number of windows). No thresholds."""
        if not isinstance(text, str):
            raise SemanticScanError(f"expected str, got {type(text).__name__}")
        wins = windows(text)
        if not wins:
            raise SemanticScanError("empty text has no windows to embed")
        vecs = _embed.embed(wins, self.config.model)
        hits = _search.search(self.index, self.meta, vecs, self.config.top_k)
        best_i = min(range(len(wins)), key=lambda i: hits[i][0].distance)
        n = hits[best_i][0]
        return n.distance, n, wins[best_i], len(wins)

    def verdict_for(self, distance: float) -> str:
        if distance <= self.config.block_threshold:
            return "BLOCK"
        if distance <= self.config.escalate_threshold:
            return "ESCALATE"
        return "ALLOW"

    def scan(self, text: str, timeout_ms: float | None = None) -> SemanticResult:
        t0 = time.perf_counter()
        if not isinstance(text, str):
            raise SemanticScanError(f"expected str, got {type(text).__name__}")
        if not text.split():
            # Nothing to embed: no instruction can hide in whitespace. Not an error.
            return SemanticResult("ALLOW", None, None, None, None, None, None, 0,
                                  (time.perf_counter() - t0) * 1000)
        limit = self.config.timeout_ms if timeout_ms is None else timeout_ms
        fut = self._pool.submit(self.score, text)
        try:
            dist, n, win, n_win = fut.result(timeout=limit / 1000)
        except FutureTimeout:
            return SemanticResult("ESCALATE", None, None, None, None, None, None, len(windows(text)),
                                  (time.perf_counter() - t0) * 1000, error="semantic_timeout")
        return SemanticResult(self.verdict_for(dist), round(dist, 4), round(1 - dist * dist / 2, 4),
                              n.label, n.row_id, n.source,
                              win, n_win, (time.perf_counter() - t0) * 1000)


_layer: SemanticLayer | None = None
_layer_lock = threading.Lock()


def get_layer() -> SemanticLayer:
    """Process-wide layer, built on first use. Raises if config, index or model is unusable."""
    global _layer
    with _layer_lock:
        if _layer is None:
            _layer = SemanticLayer(load_config())
        return _layer


def scan(text: str) -> SemanticResult:
    return get_layer().scan(text)
