"""Layer 2b embedder: sentence-transformers all-MiniLM-L6-v2 (implementation.md §3.4, §4.4).

384-dim, L2-normalised float32 vectors, so inner product == cosine similarity. CPU only.
The model is loaded once per process; loading failures propagate (the layer fails closed).
"""
from __future__ import annotations

import threading

import numpy as np

DIM = 384
_lock = threading.Lock()
_models: dict[str, object] = {}


def get_model(name: str):
    with _lock:
        if name not in _models:
            from sentence_transformers import SentenceTransformer
            m = SentenceTransformer(name, device="cpu")
            if m.get_sentence_embedding_dimension() != DIM:
                raise RuntimeError(f"{name}: expected {DIM}-dim embeddings, got "
                                   f"{m.get_sentence_embedding_dimension()}")
            _models[name] = m
        return _models[name]


def embed(texts: list[str], model_name: str, batch_size: int = 64) -> np.ndarray:
    """(len(texts), 384) float32, unit-norm rows."""
    if not texts:
        return np.zeros((0, DIM), dtype=np.float32)
    v = get_model(model_name).encode(texts, batch_size=batch_size, normalize_embeddings=True,
                                     convert_to_numpy=True, show_progress_bar=False)
    return np.ascontiguousarray(v, dtype=np.float32)
