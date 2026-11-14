# Trishul architecture

How the system works and why it is built this way. Known gaps and workarounds are in
`docs/limitations.md`; methodology and numbers are in `docs/benchmarks.md`. The full specification
is `docs/implementation.md`. This file is updated at the end of each build phase.

## Cascade flow (as built, 2026-11-14)

```
agent tool call
  -> Layer 5   Schema Drift   request side: manifest vs approved snapshot. BLOCK = call never forwarded.
  -> tool call forwarded, response fetched
  -> Layer 1.5 Normalize      canonical text; obfuscation is a BLOCK signal
  -> Layer 2a  Patterns       Aho-Corasick over 110 signatures
  -> Layer 2b  Semantic       nearest known attack by L2 distance
  -> Layer 4   Judge          llama3.1:8b via Ollama
  -> Policy engine            any BLOCK -> BLOCK at the earliest blocking layer; fails closed
  -> Audit log
```

Termination rules:

- A Layer 5 BLOCK stops the run before the call is forwarded.
- A Layer 1.5 decode error stops the run (nothing downstream can inspect the text).
- A Layer 1.5 or Layer 2a BLOCK does not stop the run: the later layers still run so the
  simulator shows each layer's view. The policy engine reports the earliest blocking layer.
- **Layer 2b BLOCK terminates and skips Layer 4.**
- **Layer 2b ESCALATE runs Layer 4. Layer 2b ALLOW also runs Layer 4.** Layer 2b never lets a
  response skip the judge (owner decision, 2026-11-13). This gives up the latency saving the
  specification intended for clear ALLOWs, and keeps the judge as the defence for attacks that
  are far from every indexed attack. Demo attack 3 (ROT13) is the example: Layer 2b scores it
  at distance 0.98 (ALLOW) and the judge blocks it.

The policy engine treats a Layer 2b ESCALATE as "no decision": Layer 4 must then be in the trace,
or the result is a fail-closed BLOCK. ESCALATE from any other layer is an unknown verdict and
also fails closed.

## Layer 2b design

- **Embedding model.** `sentence-transformers/all-MiniLM-L6-v2`, 384 dimensions, unit-norm
  vectors, CPU only.
- **Index.** FAISS `IndexHNSWFlat` with M=32, efConstruction=200, efSearch=64, as specified in
  `implementation.md` §4.4. HNSW is the right structure for a 929-vector corpus: IVFPQ needs
  several thousand training points to fit its coarse and product quantisers, and it trades
  recall for memory that this corpus does not need.
- **Corpus.** MCPTox train (675) + hand seeds (250) + 4 disclosure proof-of-concept rows from
  the real-attack train split. One vector per row, embedded after Layer 1.5 canonicalisation.
- **Windows.** The response is split into overlapping 160-word chunks plus one window per
  sentence. Every word is in at least one window. The layer's score is the minimum distance
  over all windows.
- **Metric.** L2b uses L2 distance on MiniLM embeddings. The README's 0.85 / 0.70 referred to
  cosine similarity; the equivalent threshold in L2-distance space is determined by calibration.
  On unit vectors, distance = sqrt(2 - 2 x cosine), so cosine 0.85 is distance 0.548 and cosine
  0.70 is distance 0.775.
- **Thresholds** (`config/layer2b.yaml`). `block_threshold` 0.75: distance <= 0.75 is BLOCK.
  It is the largest threshold of the calibration sweep with zero benign CALIBRATE rows inside
  it (owner decision, 2026-11-14; the F1 peak at 0.90 blocked benign text). `escalate_threshold`
  0.7746: the specification's cosine 0.70 as a distance, so the ESCALATE band is (0.75, 0.7746].
- **Failure behaviour.** A missing or malformed index, model or config raises at start-up, so
  the backend refuses to start. A scan that exceeds `timeout_ms` returns ESCALATE with error
  `semantic_timeout`. Non-string input raises and is treated as BLOCK.
- **Rebuild.** `python -m training.build_l2b_index` (deterministic: rows sorted by id,
  single-threaded insertion). The index lives in `data/processed/`, which is not in git.
