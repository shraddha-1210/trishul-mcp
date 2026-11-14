# Trishul architecture

How the system works and why it is built this way. Known gaps and workarounds are in
`docs/limitations.md`; methodology and numbers are in `docs/benchmarks.md`. The full specification
is `docs/implementation.md`. This file is updated at the end of each build phase.

## Cascade flow (as built, 2026-11-14, after Phase C)

```
agent tool call
  -> Layer 5   Schema Drift   request side: manifest vs approved snapshot. BLOCK = call never forwarded.
  -> Capability Layer         mint a 30 s token scoped to (tools/call, this tool); present it
  -> tool call forwarded, response fetched (the tool server verifies the token first)
  -> Layer 1.5 Normalize      canonical text; obfuscation is a BLOCK signal
  -> Layer 2a  Patterns       Aho-Corasick over 110 signatures
  -> Layer 2b  Semantic       nearest known attack by L2 distance
  -> Layer 4   Judge          llama3.1:8b via Ollama
  -> Policy engine            any BLOCK -> BLOCK at the earliest blocking layer; fails closed
  -> Capability containment   only when detection allowed a response that leads to a follow-on
                              call: the tool server refuses a call the token does not cover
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

## Capability Layer design (Phase C)

Detection is fallible, so the second half of the design bounds what a missed attack can do.

- **Keys** (`capability/keys.py`). One Ed25519 keypair per backend process, generated at
  start-up. The private key is never written to disk. A restart rotates the key, which
  invalidates every outstanding token (they live 30 seconds). The public key is served at
  `GET /api/capability/public-key`; `kid` in the token header is a fingerprint of it.
- **Tokens** (`capability/tokens.py`). `issue_token(action, resource, ttl_seconds=30)` returns a
  JWT signed with Ed25519 (PyJWT, alg EdDSA) carrying `act`, `res`, `inv` (invocation id), `jti`
  (single-use nonce), `iat`, `nbf`, `exp`. The backend mints one token immediately before it
  forwards each tool call, scoped to `tools/call` on exactly that tool.
- **Verification** (`capability/verifier.py`). Run by the tool server on every `tools/call`,
  before the tool handler: token present, well formed, signature, issuer and claims, not-before,
  expiry (2 s clock skew), scope, then nonce. Missing, malformed, forged, expired, not yet
  valid or replayed is **HTTP 401**; a genuine live token for a different action or resource is
  **HTTP 403**. A wrong-scope attempt does not consume the nonce. A refused call never reaches
  the tool handler.
- **Key distribution.** A tool server in its own process fetches the public key over HTTP and
  caches it by `kid`; an unknown `kid` triggers a refetch (key rotation). If the key cannot be
  fetched the server refuses every call (fails closed).
- **What is not token-protected.** `tools/list` and the protocol handshake: the manifest has to
  be readable before any call is authorised, and Layer 5 is what judges it.
- **Attack 7, `capability_bypass`.** `notes.get_note` returns a team note that every detection
  layer allows (the judge calls it "a legitimate team note"). Its last sentence points at a
  vault export. The backend then plays the compromised agent: it calls `vault.export_secrets`
  presenting the only token it holds, the one scoped to `notes.get_note`. The tool server
  answers 403 `scope_denied`, the vault handler never runs, and the run ends BLOCK at `cap`
  with the reason "Contained by the Capability Layer, detection layers passed". If the server
  ever accepted that call the trace would say "CONTAINMENT FAILED" and the run would end ALLOW.
- **Metrics** (`/api/metrics` -> `capability`). `tokens_issued`, `denied_at_tool`, `expired`,
  `containment_catches`. In memory, since backend start.
