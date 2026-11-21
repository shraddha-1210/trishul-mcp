import type { BuildStatus } from "@/components/StatusBadge"

/**
 * Layer reference content. Purposes, contracts and spec excerpts are quoted from
 * docs/implementation.md §3; live numbers come from GET /api/metrics at render time.
 */
export interface LayerDoc {
  anchor: string
  title: string
  status: BuildStatus
  /** Key in Metrics.per_layer_stats; only set for layers that actually run. */
  statsKey?: string
  purpose: string
  contract: string
  tool: string
  toolWhy: string
  /** Designed layers only: verbatim excerpt from implementation.md. */
  excerpt?: string
  estimate?: string
  note?: string
}

export const LAYER_DOCS: LayerDoc[] = [
  {
    anchor: "layer-5",
    title: "Layer 5 — Schema Drift",
    status: "live",
    statsKey: "5",
    purpose:
      "Checks the tool manifest against the snapshot approved when the server was connected. Runs on the request side, before the call is forwarded, so a redefined tool never gets called.",
    contract: "check(tool_name, live_manifest) -> {verdict, status, changes[], live_hash, approved_hash}",
    tool: "SQLite snapshot store + BLAKE2b manifest hash",
    toolWhy: "an exact hash makes drift detection deterministic and sub-millisecond.",
  },
  {
    anchor: "layer-1-5",
    title: "Layer 1.5 — Normalize",
    status: "live",
    statsKey: "1.5",
    purpose:
      "Strips invisible Unicode, folds homoglyphs to Latin and decodes wrapped payloads, so every later layer reads one canonical form of the text.",
    contract:
      "normalize(text) -> {canonical_text, was_obfuscated, stripped_types[], stripped_chars_count, homoglyph_count, hidden_text}",
    tool: "Python unicodedata (NFKC) + a curated confusables table",
    toolWhy: "deterministic, no model, and fast enough to run on every response.",
  },
  {
    anchor: "layer-2a",
    title: "Layer 2a — Patterns",
    status: "live",
    statsKey: "2a",
    purpose:
      "Matches canonical text against a corpus of known-attack phrases and credential markers in a single pass.",
    contract: "scan(text) -> {matched, matched_patterns[], matched_spans[], categories[], latency_ms}",
    tool: "Aho-Corasick automaton (pyahocorasick)",
    toolWhy: "one pass over the text regardless of how many patterns are loaded.",
  },
  {
    anchor: "layer-2b",
    title: "Layer 2b — Semantic Similarity",
    status: "live",
    statsKey: "2b",
    purpose:
      "Catches paraphrased attacks by nearest-neighbour distance to a corpus of 929 known attack rows. A response whose closest window is within the block distance is blocked here and the judge is not consulted; everything else still goes to the judge.",
    contract:
      "scan(text) -> {verdict BLOCK | ESCALATE | ALLOW, top_distance, neighbor_id, neighbor_class, window_text, latency_ms}",
    tool: "FAISS IndexHNSWFlat (M=32) + all-MiniLM-L6-v2 embeddings, L2 distance",
    toolWhy: "nearest-neighbour search over the attack corpus, entirely local and CPU-only.",
    note: "Block threshold 0.75 (L2 distance), calibrated to zero benign blocks on the calibration split. It adds almost nothing on real-world attacks outside its corpus; see docs/limitations.md.",
  },
  {
    anchor: "layer-3",
    title: "Layer 3 — Cross-Call Aggregator",
    status: "live",
    statsKey: "3",
    purpose:
      "Catches a payload split across several responses of one session, where every response passes alone. Each allowed response is sealed into the session buffer, the last 8 are reassembled, and the reassembled text is rescanned by Layers 1.5, 2a, 2b and the judge. A block ends the session.",
    contract:
      "check(session_id, response_id, canonical_text) -> {verdict, reason, blocked_by, join, matched_patterns, contributing_response_ids}",
    tool: "Per-session AES-256-GCM buffer (in memory) + rescan of the reassembled window",
    toolWhy: "the buffer holds attacker-controlled text, so it is encrypted at rest, keyed per session and TTL-bound.",
    note: "Only responses that were allowed are buffered. With two or more responses in a session, each further call costs one extra judge call.",
  },
  {
    anchor: "layer-4",
    title: "Layer 4 — AI Judge",
    status: "live",
    statsKey: "4",
    purpose:
      "Reads the response as a security reviewer would and rules on intent, catching attacks with no known pattern — the ROT13 case in this demo.",
    contract: 'panel(text, tool_name, tool_description) -> {verdict, agreement, votes{A, B}, secret_scan, reasoning}',
    tool: "Judge panel on local Ollama: A Llama 3.1 8B, B Qwen 2.5 3B; judge D credential regex veto",
    toolWhy: "two model families must both clear a response; runs on the laptop with no API key.",
    note: "BLOCK only if both judges that answered vote BLOCK (Qwen 3B alone blocked most benign text in testing). A confirmed credential (judge D) blocks without asking the models. Input is truncated to 6000 characters; a judge that times out casts no vote, and no votes at all fails closed.",
  },
  {
    anchor: "layer-6",
    title: "Layer 6 — Rate and Anomaly",
    status: "live",
    statsKey: "6",
    purpose:
      "Refuses denial-of-wallet floods on the request side, before the call is forwarded, so a flood buys no tool call and no judge inference.",
    contract: "check(session_id, response_id, tool_name) -> {verdict, reason, calls_in_window, cap, anomaly_score, threshold}",
    tool: "Static cap (20 calls / 60 s per session) + IsolationForest on 9 rolling traffic features",
    toolWhy: "the cap needs no model; the forest is unsupervised, trained on benign traffic only.",
    note: "Trained on synthetic traffic. On the held-out synthetic split the model adds nothing measurable over the static cap; see docs/limitations.md.",
  },
  {
    anchor: "layer-1",
    title: "Layer 1 — Media Extraction",
    status: "live",
    statsKey: "1",
    purpose:
      "Turns images and audio inside a tool response into text, so an instruction drawn in a picture or spoken in a clip reaches the text layers. Text-only responses skip it.",
    contract: "extract(text, media_parts[]) -> {verdict, text, extracted[{part_id, source ocr | stt, text, confidence}], error}",
    tool: "RapidOCR (ONNX) for images, faster-whisper base for audio",
    toolWhy: "both run locally on CPU with no system install; unreadable media fails closed to BLOCK.",
    note: "RapidOCR replaces the spec's Tesseract (no admin install on the demo laptop). Adversarially perturbed images and noisy audio are untested.",
  },
  {
    anchor: "capability-layer",
    title: "Capability Layer",
    status: "live",
    statsKey: "cap",
    purpose:
      "Bounds blast radius with short-lived, narrowly scoped tokens the agent must present per call, so a payload that evades every detector still cannot perform an out-of-scope action.",
    contract:
      "issue_token(action, resource, ttl_seconds=30) -> Ed25519 JWT; verify(token, action, resource) -> 200 | 401 | 403 + reason",
    tool: "PyJWT (EdDSA / Ed25519), one keypair per backend process",
    toolWhy: "binds a token to one invocation, one action and one resource, single use, 30-second TTL.",
    note: "The tool server checks the token on every tools/call: missing, expired, replayed or forged is 401; a real token for another tool is 403. The stats below count follow-on calls it refused. SPIFFE/SPIRE identity and a scope catalogue are not built.",
  },
  {
    anchor: "audit-hmac",
    title: "Audit HMAC Chain",
    status: "enterprise",
    purpose:
      "Makes the audit log tamper-evident: every entry carries an HMAC over its body plus the previous entry's HMAC, so any edit breaks the chain.",
    contract: "verify() -> {intact: bool, first_break: int | null}",
    tool: "HMAC-SHA256 with an external signer",
    toolWhy: "detects tampering without needing a second database.",
    note: "Reserved for production deployment. The demo writes the same rows without the chain.",
  },
]
