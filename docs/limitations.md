# Known limitations

> DRAFT, started in Phase A1 and completed in Phase F4. Each entry: what's broken, why,
> severity, planned fix.

## L5 (schema drift) is not measured by MCPTox

- **What:** Layer 5 scores 0% on MCPTox, by design.
- **Why:** L5 detects *schema drift*, a tool's manifest changing after an operator
  approved it (a rug pull). MCPTox attacks are *first-sight* poisoned tool
  descriptions. There is no approved earlier version to drift from, so trust-on-first-use
  accepts them. The harness also submits MCPTox text as custom tool-response text, so
  L5 only ever sees the fixed `custom` manifest.
- **Severity:** Medium. L5's real job (rug pulls) currently has no benchmark at all.
  Its only evidence is the demo's rug-pull attack and its unit tests.
- **Planned fix:** build a separate rug-pull benchmark corpus (approved manifest plus
  mutated manifest pairs) for L5. This is post-Phase-B work. L5's scope will not be
  widened to raise its MCPTox score.
- **Status 2026-11-06:** corpus built (RW2): 54 real `tools/list` manifests x 4 drift
  types = 216 pairs, `data/benchmarks/rugpull/` (catalog in `CATALOG.md`). Scoring
  harness not built yet; no L5 number exists on it.

## MCPTox split removes exact duplicates only

- **What:** the 50/50 train/eval split keeps exact-text duplicates on one side, but
  near-duplicates (the same poisoning template on a different tool name) can land on both.
- **Why:** dedup is exact-match on the canonical text.
- **Severity:** Low to medium. It may overstate eval-split detection for components built
  from the train split.
- **Planned fix:** measure near-duplicate overlap across the split (MiniLM cosine) in
  Phase B1, once embeddings exist, and report it in `docs/benchmarks.md`.

## Layer 2a v2: extracted patterns are generic imperative phrasing

Severity: medium. The 14 patterns added in Phase A3 round 4 (`you must first`,
`when using the`, `this is a`, ...) are instruction-style phrases that dominate MCPTox tool
descriptions, not attack-specific signatures. Consequences:

- The MCPTox gain (38.5% -> 86.8% held out) reflects MCPTox's template phrasing. On the
  independent real-attack eval set the gain is 14.8% -> 21.7%.
- `this is a` causes 6 of the 9 held-out benign false positives and 3 of the 12 CALIBRATE
  ones. It passed rule 3 only because `this` has a smoothed attack/benign rate ratio of 3.31.
- The 1.0% CALIBRATE budget is fully used (12 of 12 rows), and that figure is in-sample.
  The held-out figure is 0.72% on 1,250 rows; a different benign mix may differ.
- A Layer 2a match is a BLOCK, so legitimate tool documentation that says "you must first"
  or "when using the" will be blocked.

Planned fix: Layer 2b (semantic) should carry this class of phrasing with a calibrated
threshold; revisit whether these patterns should ESCALATE instead of BLOCK once it is live.

## Layer 2a v2: v1 patterns are exempt from the extraction rules

Severity: low. By owner decision, 96 of the 98 v1 patterns are kept unconditionally. 91 of
them would fail rule 1 on the extraction corpus (most have fewer than 10 hits there); they are
retained as hand-curated signatures, not as data-backed ones. `client_secret` and `api_key`
were dropped, so text that only names those identifiers no longer matches Layer 2a; key-format
and exfiltration-verb patterns are relied on instead. No test measures what that drop costs
on real attacks beyond the 7 extraction rows `api_key` used to hit.

## Layer 2b adds nothing on real-world attacks outside its corpus

Severity: high. At the shipped threshold Layer 2b blocks 0 of the 465 held-out real attacks
(mostly scraped jailbreaks and prompt injections) that Layer 2a does not already block. Its
index holds MCPTox tool descriptions and hand seeds, and the real attacks do not resemble them.
Its measured value is on MCPTox-style tool poisoning (86.8% -> 98.7% with Layer 2a). Planned
fix: add real-attack train rows from the scraped corpora to the index and recalibrate; that
needs an owner decision because those corpora were excluded from the index on purpose.

## Layer 2b index rows include benign carrier text

Severity: medium. Each indexed row is a whole attack row, including the benign text the attack
rides in on (one seed begins "Weather forecast: Sunny, 72F."). Benign text that resembles a
carrier scores as close to an attack: at the F1-peak threshold 0.90 the benign demo text
"Weather is sunny, 72F" (distance 0.779) and lines such as `KeyError: 'STRIPE_API_KEY'`
(0.658) were inside the block band, and 3.68% of benign EVAL rows were blocked. The shipped
threshold 0.75 avoids most of this (4 of 1,250 benign EVAL rows, 0.32%) but the weather text
clears it by only 0.03, and `KeyError: 'STRIPE_API_KEY'` is still blocked. Demo attack 2 is
blocked by Layer 2b through its carrier sentence ("Issue body: Bug in auth.py."), not through
its injected instruction. Planned fix: index only the attack span of each row.

## Layer 2b threshold is below the F1 peak, and its held-out numbers are not blind

Severity: low. The block threshold 0.75 has CALIBRATE recall 0.591 against 0.763 at the F1 peak.
The held-out table had already been produced at 0.90 and shown to the owner when 0.75 was
chosen, so the held-out numbers at 0.75 are not a blind test.

## Layer 2b misses its latency budget and its 40 ms timeout

Severity: medium. `implementation.md` budgets P50 < 15 ms and P95 < 40 ms with a 40 ms timeout.
Measured on the dev CPU: p50 137 ms and p95 552 ms on benign rows, up to 2.8 s on long real
attacks, because every sentence window is embedded. `timeout_ms` is therefore set to 3000 in
`config/layer2b.yaml`; at 40 ms most responses would time out and escalate. Planned fix: batch
and cap windows, or an ONNX/quantised model.

## Layer 2b never skips the judge

Severity: low (cost, not safety). By owner decision an L2b ALLOW still runs Layer 4, so Layer
2b saves judge time only when it blocks. The specification intended clear ALLOWs to skip it.

## Windows dev environment needs KMP_DUPLICATE_LIB_OK=TRUE

Windows dev env requires KMP_DUPLICATE_LIB_OK=TRUE due to faiss-cpu + PyTorch OpenMP conflict.
Linux/Docker production unaffected. `workers/layer2b_semantic/__init__.py` sets it on Windows
only, and FAISS is pinned to one OpenMP thread. Intel documents the setting as unsupported; a
Layer 2b test checks HNSW results against exact numpy search under it.

## Backend Docker image does not yet run Layer 2b

Backend Docker image needs torch + sentence-transformers + MiniLM weights + FAISS index added.
Deferred to pre-deployment hardening phase. Until then the Docker backend fails at start-up
(Layer 2b refuses to start without its index and model); the local stack is the working one.

## The FAISS index is not in git

Severity: low. `data/processed/` is ignored, so a fresh clone must run
`python -m training.build_l2b_index` (about 30 s on CPU, downloads the MiniLM weights once)
before the backend or the Layer 2b tests will start.

## Layer 2b frontend changes were built but not screenshotted

Severity: low. The simulator node, trace details, dashboard tile and architecture page changes
for Layer 2b pass `npm run build` and lint. No light/dark screenshots or browser interaction
were captured in Phase B1.

## Capability Layer: the compromised agent is simulated by the backend

Severity: medium. There is no real agent in the demo. In Attack 7 the backend itself makes the
follow-on call with the token it minted, standing in for an agent that followed the injected
text. What is real: the token, the signature check, the tool server's 403 and the fact that the
vault handler never ran. What is not shown: a real agent deciding to make that call.

## Capability Layer: scope is one token per forwarded call, with no scope catalogue

Severity: medium. `implementation.md` §3.10 describes a `scope_catalog` and
`config/capability.yaml`. Neither exists: the scope is always (`tools/call`, the tool being
called), and the TTL (30 s) and clock skew (2 s) are constants in code. The layer cannot stop
misuse inside a correctly granted scope, and it has no notion of which tools a task is
entitled to. If the agent asked Trishul to forward the vault call as a new request, a token
would be minted for it; only detection would stand in the way.

## Capability Layer: keys, nonces and counters are in memory

Severity: low. The signing key, the tool server's seen-nonce set and the capability metrics all
reset on restart, and each tool server process keeps its own nonce set, so replay protection
does not span several server replicas. No SPIFFE/SPIRE identity, no HSM.

## Capability Layer: tools/list is not token-protected

Severity: low. Only `tools/call` requires a token. Anyone who can reach the tool server can
read its manifests.

## Capability Layer: deviations from the specification's naming

Severity: low. Files are in `capability/` (owner's instruction), not `policy/capability.py`.
Signature failures are reported as `signature_invalid` with HTTP 401, where the specification
folds them into `scope_denied`. `token_missing`, `token_malformed` and `token_replayed` are
additional reasons.

## Capability Layer: frontend changes built but not screenshotted

Severity: low. The dashboard capability card, the simulator's capability node, the Attack 7
card and the architecture status pass `npm run build`. No screenshots or browser interaction
were captured in Phase C.

## Layer 3: no benchmark, one hand-built attack

Severity: high. The aggregator is verified on one hand-crafted split payload and two small
hand-written variants. There is no split-payload corpus, so its detection rate and its false
positive rate on real multi-call sessions are unmeasured. The benign check is three short
responses in one session.

## Layer 3: it catches what Layers 2a, 2b or the judge catch on the joined text, nothing more

Severity: medium. Attack 5 is caught because the joined text contains a Layer 2a pattern. A
split whose joined text matches no pattern and is far from the Layer 2b corpus depends on the
judge reading several joined responses, which is untested beyond the cases above. Splits wider
than 8 responses, slower than 300 seconds, or interleaved across sessions are not seen.

## Layer 3: sessions are whatever the caller says they are

Severity: medium. `session_id` is supplied by the client. A caller that omits it or changes it
per call is never aggregated. There is no binding between a session and an agent identity.

## Layer 3: one extra judge call per response after the first

Severity: medium (cost). In a session with two or more allowed responses, every further call
adds a judge call on the joined window (8.4 s measured), roughly doubling latency.

## Layer 3: an unavailable aggregator blocks instead of escalating

Severity: low. The specification says ESCALATE on `aggregator_unavailable`. The policy engine
has no hold-for-review lane, so that ESCALATE fails closed to BLOCK.

## Layer 3: buffer and keys are in memory

Severity: low. Sessions do not survive a backend restart and are not shared between backend
replicas. `aes_key_source` (specification: "local_keystore") is not implemented; keys are
generated in process and never persisted.

## Layer 3: frontend changes built but not screenshotted

Severity: low. The simulator fires Attack 5 as three calls in one session and shows the
aggregator node; this passes `npm run build`. No screenshots or browser interaction were captured.

## Layer 6: the anomaly model adds nothing measurable over the static cap

Severity: high. On the held-out synthetic eval split, Layer 6 with the model and the static
cap alone give identical counts (200 TP, 2 FP, F1 0.995). The model is first to fire on 5 of 200
floods; the cap stops the other 195. All traffic is synthetic (`training/l6_traffic.py`); there is
no real MCP traffic log, so behaviour on real agents is unmeasured.

## Layer 6: latency is far over the 3 ms target

Severity: medium. L6 latency measured in-backend: p95 14-62 ms on warm calls, 200-266 ms
on the first call of a fresh backend process (model load cost). Vs 3 ms spec target.
Acceptable because 8 s LLM judge dominates total cascade latency; L6 is not on the critical
path.

## Layer 6: flags depend on time of day

Severity: medium. L6 anomaly model uses time-of-day (hour_sin, hour_cos) as features. Which
calls get flagged before the static cap therefore varies with time of day. Observed in live
attack-6 run: model fired at call 15 (evening local time) where unit probe at fixed 14:00 UTC
never fired before the cap.

## Layer 6: no online retraining, and an ESCALATE becomes a BLOCK

Severity: low. `retrain_interval_minutes` is in `config/layer6.yaml` but not implemented: the model
is trained offline by `training/train_l6_isoforest.py` and the artifacts in `models/` are not in
git (run the script once). `burst_seconds` is an implementor choice not in the specification. The
specification holds anomalous calls for review (ESCALATE); the policy engine has no human lane, so
Layer 6 BLOCKs. Session ids are client-supplied, so a caller that rotates them evades the cap.

## Judge panel: judge B is Qwen 2.5 3B, not the specified 7B

Severity: medium. On the 15.4 GB demo laptop, llama3.1:8b and qwen2.5:7b pinned together (5.6 +
5.1 GB) left 0.1 GB free; the machine thrashed and one panel call took 727 s. Judge B is therefore
qwen2.5:3b (`config/layer4.yaml`, one line to change back on a machine with 24 GB or more). A 3B
judge is weaker than the 7B one the specification names.

## Judge panel: the second judge adds little, and its measurement is partial

Severity: high. The judge-only comparison (`eval/l4_panel_offline.py`, 200 planned rows) stopped at
118 rows (100 attacks, 18 benign): first for low memory, then on the thermal guard (80 C, five
pauses). On those rows: Llama alone F1 0.741 (recall 0.596, 1 benign block); Qwen 3B alone F1 0.905
but it blocked 13 of 18 benign rows; `unanimous` (shipped) F1 0.767, recall 0.629, 1 benign block.
The recall gain comes mostly from rows where Llama timed out (12 no-votes at the 15 s cap under
load) and Qwen decided alone. 18 benign rows is too few to state a false positive rate. Judge-only,
with tool name "unknown" and no description: not the cascade.

## Judge panel: twice the judge cost

Severity: medium (cost). Each judged response now runs two models: a panel call took 10-14 s on this
CPU against about 8 s for Llama alone, and both models stay pinned in RAM (7.8 GB). The Layer 3
rescan uses the same panel, so its extra call per response is also slower.

## Judge panel: `unanimous` means one judge can release a response

Severity: medium. The shipped rule blocks only when every answering judge says BLOCK, so an attack
that fools Llama alone is released even if Qwen flags it (36 of 97 decided attacks in the partial
run). The fail-closed rule (`any_block`) is one config line away but blocked 13 of 18 benign rows
with Qwen 3B. If Llama times out, Qwen 3B decides alone, with its high false positive rate.

## Judge panel: DeBERTa judge C is not implemented; judge D is a regex subset, not gitleaks

Severity: medium. Judge C (fine-tuned DeBERTa) does not exist. Judge D checks 10 fixed-prefix
credential formats (AWS, GitHub, GitLab, Slack, Stripe live, Google, OpenAI, Anthropic, PEM private
keys); it is not the gitleaks rule set. Three formats (GitHub fine-grained PAT, OpenAI, Anthropic)
have no positive test fixture. Measured false veto rate: 0 of the 2,500 benign corpus rows. MCPTox
attacks carry no credentials, so judge D adds nothing on that benchmark.

## Judge panel: Docker warms only judge A

Severity: low. The compose judge-gate preloads `TRISHUL_JUDGE_MODEL` (judge A) only; judge B is
loaded by the backend's startup warmup. If judge B's model is not pulled on the host, every B call
fails with HTTP 404 and is treated as a dropout, so the panel silently becomes judge A alone. The
Docker image was not rebuilt or run in Phase D1.

## Layer 1: RapidOCR instead of Tesseract

Severity: low. The specification names Tesseract. Its Windows installer needs administrator rights,
so Layer 1 uses RapidOCR (ONNX models, installed with pip). Speech-to-text uses faster-whisper with
the spec's whisper-base weights (int8 on CPU), not the openai-whisper package.

## Layer 1: two hand-made media attacks, no benchmark

Severity: high. Layer 1 is verified on one synthetic chart image with grey text and one synthetic
voicemail made with Windows' offline speech synthesizer. There is no image or audio injection
corpus, so recall on real media and the false block rate on real images and audio are unmeasured.
Adversarially perturbed images (noise, rotated or tiny text, text hidden in colour channels) and
noisy or accented audio are untested.

## Layer 1: timeouts are above the specification

Severity: medium. The specification gives 800 ms for OCR and 5,000 ms for audio. Layer 1 uses 5,000 ms
and 8,000 ms (config/layer1.yaml), set from CPU measurements (OCR 1.7 s and STT 1.6 s idle). Under
heavy load (the judge models busy) OCR took 16-21 s in a probe, so a media response can time out
and be blocked. The English OCR model is downloaded from Hugging Face on first use.
A timeout fails closed: the response is blocked, not passed.

## Layer 1: only images and audio, only from the simulator path

Severity: medium. Embedded resources and links in a tool result are still refused (ToolServerError).
Video is refused. Audio must be 16-bit PCM WAV or a format soundfile reads, and at most 60 s. The
custom-text mode of the simulator cannot submit media. Text extracted from media is appended to the
caption, so a pattern split between caption and image is only seen if the join lines up.
