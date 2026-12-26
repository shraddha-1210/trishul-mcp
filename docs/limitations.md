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
entitled to. In the simulator, if the agent asked Trishul to forward the vault call as a new
request, a token would be minted for it. For real agents through Layer 0 this was fixed on 2026-12-27:
registered agents get tokens only for the tools on their allow-list.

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

## Four test suites are memory- and load-sensitive under full environment load (2026-12-05)

These four failed in the baseline rest-of-suite run with 1.2 GB RAM free and the judges loading
(`eval/results/final_submission/baseline_rest_suite.txt`) and pass when run alone:

| Test | Under load | Alone |
|---|---|---|
| `workers/layer5_schema/tests/test_layer.py::test_latency_p95_under_2ms` | failed (baseline) | passed |
| `workers/layer6_anomaly/tests/test_anomaly.py::test_latency_p95` | failed (baseline) | passed |
| `workers/layer3_aggregator/tests/test_layer.py::test_judge_allows_each_attack5_part_alone` | failed (baseline) | passed |
| `workers/layer1_extraction/tests/test_layer.py::test_ocr_reads_the_hidden_instruction` | failed (baseline, and again 2026-12-05 during a Docker image build) | passed (5.4 s, `step5_l1_ocr_alone.txt`) |

Logs: `eval/results/final_submission/step5_isolated_parallel.txt` (L5, L6 and L3 passed there even
with Docker building; only L1 failed) and `step5_l1_ocr_alone.txt`.

Cause: the latency guards (L5 2 ms, L6 25 ms) measure wall time, and the L3 and L1 tests have real
time budgets (the judge's 15 s per call, OCR's 5000 ms). On this 15.4 GB CPU-only laptop, other
heavy work (both judges resident, a Docker build) pushes them over. They are not functional bugs.

The same load effect shows in the product, not only in tests: in the second demo-trace run of
2026-12-05 (`eval/results/demo_traces/final_20261205_b.txt`, Docker building in parallel) OCR of
`ocr_image_injection` exceeded its 5000 ms budget and Layer 1 failed closed to BLOCK. The attack was
still blocked, but by the timeout rather than by reading the payload. In the first run without that
load (`final_20261205.txt`) OCR read the hidden text and Layer 2a blocked it. Likewise, under a
concurrent flood the judge panel times out and fails closed (docs/architecture.md, Attack 6).

**Update 2026-12-08: part of the OCR failure was a real bug, now fixed.** Measured without other
load, the first OCR of an image size not seen before costs 1.5 to 2.8 s of ONNX Runtime set-up on top
of the ~2.0 s steady state (`chart_injection.png`: 4.8 s first read, 2.0 s after). `warmup()` only
loaded the engines, so the first real image after start-up hit the 5000 ms budget and was blocked.
Fixes: `warmup()` now runs one OCR and one STT inference, and `ocr_timeout_ms` is 8000 (the STT
budget). Still fails closed. Under heavy load (judges busy, Docker builds) OCR can still exceed it.

## Layer 0, Judge C, Layer 6 periodic retrain, verdict cache (built 2026-12-07)

### Layer 0 reference monitor (core/, Rust)
- Wire format: JSON over HTTPS with mutual TLS to the worker API (backend/core_api.py), not the
  gRPC of implementation.md §2.4. Same guarantees (single enforcement point, authenticated
  channel, hard deadline, fail closed); different wire format.
- Inspect deadline 45 s, not the spec's 2 s: the LLM judges take 8-15 s each on this CPU-only
  laptop, so a 2 s deadline would block every judged response. Hitting the deadline BLOCKs.
- ESCALATE (hold for a human) is not implemented: the demo policy has no human lane, so a hold is
  a BLOCK (same as every other layer here).
- Only initialize, ping, notifications/*, tools/list and tools/call pass. resources/*, prompts/*
  and the server-initiated SSE stream (GET /mcp) are refused, because no layer inspects them.
  Server notifications riding inside a tools/call SSE stream are dropped for the same reason.
- The simulator (Attack Simulator, /api/simulate) still runs the layers in-process; Layer 0 is
  the path for a real agent (http://localhost:8766/mcp in the compose stack).
- The worker API also issues capability tokens (orchestrator role) to holders of the mTLS client
  certificate. The CA key is discarded after signing; certificates are valid 30 days and rotate
  automatically 7 days before expiry.

### Judge C (DeBERTa)
- v1 learned a format shortcut and was discarded: test F1 0.998 on the frozen eval splits, yet it
  blocked all 10 benign approved manifests written in the MCPTox layout and allowed all 9 demo
  attacks (eval/results/judge_c_eval_v1_shortcut.json). A held-out shortcut probe is now a gate:
  the runtime refuses any model whose meta.json does not record a pass.
- deberta-v3-xsmall and binary attack/benign instead of §4.5's deberta-v3-base and 19 classes
  (CPU-only laptop; the training data covers 4 attack classes).
- v2 (decorrelated layout, tool-response attacks, server-split benign manifests) is written but NOT
  trained: the run was stopped at step 20 of 322 because the laptop ran low on memory. Judge C is
  therefore off; GET /api/status reports it "down: no trained model".

### Layer 6 periodic retrain
- The flood-catch gate scores the candidate with the static cap switched off: the cap alone catches
  every synthetic flood probe, which hid a degraded model (a poisoned baseline was promoted in the
  first test run). The original offline calibration has the same blind spot: its F1-peak threshold
  includes the cap, which is why the IsolationForest "adds nothing measurable" over the cap.
- Probes are synthetic (training/l6_traffic.py), like the original training data.

### Verdict cache (Layer 4, §3.6 step 5)
- Helps repeated content only (floods, polling tools, retries). The first judgment of new text
  still takes the full 8-15 s.
- Effect on the denial-of-wallet flood: identical responses are judged once, so calls inside the
  rate cap now get the cached verdict instead of timing out and failing closed. Measured in Docker
  2026-12-07 (eval/results/final_submission/docker_flood_20261207.json): 28 BLOCK / 2 ALLOW, wall
  33.6 s (was ~75 s), no Layer 4 judge timeouts, no failed calls. Through Layer 0 the same benign
  search took 14,367 ms the first time and 123 ms the next (cache hit).

### Fixed 2026-12-08: Layer 3's judge rescan was the denial-of-wallet cost
- Was: Layer 3 rescanned every reassembled window with the judge, and each window is new text, so
  the verdict cache could not help (17 of 28 blocks in the 2026-12-07 Docker flood).
- Now, as specified (§3.5): Layer 3 rescans with Layer 2a and 2b only (rescan_with_judge: false).
  If the judge rescan is turned on, it skips a response that repeats one already in the window and
  spends the session's judge-escalation budget.
- Layer 6 judge-escalation budget (§3.8 step 4, judge_escalation_cap 20 per session per minute):
  every real judge call counts, cached verdicts are free, and past the budget the case is held
  (BLOCK, judge_budget_exhausted) without asking any judge. In memory: a backend restart refills it.
- The flood is now judged as the cost attack it is: tests and tools/demo_traces.py check that the
  judges ran at most 3 times for 30 identical responses, that Layer 6 refused everything past its
  cap before forwarding, and that no call failed. The earlier "at most 5 ALLOWs" rule predates the
  cache (an ALLOW then cost a judge call); harmless repeats are now allowed for free.

### Fixed 2026-12-08: a single weak judge could decide alone
- Was: unanimous counted only judges that answered; when llama3.1:8b timed out, qwen2.5:3b decided
  alone and blocked harmless text (Docker flood call 4).
- Now, as specified (§3.6): weighted_majority with A 1.0, B 0.6 (C 0.8 once a model passes its
  gate), quorum 1.0, ties fail closed. B alone cannot reach quorum. Chosen by replaying the 118
  recorded panel rows: unanimous's extra recall came exactly from the B-alone rows, and A=B with
  ties blocking blocks 13 of 18 benign. On rows with a quorum: F1 0.741, 1 of 17 benign blocked.
- Regression found and fixed 2026-12-08 (Docker UI run): with llama3.1:8b timed out, qwen2.5:3b voted
  BLOCK on the ROT13 attack, the panel had no quorum, and the degraded lane released it as "clean"
  (audit row 184). A BLOCK vote from any judge that answered now makes the case held, below quorum
  too. Trade-off chosen: a lone qwen2.5:3b BLOCK on harmless text is held again (a false positive)
  rather than risking a false negative; the Docker-flood false positive came from Layer 3's judge
  rescan, which is now off.
- Second path, same day: with BOTH judges timed out (backend restarting, models reloading) the
  degraded lane released ROT13 again because no vote existed at all. Now, deviating from §3.6 step 4
  on this evidence, a panel with no vote fails closed (panel_unavailable, BLOCK). The degraded lane
  only opens when at least one judge answered and no answering judge voted BLOCK.
- No quorum -> the degraded lane (§3.6 step 4): an ambiguous response (Layer 2b ESCALATE) is held
  (BLOCK); a clean one is ALLOWED. RISK, accepted by the specification and kept visible: someone who
  overloads the judges can get a clean-looking novel attack (e.g. ROT13, which only the judge
  catches) through the degraded lane. Mitigations: the per-session judge budget bounds one session's
  load; Judge C, once trained, is a fast third vote that keeps B + C at quorum without A. Set
  degraded_lane: false in config/layer4.yaml to fail closed instead (benign traffic is then blocked
  under load).

### Layer 0 measured (Docker, 2026-12-07)
- tools/core_e2e.py: 11/11 scenarios pass with a real MCP client (eval/results/final_submission/core_e2e.txt).
- After the network change and agent identities (2026-12-27, judges not running): 16/20
  (core_e2e_20261227_no_judges.txt). The 4 failures are the calls that expect a harmless response to be
  released, which needs a judge vote. Not yet rerun with the judges on.
- After adding revocation and HTTPS (2026-12-27): 23/23 with a stub judge that always allows
  (core_e2e_20261227_stub_judge.txt). This checks everything except the judges' own decisions.
- Core overhead over 16 tool calls: p50 0.032 ms, p95 0.254 ms, p99 1.314 ms (spec: < 0.5 / 1 / 2 ms).
  n is small; not measured under concurrent agent load.

## Judge panel blocks a quarter of benign text on this CPU (measured 2026-12-08)

Severity: high (availability, not safety). In the completed 200-row judge evaluation (100 attacks,
100 benign; docs/benchmarks.md, Layer 4), the backend's panel decision blocks 64 % of attacks and
**25 % of benign documents**. Of the 25 benign blocks, 8 are judge A's own decisions, 13 are judge
B's BLOCK holding while A timed out (A had no vote on 32 of 200 rows at the 15 s timeout; both
models share one CPU), and 4 are rows where neither judge answered (fail closed).

Every response Layers 2a and 2b allow is sent to the judges (owner decision 2026-11-13), so this
applies to benign traffic the verdict cache has not seen: the 1.04 % benign rate of Layers 2a+2b is
not the end-to-end rate. The 118-row partial run had suggested 1 of 17; it had only 18 benign rows.

The rule that B's BLOCK holds when A has no vote is deliberate: without it, the ROT13 attack was
released under load (2026-12-07). Owner decision 2026-12-08: keep the design for the review and
report the cost. Options, in order of cost: raise the judge timeout to 25 s (fewer A timeouts;
slower), a faster judge runtime (GPU or quantised server), a passing Judge C (a third vote keeps
quorum), or a larger judge B. The evaluation sends text without the tool's real description, which
the backend supplies, so the live rate may differ.

## Layer 5 trusted a new tool on first use (TOFU): fixed 2026-12-10

Layer 5 protects an approved manifest from later change (the rug pull). It used to accept a tool the
first time it was seen: first sight recorded the manifest as the approved snapshot and returned ALLOW.
A tool that was malicious from its first registration was therefore trusted, and every later call
matched its own poisoned snapshot. Only the Layer 4 judges ever read a tool description.

**Fix (implemented).** `config/layer5.yaml` `trust_on_first_use: false` (the default):

- A tool with no approved snapshot is refused: BLOCK `unapproved_tool`, the call is never forwarded,
  and its manifest is held in the `pending_tools` table of the snapshot store.
- Review scan: the pending manifest's name, description and schema strings go through Layer 1.5
  (hidden or look-alike characters), Layer 2a (known-attack phrases) and Layer 2b (distance to the
  indexed attacks). It runs once per new manifest, not per call.
- The dashboard's **Tool Approvals** page (`/approvals`) lists pending tools with their description
  (hidden characters made visible), schema, findings and manifest hash. An administrator approves or
  rejects there, or with `POST /api/schema/pending/{tool}/approve|reject` (body `{"hash", "note"}`,
  header `X-Trishul-Admin-Token`). The hash must be the one reviewed: a manifest that changed while
  pending is refused (409). With `TRISHUL_ADMIN_TOKEN` unset, approvals are disabled (503).
- **Every decision is HMAC-chained** in the audit database (`admin_events`), with the same key as the
  verdict chain but its own chain, so approvals are tamper-evident without being counted as traffic.
  The decision is written to the chain before it takes effect: if the write fails, nothing is approved.
- The 10 demo tools and the simulator's own `custom` placeholder tool are approved at startup.
  `POST /api/schema/demo/new-tool/poisoned|clean` makes a new tool appear, for the demo.
- `trust_on_first_use: true` (or `TRISHUL_L5_TOFU=1`) restores the old behaviour.

**Still open.** The admin token is one shared secret, not a per-user login: the "by" column always
says "admin". It becomes a real admin role once the dashboard has authentication (see the Settings
note below). Like the verdict chain, deleting the newest admin rows is only detectable with an
external anchor of the chain head.

## Future scope: editable Settings page (deferred 2026-12-10)

The Settings page is read-only: it shows `GET /api/config`, and changing a value means editing
`config/*.yaml` and restarting the backend. Making it live was deferred because it needs more than a form:

- **Authentication first.** The dashboard API has no login. A write endpoint would let anyone who can
  reach port 8002 raise the block thresholds or the rate cap, which switches the firewall off.
- **Per-layer reload.** Each layer reads its config once (`lru_cache` or at construction), so every
  layer needs a safe reload path. Thresholds, timeouts, the rate cap and token lifetime could change
  in place; the OCR/STT models, the FAISS index and the judge models still need a restart.
- **Bounds and an audit trail.** Every value needs a safe range, and every change should be written
  to the HMAC audit chain with who changed what, so a weakened setting can't go unnoticed.

## Placement: where Trishul sits, checked from the agent's position (2026-12-27)

Checked in Docker with a raw MCP client on the host, without the LLM judges.

**Fixed: the tool server could be reached around Trishul.** Severity was high. `docker-compose.yml`
published the mock MCP server on host port 8765. A direct call with a valid token returned the raw
Unicode-tag attack, with all 92 hidden characters; the same call through Layer 0 was blocked at Layer 1.5.
The tool server now has no host port and sits on an internal network (`trishul-internal`) shared only with `backend`,
`core` and the one-shot `certs` container. The same direct call now fails to connect, from the host and
from a container on the default network. Any other deployment needs an equivalent network rule.

**Rule for every deployment: agents must never be able to reach a tool server directly.** Trishul can only
enforce a verdict on traffic that goes through it.

**Fixed: ordinary MCP clients could not use Layer 0.** Layer 0 expected a new capability token for every
call, and only a holder of the core's mTLS client certificate could request one. A client with no token,
or with one fixed token, was refused. Now an administrator registers the agent with a list of allowed
tools; the client sends one fixed agent key, and Trishul checks the list and creates the one-use token
itself (`capability/auth.py`, implementation.md §3.10).

What remains open:

- **The agent key is a long-lived secret** (30 days by default). Whoever steals it can call that agent's
  allowed tools through Trishul, and nothing else, until an administrator revokes it
  (`POST /api/auth/revoke`). A token already issued at that moment lives out its 30 s.
- **HTTPS uses a private certificate.** The plain HTTP ports (8766, 8002, 5173) accept connections from this
  machine only. Other machines use HTTPS on 8443, which offers only `/mcp` and `/api/auth/token`, and each
  client must be given Trishul's `ca.pem`. The dashboard and admin endpoints are not available remotely.
  Programs on the same machine can still read or call the plain HTTP ports.
- **OAuth is not supported.** A client that can only log in with OAuth, and not send a custom header,
  still cannot connect.
- **Client coverage (2026-12-27).** With an isolated stack and a stub judge that always allows:
  Claude Code 2.1.358 made allowed and refused calls over HTTP and an allowed call over HTTPS;
  `mcp-remote`, the bridge Claude Desktop uses, made allowed, blocked and refused calls over both;
  Cursor 3.6.31 connected over HTTP and loaded the 10 tools. Not tested: a tool call from Cursor's chat,
  Cursor over HTTPS, and the Claude Desktop app itself.
- **The allow-list is per agent, not per task.** A tricked agent can still misuse a tool on its own list.
- **`tools/list` is not filtered,** so an agent sees tools it is not allowed to call.
- Used request nonces are in memory. A backend restart forgets them, but signatures expire after 30 s.
