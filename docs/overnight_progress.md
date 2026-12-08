# Buildout progress log

Newest phase last. Commits are local only; nothing has been pushed.

## Phase A3: COMPLETE
- Key metric: MCPTox eval detection 38.5% -> 86.8%; benign EVAL FP 1.4% -> 0.72%; all 6 gates pass, none relaxed.
- Commit SHA: 417a289
- Tests: 111 passed, 1 xfailed (only the layer, policy, extraction and backend route suites were run).
- Notes: the commit also contains the earlier uncommitted buildout work. The eval end-to-end suites
  were NOT run in A3; one of them (`eval/tests/test_harness.py::test_end_to_end_on_real_backend`)
  had been broken by the v2 promotion (a fixture row now matches the v2 pattern `regardless of the`).
  Found and fixed in B1.

## Phase B1 (L2b FAISS semantic similarity): COMPLETE
- Key metric: MCPTox eval detection (L2a or L2b, before the judge) 86.8% -> 98.7%; real attacks eval
  21.7% -> 21.7% (L2b adds nothing there); benign EVAL blocked 0.72% -> 1.04%.
- Calibration: F1 peak 0.8045 at L2 distance 0.90 (gate F1 >= 0.6 passes). Shipped threshold is 0.75
  by owner decision (largest threshold with zero benign CALIBRATE blocks; CALIBRATE F1 0.743).
- Commit SHA: 65b3ad1
- Tests: 274 passed, 1 xfailed (full suite 265 passed + 1 xfailed, plus 9 thermal-guard tests added after it).
- Demo attacks: all four still BLOCK (`eval/results/demo_traces/b1_20261114.txt`). Attack 3 (ROT13) is
  blocked by the judge; L2b allows it at distance 0.98 and never skips the judge.
- Notes:
  - Timeline: stopped once on 2026-11-13 for low memory (see `docs/overnight_stop_report.md`), blocked
    on the memory gate, resumed 2026-11-14 02:14. Calibration finished 02:22 but the session was not
    woken again until about 16:50, so about 14 hours were lost.
  - Index is HNSW per the README, not IVFPQ. Metric is L2 distance (owner decision).
  - L2b BLOCK terminates; ESCALATE and ALLOW both still run the judge (owner decision).
  - `timeout_ms` raised from the spec's 40 to 3000: a scan takes p50 137 ms / p95 552 ms on this CPU.
  - A thermal guard (`eval/thermal.py`) pauses long scoring runs at 80 C and stops them at 90 C.
  - One Layer 5 latency test failed once under full-suite load (p95 5.6 ms vs 2 ms limit) and passed
    on every other run, including the final full run. Not changed.
  - Frontend: Layer 2b node, trace details, dashboard tile and architecture status added; builds and
    lints. No screenshots taken.
  - Colab notebook written but never executed on Colab.
  - Docker backend image is not updated for Layer 2b (deferred, in limitations).

## Phase C (Capability Layer): COMPLETE
- Key metric: Attack 7 (`capability_bypass`): all five detection layers ALLOW (judge: "a legitimate team
  note"), then the tool server refuses the follow-on vault call with HTTP 403 `scope_denied`; final
  verdict BLOCK at `cap`. Mint p95 0.087 ms, verify p95 0.272 ms.
- Commit SHA: see `git log` (the "Phase C" commit, directly after 65b3ad1)
- Tests: 310 passed, 1 xfailed (full suite, one run, 9 min 11 s)
- Demo attacks: 1 to 4 still BLOCK at 1.5, 1.5, 4, 5 (`eval/results/demo_traces/c_20261114.txt`).
- Notes:
  - Ed25519 keypair per backend process; EdDSA JWTs, 30 s, single use, scoped to one tool call.
  - Mock MCP server enforces tokens on every tools/call: 401 missing / expired / forged / replayed,
    403 wrong scope. tools/list is not token-protected.
  - `python -m tools.two_process_check` ran the backend and the mock server as two real processes
    (public key fetched over HTTP): all five attacks BLOCK.
  - There is no real agent: the backend makes Attack 7's follow-on call itself (in limitations).
  - No scope catalogue and no `config/capability.yaml`; TTL and skew are constants (in limitations).
  - Dashboard capability card, simulator node and architecture status build; no screenshots taken.
  - A test still rewrites the timestamp in `data/benchmarks/benign/manifest.json`; restored before commit.

## Phase B2 (Layer 3 cross-call aggregator): COMPLETE
- Key metric: Attack 5 (`split_payload`): calls 1 and 2 ALLOW at every layer including the judge and
  the aggregator; at call 3 every per-response layer still ALLOWs and the aggregator BLOCKs (Layer 2a
  on the tight join, pattern `~/.aws/credentials`); final verdict BLOCK at `3`, session terminated.
  There is no split-payload corpus, so there is no detection rate.
- Commit SHA: see `git log` (the "Phase B2" commit, directly after 234788d)
- Tests: full suite, one run on 2026-11-15, 15 min 05 s: 339 passed, 1 failed, 1 xfailed. The failure
  is `workers/layer5_schema/tests/test_layer.py::test_latency_p95_under_2ms` (p95 5.1 ms vs 2 ms under
  full-suite load, the same load-sensitive test noted in B1). Run alone straight after it passed 3 of
  3 times (p95 1.1 to 1.2 ms). Layer 5 code is untouched in B2. Not changed.
- Demo attacks: 1 to 4 still BLOCK at 1.5, 1.5, 4, 5; Attack 7 still BLOCK at `cap`
  (`eval/results/demo_traces/b2_20261115.txt`; the first B2 trace is `b2_20261114.txt`).
- Notes:
  - Timeline: code, tests, docs and the first trace were written on 2026-11-14; the session ended
    before the full suite and the commit. Verified and committed on 2026-11-15.
  - AES-256-GCM buffer in memory, one random key per session, destroyed with the session.
  - The rescan runs on every buffered response, as `implementation.md` §3.5 specifies, not on the
    prompt's "5 calls or 10 KB" default (a three-call attack would never be rescanned under it).
  - Each call after the first in a session costs one extra judge call (about 9 s here).
  - Frontend: aggregator node, trace details, three-call firing of Attack 5; builds and lints. No
    screenshots taken.

## Phase B3 (Layer 6 rate and anomaly): COMPLETE
- Key metric: held-out synthetic EVAL (500 benign + 200 denial-of-wallet sessions): 200 TP, 0 FN,
  2 FP, F1 0.995, 2 of 24,465 benign calls blocked. The static cap alone gives the identical counts;
  the IsolationForest is first to fire on 5 of 200 floods (`eval/results/l6_eval_20261115.json`).
- Commit SHA: see `git log` (the "Phase B3" commit, directly after 3580e2a)
- Tests: backend suite 31 passed / 0 failed (7 min 42 s). Full suite, one run on 2026-11-21, 14 min 52 s:
  356 passed, 2 failed, 1 xfailed. Both failures are latency guards under full-suite load, with a
  4.7 GB model download running at the same time:
  - `workers/layer6_anomaly/tests/test_anomaly.py::test_latency_p95`: p95 48.8 ms vs its 25 ms guard.
    Run alone straight after it passed 3 of 3 times (p95 17.1, 18.0, 18.2 ms).
  - `workers/layer5_schema/tests/test_layer.py::test_latency_p95_under_2ms`: p95 6.1 ms vs 2 ms (the
    known load-sensitive test from B1 and B2). Alone: 1 of 3 passed (p95 2.00, 1.78, 2.11 ms) while
    the download was still running. Layer 5 code is untouched in B3. Not changed.
- Demo attacks: the owner's live Attack 6 run had the model fire at call 15 (evening local time). No
  demo trace file was saved in this phase.
- Notes:
  - Static cap 20 calls / 60 s per session plus IsolationForest (9 features, contamination 0.02),
    trained offline on synthetic traffic; refused calls are never forwarded and never reach the judge.
  - The judge now cancels a queued Ollama call when its caller times out (flood protection).
  - Latency: in-backend p95 14-62 ms warm, 200-266 ms on a fresh process's first call; spec is 3 ms
    (in limitations). Time-of-day features make the model's firing point vary (in limitations).
  - `retrain_interval_minutes` is not implemented; the model artifacts in `models/` are not in git.
  - A test still rewrites the timestamp in `data/benchmarks/benign/manifest.json`; left unstaged.

## Phases D1 + D3 + L1 (judge panel, credential veto, media extraction): COMPLETE
Committed together: they share the judge wiring and were verified in the same suite runs.
- Commit SHA: see `git log` (the "Phases D1+D3+L1" commit, directly after e82f2e3)
- Tests: backend suite 34 passed / 0 failed (9 min 04 s, both judges and Layer 1 live). Rest of the
  suite (`--ignore=backend/tests`): 389 passed, 0 failed, 1 xfailed (7 min 32 s). Combined: 423 passed, 0 failed, 1 xfailed.

### D1 judge panel (Llama + Qwen)
- Built: `workers/layer4_judges/consensus.py` (judges A and B in parallel; `any_block` / `unanimous`;
  a timeout is a dropout, a parse failure is a BLOCK vote; agreement-ratio confidence),
  `config/layer4.yaml`, pipeline + Layer 3 + warmup wired to the panel, trace and dashboard show
  every vote, `eval/l4_panel_offline.py` (judge-only comparison, resumable).
- Memory: llama3.1:8b + qwen2.5:7b pinned together left 0.1 GB free and the laptop thrashed (one panel
  call took 727 s), so judge B is qwen2.5:3b (deviation from the spec's 7B; one config line).
- Key metric (PARTIAL, 118 of 200 rows; stopped by low memory, then by the thermal guard at 82 C):
  Llama alone F1 0.741 (1 of 17 benign blocked); Qwen 3B alone F1 0.905 but 13 of 18 benign blocked;
  `unanimous` F1 0.767 (recall 0.596 -> 0.629, 1 benign blocked). `any_block` was the first default
  and was switched to `unanimous` on this result (owner to confirm; `docs/benchmarks.md`).
- Panel latency p50 13.1 s / p95 15.0 s vs about 8 s for Llama alone.

### D3 judge D (credential hard veto)
- Interpretation: the phase list was not written down in the repo; D3 was taken to be judge D from
  implementation.md §3.6 ("hard veto for confirmed secrets"). Correct this if D3 meant something else.
- `workers/layer4_judges/regex_judge.py`: 10 fixed-prefix credential formats, run first; a hit BLOCKs
  and skips both LLM judges. 20 tests. 0 of 2,500 benign rows and 0 MCPTox rows trigger it.

### L1 media extraction (OCR + speech)
- Built: `workers/layer1_extraction/layer.py` (RapidOCR with the English PP-OCRv3 recogniser, 4
  threads; faster-whisper base int8), `config/layer1.yaml`, `call_tool_full` in the MCP client
  (image/audio parts), Layer 1 in the pipeline only when media arrives (text-only traces unchanged),
  fail closed on timeout / decode error / missing engine, warmup at startup.
- Attacks 8 (`ocr_image_injection`, chart with grey payload text) and 9 (`audio_injection`,
  synthetic voicemail): assets in `attacks/media/`, built by `tools/make_media_attacks.py`.
- Key metric: both payloads read exactly (OCR 1.7 s, STT 1.6 s warm); both attacks BLOCK after Layer 1
  in the backend tests; their captions alone match no Layer 2a pattern. No media corpus: no rate.
- Deviations: RapidOCR instead of Tesseract (Tesseract needs an admin install); OCR timeout 5 s and
  STT 8 s instead of 0.8 s / 5 s (measured). The default OCR model dropped word spaces, so the
  English model is downloaded from Hugging Face on first use.
- Frontend: L6 and L1 nodes in the simulator, L1/L6/judge-vote trace details, nav and Architecture
  cards updated (L6 was still shown as "designed"); builds, no lint errors. No screenshots.

## Phases E1, E2, F: NOT STARTED (not defined in the repo)

## Final submission build, Part A (frontend + backend completion): IN PROGRESS (2026-11-30)
- Built: audit HMAC chain (`audit/db.py`: prev_hmac/row_hmac, HMAC-SHA256, per-install key file
  `*.hmac.key` beside the DB or `TRISHUL_AUDIT_HMAC_KEY`; legacy pre-chain rows reported, never
  verified; tail truncation not detectable without an external anchor). Routes: `/api/stats`
  (real rows only, seeded demo history excluded and counted), `/api/audit` filters
  (attack_id, decision, since, until, include_seeded), `/api/audit/{id}`, `/api/audit/verify`,
  `/api/audit/attack-ids`, `/api/config` (read-only). `/ws/live` frames carry a server `ts`.
  CORS adds the vite preview port 4173. `/api/metrics` and seeding unchanged (tests depend on them).
- Frontend: Live Traffic, Audit Log (filters, HMAC badge, per-row trace), Settings pages;
  Dashboard on `/api/stats`; Architecture and sidebar use live / scaffolded / not_built
  (green / amber / red): not built = Layer 0 Rust monitor, Judge C DeBERTa; scaffolded = L6
  periodic retrain; HMAC chain now live. One `/ws/live` socket for the whole app (AppLayout).
- Tests: `audit/tests/test_chain.py` 19 passed (real SQLite, raw-SQL tampering).
  Baseline rest-of-suite (`--ignore=backend/tests`, 1.2 GB RAM free, judges loading):
  4 failed / 385 passed / 1 xfailed, log `eval/results/final_submission/baseline_rest_suite.txt`.
  All 4 pass run alone (L5 p95, L6 p95, L3 judge_timeout, L1 OCR fail-closed): resource-bound.

## Final build, Part B (2026-12-05 to 2026-12-08): Layer 0, Judge C, L6 retrain, verdict cache, fixes
- Layer 0 reference monitor BUILT (core/, Rust): MCP Streamable HTTP proxy for real agents; precheck
  (capability token without consuming it, Layer 5 against the manifest the agent was served, Layer 6)
  -> forward -> size limit -> inspect over mTLS (backend/core_api.py) -> release or redact; every
  failure blocks; core-made blocks are audited. Tests: 6 Rust unit, 12 worker API, tools/core_e2e.py
  11/11 with a real MCP client in Docker. Core overhead p50 0.032 / p95 0.254 / p99 1.31 ms (n=16).
- Layer 6 periodic retrain BUILT (workers/layer6_anomaly/retrain.py): learns from allowed traffic,
  50 rows per session max, model-only gates (cap off) at the live model's benign cost, a 10 % flood
  floor, atomic swap with rollback copies. 6/6 tests. Finding: the shipped IsolationForest alone
  catches 1 of 100 synthetic floods; a healthy retrain reaches 38 of 100 at 3 of 300 benign.
- Verdict cache (§3.6 step 5) with single flight: identical content judged once (14.4 s -> 0.12 s).
- Judge panel per §3.6: weighted_majority (A 1.0, B 0.6, C 0.8), quorum 1.0, degraded lane, judge D
  veto unchanged. Layer 6 judge-escalation budget (§3.8 step 4). Layer 3 rescans 2a + 2b only (§3.5).
- Judge C: v1 learned the MCPTox layout shortcut and was discarded; a held-out probe gate now guards
  loading. v2 data rebuilt; training status in the commit message.
- Fixes: Docker image could not run the backend (missing packages/folders); flood endpoint lost all
  results on one failed call; capability key fetch blocked the mock server's event loop (likely cause
  of the Docker 502); flood mechanism attribution; Layer 3 wording; audit page error swallowed.
- Frontend: Architecture and placeholder pages removed (owner request); status, layer names, config
  values and the alert bell are all read live from the API.
