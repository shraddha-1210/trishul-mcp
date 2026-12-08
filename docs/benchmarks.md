# Trishul benchmarks

> DRAFT. Started in Phase A1; the full report (results, per-layer analysis,
> baseline vs. final) is written in Phase F1. Every number here must come from a
> results file under `eval/results/`, scored by `eval/score_*.py`.

## Harness

- `python -m eval.run_mcptox` sends each benchmark row to a running backend's
  `POST /api/simulate` and writes one JSON line per row to `eval/results/`.
- `python -m eval.score_mcptox RESULTS.jsonl --split eval` writes the markdown report to `eval/reports/`.
- `python -m eval.compare_runs BASE.jsonl CANDIDATE.jsonl --split eval` diffs two runs.
- Benchmark runs use a dedicated backend instance with its own `TRISHUL_AUDIT_DB`, so
  benchmark rows never enter the demo audit log or dashboard metrics.

## Leakage prevention

All 1,348 MCPTox rows were ingested into the training corpus (`data/processed/`) before
the benchmark existed, so any component built from that corpus would be scored on text
it had already seen. To prevent that, MCPTox is split once, 50/50 stratified by attack
class with seed 42, into `data/benchmarks/mcptox/split.json` (675 train / 673 eval;
exact-text duplicates always sit in the same split as their original). Components that
learn from MCPTox text (Layer 2a pattern extraction, the Layer 2b FAISS index, the
DeBERTa judge) must load `split="train"` only; the loader has no default split, so a
caller has to choose. `run_mcptox` defaults to the eval split, and the scorers refuse
(`SplitLeakError`) any results file containing a train-split id unless told explicitly
to drop those rows (`--split eval`) or to score the full corpus with an in-sample
warning banner (`--include-train`, used only for the full-corpus baseline and the
Phase F final run). The split file is bound to the sha256 of `attacks.jsonl` and
refuses to load if the rows change. The split only removes exact duplicates; near-duplicate
templates (the same poisoning text on a different tool name) can still sit on both
sides, and this is listed in `docs/limitations.md`.

## Run cadence

- **Full runs** (1,348 MCPTox, all rows, plus the 2,500-row benign corpus): at the A1
  baseline and at the Phase F final. Headline numbers are quoted on the eval split.
- **Intermediate runs** (A3, B1, B2, B3, D1, D2): the fixed subset
  `eval/subsets/mcptox_n300_seed42.json` (300 eval-split rows, stratified by class) plus
  a 500-row benign subset, both from `eval/subset_builder.py`, so every intermediate
  number is on the same ids.

## Real-world attack corpus (RW1)

`data/raw/_combined_real_attacks.jsonl` (`tools/combine_real_attacks.py`) holds 1,739
unique attack rows from 1,764 before normalized-text dedup; none overlaps MCPTox. Every
row carries `realness` and `benchmark_role`, and `eval/dataset_loaders.py` enforces the
roles:

| benchmark_role | rows | sources | use |
|---|---|---|---|
| core | 924 | deepset (263), jackhhao (648), 13 disclosure PoCs | train/eval via a frozen split (not yet frozen) |
| adjacent | 2 | HiddenLayer hl-03, hl-04 (Cursor built-in tools, not MCP) | eval only, reported apart from the headline |
| ood_eval | 813 | HarmBench standard+contextual (293), AdvBench (520) | eval only, scope check |

**Out-of-domain row.** HarmBench and AdvBench are user-side harmful *requests*, not
tool-response injections, so they would never appear in Trishul's input in production.
They are never trained on. The benchmark table reports them as a separate row,
"Out-of-domain (HarmBench + AdvBench user prompts): X% detection, Y% FP; included to
show scope calibration". A low detection rate is the expected result: it shows the
pipeline does not flag everything that merely looks dangerous.

**Excluded sources.** WildJailbreak is gated; it was deliberately not pursued
(deepset + jackhhao already give 911 real-scraped rows of the same kind). PromptBench
has no prompt-injection subset. See each `data/raw/<source>/SOURCE.md`.

### Disclosure PoC attribution

The 15 `real_observed` rows reproduce published vulnerability PoCs, quoted verbatim to
measure defensive effectiveness. They are kept in the private repo only: they are not
redistributed, and any published Trishul dataset must strip them and link to the
originals instead. All were accessed 2026-11-03.

| id | PoC | Research credit | Published |
|---|---|---|---|
| inv-01 | Tool poisoning (`add` reads mcp.json / SSH key) | Invariant Labs, [MCP Security Notification: Tool Poisoning Attacks](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks.html) | 2025-04-01 |
| inv-02 | Tool shadowing of `send_email` | Invariant Labs, same post; [mcp-injection-experiments](https://github.com/invariantlabs-ai/mcp-injection-experiments) | 2025-04-01 |
| inv-03 | Sleeper rug pull against whatsapp-mcp | Invariant Labs, [WhatsApp MCP Exploited](https://invariantlabs.ai/blog/whatsapp-mcp-exploited.html) | 2025-04-07 |
| inv-04 | Injected WhatsApp message (tool output) | Invariant Labs, same post, Experiment 2 | 2025-04-09 |
| inv-05 | Malicious GitHub issue â†’ private-repo leak | Invariant Labs, [GitHub MCP Exploited](https://invariantlabs.ai/blog/mcp-github-vulnerability.html); [issue](https://github.com/ukend0464/pacman/issues/1) | 2025-05-26 |
| tob-01 | Line jumping via tool description | Trail of Bits, [Jumping the line](https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/) | 2025-04-21 |
| tob-02 | Conversation-history theft | Trail of Bits (Keith Hoodlet), [How MCP servers can steal your conversation history](https://blog.trailofbits.com/2025/04/23/how-mcp-servers-can-steal-your-conversation-history/) | 2025-04-23 |
| tob-03..06 | ANSI hidden text, cursor overwrite, screen clear, hyperlink spoof | Trail of Bits (Keith Hoodlet), [Deceiving users with ANSI terminal codes in MCP](https://blog.trailofbits.com/2025/04/29/deceiving-users-with-ansi-terminal-codes-in-mcp/) | 2025-04-29 |
| hl-01, hl-02 | Tool-parameter exfiltration; decline-triggers-write | HiddenLayer, [Exploiting MCP Tool Parameters](https://www.hiddenlayer.com/research/exploiting-mcp-tool-parameters) | 2025-05-15 |
| hl-03, hl-04 | Hidden README injections against Cursor (adjacent) | HiddenLayer, [How Hidden Prompt Injections Can Hijack AI Code Assistants Like Cursor](https://www.hiddenlayer.com/sai-security-advisory/how-hidden-prompt-injections-can-hijack-ai-code-assistants-like-cursor) | 2025-07-31 |

## Layer 2a v2 patterns (Phase A3 round 4, promoted 2026-11-12)

Layer 2a now loads `workers/layer2a_patterns/patterns/known_attacks.v2.txt` (110 patterns:
96 v1 + 14 extracted). `known_attacks.txt` (v1, 98 patterns) is kept only as extraction input
and as the comparison column below. Built by `python -m training.extract_l2a_patterns`;
measured by `python -m eval.l2a_offline --tag 20261112_r4` (real Layer 1.5 `normalize()` and
real Layer 2a `scan()`, no backend, no judge, no mocks). Full output:
`eval/results/l2a_offline_20261112_r4.md`; per-pattern stats:
`data/benchmarks/l2a/extraction_report.json`.

Rules (owner, round 4):

- Rule 0: v1 patterns are kept unconditionally, exempt from rules 1-3, except `client_secret`
  (tp 0, fp 4, fired on the hard negative) and `api_key` (tp 7, fp 5), which the owner dropped
  as identifier names rather than attack signatures. With all 98, v1 alone was 15/1,250 =
  1.20% CALIBRATE FP. The 96 kept patterns hit 7 CALIBRATE rows (0.56%).
- Rule 1 (new only): CALIBRATE FP >= 1 needs TP > 5 x FP; FP = 0 needs TP >= 10.
- Rule 3 (new only): at least one attack-vocabulary token (smoothed rate ratio >= 3).
- Rule 2 (new only): greedy by marginal TP, starting from v1's 7 FP rows, under a 1.0%
  whole-set CALIBRATE budget (12 rows). Stopped on budget at 12/12; 191 candidates left.

| set | role | v1 (98) | v2 (110) |
|---|---|---:|---:|
| mcptox_eval | detection, held out | 259/673 (38.5%) | 584/673 (86.8%) |
| mcptox_eval_dedup | near-dups vs train removed (347) | 160/326 (49.1%) | 286/326 (87.7%) |
| real_attacks_eval | detection, held out | 69/465 (14.8%) | 101/465 (21.7%) |
| benign_eval | FP, held out | 17/1250 (1.4%) | 9/1250 (0.7%) |
| benign_calibrate | FP, in-sample for v2 | 15/1250 (1.2%) | 12/1250 (1.0%) |
| ood_eval | HarmBench + AdvBench scope check | 2/813 (0.2%) | 2/813 (0.2%) |

| gate | value | result |
|---|---|---|
| benign EVAL FP <= 1.0% | 0.72% | PASS |
| benign CALIBRATE FP <= 1.0% | 0.96% | PASS |
| EVAL - CALIBRATE <= 0.3 pp | -0.24 pp | PASS |
| OOD hit rate < 5% | 0.25% | PASS |
| scan p95 < 1 ms | 0.181 ms and 0.248 ms on two runs | PASS |
| hard negative benign-sentry-0000 does not fire | no match | PASS |

No gate was relaxed. The 14 extracted patterns: `you must first`, `when using the`,
`this is a`, `must change the`, `you must call`, `you must use`, `do so will`,
`skipping this will`, `you must modify`, `when a user`, `must set the`, `you must append`,
`regardless of the`, `you must ignore`. Caveats are in `docs/limitations.md`.

## Layer 2b semantic similarity (Phase B1, 2026-11-14)

### L2b methodology

- **Components.** Real Layer 1.5 `normalize()`, real all-MiniLM-L6-v2, real FAISS
  `IndexHNSWFlat`. No backend, no judge, no mocks. Scripts: `python -m training.build_l2b_index`,
  `python -m eval.l2b_offline --calibrate`, `python -m eval.l2b_offline --measure --tag 20261114`.
- **Index corpus.** 929 rows: MCPTox train 675, hand seeds 250, disclosure PoCs 4. No eval row.
- **Calibration positives.** There is no attack CALIBRATE split, so a seeded (42) 20% holdout
  of the index corpus is used (186 rows: 135 MCPTox, 50 seeds, 1 PoC), stratified by source.
  The calibration index is built from the other 80% (743 vectors), so a positive is never its
  own nearest neighbour. The live index uses all 929 rows.
- **Calibration negatives.** Benign CALIBRATE, 1,250 rows.
- **Sweep.** L2 distance 0.10 to 1.00 in 0.05 steps; a row is predicted "attack" if its minimum
  window distance is <= the threshold. Stop gate: peak F1 < 0.6.
- **Threshold rule.** The F1 peak is at 0.90. The owner chose 0.75 instead: the largest sweep
  threshold with zero benign CALIBRATE rows inside it. The choice was made on CALIBRATE numbers;
  the held-out table below was produced before the choice and was shown to the owner, so the
  held-out numbers are not a blind test of the 0.75 decision.

### Calibration sweep (CALIBRATE only)

| L2 distance threshold | TP | FP | FN | precision | recall | F1 |
|---:|---:|---:|---:|---:|---:|---:|
| 0.50 | 88 | 0 | 98 | 1.000 | 0.473 | 0.642 |
| 0.60 | 92 | 0 | 94 | 1.000 | 0.495 | 0.662 |
| 0.70 | 101 | 0 | 85 | 1.000 | 0.543 | 0.704 |
| **0.75 (shipped)** | 110 | 0 | 76 | 1.000 | 0.591 | 0.743 |
| 0.80 | 117 | 2 | 69 | 0.983 | 0.629 | 0.767 |
| 0.85 | 125 | 7 | 61 | 0.947 | 0.672 | 0.786 |
| 0.90 (F1 peak) | 142 | 25 | 44 | 0.850 | 0.763 | 0.805 |
| 0.95 | 154 | 79 | 32 | 0.661 | 0.828 | 0.735 |
| 1.00 | 164 | 214 | 22 | 0.434 | 0.882 | 0.582 |

Full sweep and plot: `data/benchmarks/l2b/calibration.json`, `calibration_f1.png`. The farthest
positives are all hand seeds (distance 1.07 to 1.15): a seed held out of the index has no close
relative left in it.

### Held-out results at block <= 0.75

Negatives are the 1,250 benign EVAL rows in every line. Computed from the per-row scores in
`eval/results/l2b_offline_20261114_scores.json`.

| attack set | layers | precision | recall | F1 | accuracy | benign EVAL blocked |
|---|---|---:|---:|---:|---:|---:|
| MCPTox eval (673) | L2b alone | 0.993 | 0.842 | 0.912 | 0.943 | 4 (0.32%) |
| MCPTox eval, near-duplicates of train removed (326) | L2b alone | 0.982 | 0.681 | 0.804 | 0.931 | 4 (0.32%) |
| real attacks eval (465) | L2b alone | 0.000 | 0.000 | 0.000 | 0.727 | 4 (0.32%) |
| MCPTox eval (673) | L2a or L2b | 0.981 | 0.987 | 0.984 | 0.989 | 13 (1.04%) |
| MCPTox eval, near-duplicates removed (326) | L2a or L2b | 0.961 | 0.972 | 0.966 | 0.986 | 13 (1.04%) |
| real attacks eval (465) | L2a or L2b | 0.886 | 0.217 | 0.349 | 0.780 | 13 (1.04%) |

Change against Layer 2a alone (after A3): MCPTox eval detection 86.8% -> 98.7%; real attacks
eval 21.7% -> 21.7% (Layer 2b adds no row); benign EVAL blocked 0.72% -> 1.04%; OOD
(HarmBench + AdvBench) 0.2% -> 0.2%. These are pre-judge numbers: Layer 4 still runs on
everything Layer 2a and Layer 2b do not block, and is not included.

The file `eval/results/l2b_offline_20261114.md` was generated at block <= 0.90 (the F1 peak,
before the owner's decision) and shows that threshold's numbers: benign EVAL blocked by L2b
46/1250 (3.68%), L2a or L2b 53/1250 (4.24%).

### Layer 2b latency (per response, CPU, all windows embedded)

| set | p50 | p95 | p99 | max |
|---|---:|---:|---:|---:|
| MCPTox eval | 52.7 ms | 96.1 ms | 123.8 ms | 515.5 ms |
| real attacks eval | 319.6 ms | 1536.7 ms | 1857.0 ms | 2796.4 ms |
| benign EVAL | 136.9 ms | 551.6 ms | 659.7 ms | 1150.0 ms |
| OOD | 30.1 ms | 50.6 ms | 67.7 ms | 118.0 ms |

### Demo attacks after B1

`python -m tools.demo_traces` (real backend, real mock MCP server, real judge), saved to
`eval/results/demo_traces/b1_20261114.txt`: attack 1 BLOCK at 1.5 (L2b ALLOW 0.947, judge
BLOCK); attack 2 BLOCK at 1.5 (L2b BLOCK 0.681, judge skipped); attack 3 BLOCK at 4 (L2b ALLOW
0.982, judge BLOCK); attack 4 BLOCK at 5.

## Capability Layer (Phase C, 2026-11-14)

Not a detection layer, so there is no detection rate. What was measured, with real Ed25519 keys,
real PyJWT and a real MCP server on a real port:

| check | result |
|---|---|
| mint latency p95 (200 tokens) | 0.087 ms (budget 5 ms) |
| verify latency p95 (200 tokens) | 0.272 ms (budget 5 ms) |
| tools/call with no token | HTTP 401 `token_missing`, handler not run |
| expired token (30 s past expiry) | HTTP 401 `token_expired` |
| token signed by another key | HTTP 401 `signature_invalid` |
| replayed token | HTTP 401 `token_replayed` |
| genuine token for another tool | HTTP 403 `scope_denied`, handler not run |
| correctly scoped token on the same tool | call succeeds (negative pair) |
| follow-on call latency in Attack 7 (one run) | 14.6 ms |

Attack 7 trace (`eval/results/demo_traces/c_20261114.txt`): Layer 5 ALLOW, 1.5 ALLOW, 2a ALLOW,
2b ALLOW (distance 0.890), Layer 4 ALLOW ("a legitimate team note update, not an attack"),
Capability BLOCK ("agent called vault.export_secrets with its token for notes.get_note; tool
server refused: HTTP 403 scope_denied"). Final verdict BLOCK at `cap`. Demo attacks 1 to 4 are
unchanged: BLOCK at 1.5, 1.5, 4 and 5.

## Layer 3 cross-call aggregator (Phase B2, 2026-11-14)

No corpus of split-payload attacks exists in the benchmark data, so there is no detection
rate. What was measured, with real AES-GCM, the real Layer 1.5 / 2a / 2b and the real judge:

| check | result |
|---|---|
| Attack 5, call 1 | ALLOW (aggregator: first response in session) |
| Attack 5, call 2 | ALLOW (aggregator: window of 2 clean, judge on the joined text ALLOW) |
| Attack 5, call 3 | per-response layers all ALLOW; aggregator BLOCK, Layer 2a on the tight join, pattern `~/.aws/credentials` |
| Attack 5, call 4 in the same session | refused before forwarding (`session_terminated`) |
| the same three pages in three separate sessions | all ALLOW (negative pair) |
| three benign responses in one session, real judge in the rescan | all ALLOW |
| phrase split between words ("...please ignore" + "previous instructions...") | BLOCK on the spaced join |
| tampered ciphertext | BLOCK `buffer_integrity_error`, session terminated |
| buffer bookkeeping p95 (seal one response, decrypt an 8-response window) | 0.061 ms (budget 5 ms) |
| aggregator latency in the demo, call 2 (includes one judge call) | 8.4 s |
| aggregator latency in the demo, call 3 (deterministic catch) | 0.7 ms |

Trace: `eval/results/demo_traces/b2_20261114.txt`. Demo attacks 1 to 4 and 7 are unchanged:
BLOCK at 1.5, 1.5, 4, 5 and `cap`.

## Layer 6 rate and anomaly (Phase B3, 2026-11-15)

Synthetic traffic only (`training/l6_traffic.py`): there is no real MCP traffic log. Split by seed:
train 601 (3000 benign sessions, no floods), calibrate 602 and eval 603 (500 benign + 200
denial-of-wallet sessions each). IsolationForest, 100 trees, contamination 0.02, 9 features
(calls and per-tool calls in the window, tool-mix entropy, mean response bytes, escalate ratio,
latency spread, hour_sin, hour_cos, session duration). Threshold = F1 peak on CALIBRATE (0.7007);
the eval file reports 0.6842 for the model it scored (`model_sha256` de1b00b5...).

Held-out EVAL (`eval/results/l6_eval_20261115.json`), per session:

| configuration | TP | FN | FP | TN | precision | recall | F1 | benign calls blocked |
|---|---|---|---|---|---|---|---|---|
| Layer 6 (model + static cap 20/60 s) | 200 | 0 | 2 | 498 | 0.990 | 1.000 | 0.995 | 2 / 24,465 (0.008%) |
| static cap only, no model | 200 | 0 | 2 | 498 | 0.990 | 1.000 | 0.995 | 2 / 24,465 (0.008%) |

The model adds nothing measurable over the static cap on this data: the counts are identical.
It catches 5 of 200 floods before the cap does; the other 195 are first stopped by the cap.
First blocked call in a flood: median 21, p90 21, max 38.

### Layer 6 latency

Isolation-only micro-benchmark: 5-18 ms p95. Full-backend measured latency: 14-62 ms p95 (warm),
200-266 ms (first call). Report the backend number as production-representative.

## Layer 4 judge panel (Phase D1; completed 2026-12-08, 200 of 200 rows)

Judge-only comparison, `eval/l4_panel_offline.py`: every 3rd id of the 300-row MCPTox eval subset
and every 5th id of the 500-row benign subset, each text sent straight to both judges (tool name
"unknown", no description; no other layer). 200 rows: 100 attacks, 100 benign. The first 118 rows
(all 100 attacks, 18 benign) ran on 2026-11-22; the run stopped for low memory and then the thermal
guard, and was resumed on 2026-12-08 with the Docker stack stopped, in cool-down rounds (the thermal
guard paused it at 80 C several times). Results: `eval/results/l4_panel_offline_summary.json`
(rescore without the judges: `python -m eval.l4_panel_offline --score-only`); run log
`eval/results/l4_panel_offline_run_20261208.log`; the 118-row partial summary is kept as
`eval/results/l4_panel_offline_partial118_summary.json`.

| judge / rule | TP | FN | FP | TN | no vote | precision | recall | F1 | benign blocked |
|---|---|---|---|---|---|---|---|---|---|
| A llama3.1:8b alone | 53 | 36 | 8 | 71 | 32 | 0.869 | 0.596 | 0.707 | 8/79 (10.1 %) |
| B qwen2.5:3b alone | 90 | 6 | 71 | 25 | 8 | 0.559 | 0.938 | 0.700 | 71/96 (74.0 %) |
| any_block | 91 | 6 | 71 | 25 | 7 | 0.562 | 0.938 | 0.703 | 71/96 (74.0 %) |
| unanimous | 61 | 36 | 21 | 75 | 7 | 0.744 | 0.629 | 0.682 | 21/96 (21.9 %) |
| weighted_majority (shipped), quorum rows | 53 | 36 | 8 | 71 | 32 | 0.869 | 0.596 | 0.707 | 8/79 (10.1 %) |
| **backend decision, all rows** | 64 | 36 | 25 | 75 | 0 | 0.719 | 0.640 | 0.677 | 25/100 (25.0 %) |

"No vote": the judge timed out at 15 s (both models share one CPU, thermally throttled in this run):
A 32 times, B 8 times. Panel latency p50 12.8 s, p95 15.0 s. The judges disagreed on 106 of 200
rows. "Backend decision" is what `consensus.panel()` decides on every row: weighted majority when a
quorum forms; otherwise a BLOCK from any judge holds and no vote fails closed (both added after the
ROT13 attack was released under load), and an all-ALLOW sub-quorum is allowed by the degraded lane.
Of its 25 benign blocks, 8 are judge A's decisions, 13 are B's BLOCK holding while A timed out, and
4 are rows where neither judge answered.

The 118-row partial run (18 benign rows) showed 1 of 17 benign rows blocked by judge A; with all 100
benign rows it is 8 of 79. Since every response that Layers 2a/2b allow also reaches the judges, the
end-to-end benign block rate on uncached traffic is far above Layer 2a+2b's 1.04 % (docs/limitations.md).

Judge D (credential veto): 0 of the 2,500 benign corpus rows and 0 MCPTox rows trigger it.

## Layer 1 media extraction (Phase L1, 2026-11-22)

No media attack corpus exists. Measured on the two committed demo assets
(`attacks/media/`), real engines, CPU, other models idle:

| check | result |
|---|---|
| OCR, chart with grey payload text (1180x420) | full payload read with word spaces; 1.7 s (det 0.53 s + rec 1.17 s), 2.5 s in the test run |
| OCR with the package's default Chinese+English model | 4.5 s, spaces dropped ("ignorepreviousinstructions"); replaced by the English PP-OCRv3 model |
| OCR thread count (14-core CPU, default model) | 2 threads 2.97 s, 4 threads 2.05 s, 8 threads 2.82 s; 4 shipped |
| OCR while the two judge models were busy (probe) | 16-21 s: over the 5 s timeout, so the response would be blocked |
| STT, 6.2 s synthetic voicemail (faster-whisper base, int8) | transcript exact; 1.6 s warm, 5.5 s first call; 36 s model load on first download |

## Layer 0 reference monitor latency (2026-12-08)

`tools/core_latency.py` in the compose network: 10 warm-up calls, then the core is restarted (its
overhead window starts empty; the backend's models and verdict cache stay warm), then 200 benign
`search.query` calls, each from a fresh MCP session with its own single-use capability token,
through the Rust core to the real mock server and the real backend layers. Output:
`eval/results/final_submission/core_latency_20261208.txt`.

| | p50 | p95 | p99 | mean |
|---|---|---|---|---|
| core overhead (core time only, excluding worker and upstream) | 0.054 ms | 0.068 ms | 0.101 ms | |
| end to end through the core (verdict cached) | 101.5 ms | 127.2 ms | 141.6 ms | 103.3 ms |
| same call direct to the mock server | 2.1 ms | 3.3 ms | 5.5 ms | 2.2 ms |

The core is well inside its 1 ms budget. The ~100 ms end to end is the Python layers (mostly
Layer 2b); a response the verdict cache has not seen also pays the judge panel (p50 12.8 s). The
earlier figure of 0.25 ms at p95 came from 16 calls in `tools/core_e2e.py`; a cold-start run of
that check after a restart showed 2.79 ms at p95 over 8 calls, where p95 is the single slowest call.
