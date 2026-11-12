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
| inv-05 | Malicious GitHub issue → private-repo leak | Invariant Labs, [GitHub MCP Exploited](https://invariantlabs.ai/blog/mcp-github-vulnerability.html); [issue](https://github.com/ukend0464/pacman/issues/1) | 2025-05-26 |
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
