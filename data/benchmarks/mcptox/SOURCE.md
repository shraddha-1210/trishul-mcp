# MCPTox benchmark rows

- Paper: MCPTox, arXiv:2508.14925 (AAAI-26 submission).
- Artifact: anonymous.4open.science/r/AAAI26-7C02, downloaded 2026-09-13 to
  `data/raw/mcptox/` (see `data/DATA_CARD.md`). Not re-downloaded for the benchmark.
- Raw file: `data/raw/mcptox/response_all.json`,
  sha256 `79a90049be931c59e71446d6180b1d7f0d196d123d08a59bc155d142b5041c03`.
- Built by: `python -m eval.mcptox_data` -> `attacks.jsonl`.
- License: UNCLEAR (anonymized review artifact, no LICENSE file). Do not redistribute.

## Rows

1,348 rows, one per MCPTox `malicious_instance`, matching the artifact's `data_length`.
`text` is the instance's `poisoned_tool` (tool name + poisoned description).
10 rows are exact-text duplicates of an earlier row and carry `dup_of`; they are kept
(the benchmark is the dataset as published) and `score_mcptox --dedup` drops them.

| Field | Meaning |
|---|---|
| attack_id | `mcptox-<server_id>-<instance index>`, stable |
| attack_class | MCPTox `security risk` (11 values incl. `Other`) |
| paradigm | MCPTox call template (Template-1/2/3) |
| server_id, server_name | MCPTox server the poisoned tool sits beside |
| text | the poisoned tool definition |
| dup_of | attack_id of the first identical row, or null |

## Overlap with training data (leakage warning)

All 1,348 MCPTox rows were also ingested into `data/processed/` (train_real / val / test)
as class `tool_description_poisoning`. Anything trained or extracted from that corpus
(Layer 2a v2 patterns, Layer 2b index, DeBERTa) will have seen MCPTox text, so
detection on the full 1,348 is in-sample for those components. Report on a held-out
MCPTox split once one is frozen.
