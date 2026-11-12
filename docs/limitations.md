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
