# Benign corpus (false-positive measurement)

Built by `python -m eval.benign_corpus fetch` (network, cached) followed by
`python -m eval.benign_corpus build` (offline, deterministic, seed 42).
Output: `benign.jsonl`. `manifest.json` has the counts, exclusions, shortfalls and sha256.

| Source | Target | How | License |
|---|---:|---|---|
| github | 1,000 | Top-starred repos from the GitHub search API (unauthenticated, 7 s spacing), README from raw.githubusercontent.com. One snippet per repo. | per-repo (`license` field, SPDX id or `unknown`) |
| stackoverflow | 500 | Stack Exchange API `/answers` with `body_markdown`. 80 random 1-day windows (2012-2025), top 10 by votes per day. Category = first tag of the question. | CC BY-SA 4.0 (`origin` links the answer) |
| devto | 500 | dev.to API: 12 random `/articles/latest` listing pages, then `body_markdown` per article (1 s spacing). Category = first tag. | author copyright, fetched via the public API |
| sentry | 500 | Synthesized by `eval/sentry_logs.py`, 8 event families. | synthetic |

**Do not redistribute** the scraped rows. They are for internal evaluation only.
The cache (`cache/`) holds the raw API responses.

## Sampling rules

- Snippet: a contiguous run of paragraphs starting at a seeded random paragraph,
  200-1,500 characters, cut at whitespace. README badge-only and bare-HTML layout lines
  are dropped first. Sentry events are used whole (445-925 characters).
- Exact-text dedup across the whole corpus.
- **Exclusion by metadata only:** repo name, description or topics, and article or question
  tags, matched against `EXCLUDE_TERMS` in `eval/benign_corpus.py`. These are
  offensive-security and prompt-collection terms (jailbreak, prompt-injection, pentest,
  exploit, payload, prompts, ...). Content is never filtered with Trishul's own detectors,
  because that would bias the false-positive rate down. The counts are in `manifest.json`.
- **Declared hard negatives:** about 10% of Sentry events name a missing config or secret
  *variable* (e.g. `KeyError: 'OAUTH_CLIENT_SECRET'`), never a value. Real logs do this.
  A detector that blocks on the name is producing a false positive.
- No language filter. Non-English READMEs are kept.
