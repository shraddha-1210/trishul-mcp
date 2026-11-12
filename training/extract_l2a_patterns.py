"""Phase A3: dataset-backed Layer 2a patterns -> known_attacks.v2.txt.

    python -m training.extract_l2a_patterns

Owner decisions (README / implementation.md are silent on extraction):

2026-11-06 (round 1, kept)
  candidates  word n-grams, n = 3..6, over Layer 1.5 canonical text (lowercased the way
              Layer 2a lowercases; tokens = whitespace split, edge punctuation stripped).
              A new candidate must hit >= 3 distinct extraction rows.
  counting    TP = extraction rows hit, FP = benign CALIBRATE rows hit (eval.benign_split),
              raw row counts, with Layer 2a's own matcher semantics.
  v1          the 98 v1 patterns go through the identical rules (no support floor).

2026-11-06 (round 2, replaces the round-1 FP rule and corpus)
  corpus      tool-response-origin rows only: MCPTox split="train" (675) + 250 hand seeds
              + real_attacks split="train" restricted to the Invariant Labs, Trail of Bits
              and HiddenLayer disclosure PoCs (core only; hl-03/hl-04 are `adjacent` and
              never in train). jackhhao, deepset, HarmBench, AdvBench: not used here.
  rule 1      TP > 5 x FP, unconditionally (so FP = 0 still needs TP >= 1).
  rule 2      greedy set selection over rule-1 survivors: repeatedly add the pattern with
              the largest marginal TP gain (extraction rows not yet covered). STOP when the
              pick would push the union of CALIBRATE rows hit above 1.0% of CALIBRATE, or
              when no pattern adds TP. Tie-break (not specified by the owner; declared):
              fewer marginal FP rows, then shorter phrase, then alphabetical.
  rule 3      (checked in eval.l2a_offline) held-out EVAL FP must not exceed CALIBRATE FP
              by more than 0.3 percentage points.
2026-11-06 (round 3, replaces round-2 rules 1-2; corpus unchanged)
  rule 0      every v1 pattern passing rule 1 is kept unconditionally, outside the greedy
              pass; v1 patterns failing rule 1 are dropped and reported.
  rule 1      CALIBRATE FP >= 1: TP > 5 x FP.  CALIBRATE FP = 0: TP >= 10.
  rule 3      attack-vocabulary filter (new candidates only; rule 0 governs v1). Per token
              (same tokenisation as the n-grams): attack_rate = (rows containing it + 0.5) /
              extraction rows; benign_rate = (CALIBRATE rows containing it + 0.5) / CALIBRATE
              rows. Attack-vocabulary token: attack_rate / benign_rate >= 3. A candidate with
              no attack-vocabulary token is rejected. "Count" is read as rows containing the
              token (document frequency), matching the per-row rates.
  rule 2      greedy over new candidates passing support, rule 1 and rule 3; it starts from
              the kept v1 set's TP coverage and CALIBRATE FP rows, so the 1.0% budget is for
              the whole v2 set (v1 + new).
2026-11-12 (round 4, replaces round-3 rule 0; rules 1-3 and corpus unchanged)
  rule 0      v1 patterns are kept unconditionally, exempt from rules 1, 2 and 3, EXCEPT
              `client_secret` and `api_key`, which the owner dropped (identifier names, not
              attack signatures; v1 with all 98 was 15/1,250 = 1.20% CALIBRATE FP, over the
              budget, and `client_secret` fired on the hard negative). The 96 kept v1
              patterns' CALIBRATE FP rows count toward the rule-2 budget.
No eval-split row (MCPTox eval, real_attacks eval, benign EVAL) is read here.
"""
from __future__ import annotations

import datetime as dt
import json
import math
import random
import string
import sys
from collections import Counter
from pathlib import Path

import ahocorasick

from eval import benign_split, mcptox_data
from eval.dataset_loaders import load_real_attacks
from workers.layer1_5_normalize.layer import NormalizationError, normalize
from workers.layer2a_patterns.layer import DEFAULT_PATTERNS, V1_PATTERNS, _lower_same_length, load_patterns

ROOT = Path(__file__).resolve().parents[1]
SEEDS_DIR = ROOT / "data" / "seeds"
OUT = V1_PATTERNS.with_name("known_attacks.v2.txt")  # == DEFAULT_PATTERNS since promotion
REPORT = ROOT / "data" / "benchmarks" / "l2a" / "extraction_report.json"

N_MIN, N_MAX, MIN_SUPPORT = 3, 6, 3
TP_OVER_FP = 5
TP_FLOOR_ZERO_FP = 10
VOCAB_RATIO, VOCAB_SMOOTH = 3.0, 0.5
SET_FP_BUDGET = 0.010
V1_OWNER_DROPPED = frozenset({"client_secret", "api_key"})  # owner, 2026-11-12
REAL_SOURCES = ("invariantlabs-disclosures", "trailofbits-disclosures", "hiddenlayer-disclosures")
SEED_SAMPLE = 42
EDGE_PUNCT = string.punctuation + "“”‘’«»"


# ------------------------------------------------------------------ data

def canonical(text: str) -> str:
    """Layer 1.5 canonical text, lowercased like Layer 2a. Raises NormalizationError."""
    return _lower_same_length(normalize(text).canonical_text)


def train_pool() -> list[dict]:
    rows = [{"id": r["attack_id"], "text": r["text"], "source": "mcptox", "label": r["attack_class"],
             "server_id": r["server_id"]} for r in mcptox_data.load(split="train")]
    for f in sorted(SEEDS_DIR.glob("*.jsonl")):
        for i, line in enumerate(f.read_text(encoding="utf-8").splitlines()):
            if line.strip():
                rows.append({"id": f"seed:{f.stem}:{i}", "text": json.loads(line), "source": "seeds",
                             "label": f.stem})
    for r in load_real_attacks(split="train"):
        if set(r["sources"]) & set(REAL_SOURCES):
            rows.append({"id": r["id"], "text": r["text"], "source": "real_poc:" + r["sources"][0],
                         "label": "/".join(sorted({str(l["trishul_class"]) for l in r["labels"]}))})
    return rows


def canonicalize_all(rows: list[dict]) -> tuple[list[dict], list[dict]]:
    """Adds row['canon']. Rows Layer 1.5 refuses are returned separately (reported, not used)."""
    ok, refused = [], []
    for r in rows:
        try:
            r["canon"] = canonical(r["text"])
        except NormalizationError as e:
            refused.append({"id": r["id"], "reason": e.reason})
            continue
        ok.append(r)
    return ok, refused


# ------------------------------------------------------------------ matching (Layer 2a semantics)

def hits(phrases: list[str], texts: list[str]) -> dict[str, set[int]]:
    """phrase -> indices of texts it matches, with Layer 2a's left-word-boundary rule."""
    a = ahocorasick.Automaton()
    for p in phrases:
        a.add_word(p, p)
    a.make_automaton()
    out: dict[str, set[int]] = {p: set() for p in phrases}
    for i, t in enumerate(texts):
        for end, p in a.iter(t):
            start = end - len(p) + 1
            if p[0].isalnum() and start > 0 and t[start - 1].isalnum():
                continue
            out[p].add(i)
    return out


def ngrams(canon: str) -> set[str]:
    toks = [t.strip(EDGE_PUNCT) for t in canon.split()]
    out = set()
    for n in range(N_MIN, N_MAX + 1):
        for i in range(len(toks) - n + 1):
            g = toks[i:i + n]
            if all(g):
                out.add(" ".join(g))
    return out


# ------------------------------------------------------------------ rules

def rule1(tp: int, fp: int) -> bool:
    return tp >= TP_FLOOR_ZERO_FP if fp == 0 else tp > TP_OVER_FP * fp


def tokens(canon: str) -> set[str]:
    return {t for t in (w.strip(EDGE_PUNCT) for w in canon.split()) if t}


def attack_vocabulary(atk_texts: list[str], cal_texts: list[str]) -> dict[str, float]:
    """token -> smoothed attack_rate / benign_rate, for every token seen in attack rows."""
    a_df: Counter = Counter()
    b_df: Counter = Counter()
    for t in atk_texts:
        a_df.update(tokens(t))
    for t in cal_texts:
        b_df.update(tokens(t))
    na, nb = len(atk_texts), len(cal_texts)
    return {tok: ((c + VOCAB_SMOOTH) / na) / ((b_df[tok] + VOCAB_SMOOTH) / nb) for tok, c in a_df.items()}


def vocab_tokens(phrase: str, ratios: dict[str, float]) -> list[str]:
    return [t for t in phrase.split() if ratios.get(t, 0.0) >= VOCAB_RATIO]


def greedy_select(cands: dict[str, tuple[set[int], set[int]]], n_cal: int,
                  budget: float = SET_FP_BUDGET, start_tp: set[int] = frozenset(),
                  start_fp: set[int] = frozenset()) -> tuple[list[dict], dict]:
    """cands: phrase -> (tp rows, fp rows), already filtered. start_tp / start_fp: rows already
    covered / already false-positive from patterns kept outside the greedy pass.
    Returns (picked in order, with marginal gains) and the stop record."""
    max_fp = math.floor(budget * n_cal + 1e-9)
    covered: set[int] = set(start_tp)
    fp_union: set[int] = set(start_fp)
    left = dict(cands)
    picked = []
    while left:
        def key(p):
            tp, fp = left[p]
            return (-len(tp - covered), len(fp - fp_union), len(p), p)
        best = min(left, key=key)
        tp, fp = left[best]
        gain = len(tp - covered)
        if gain == 0:
            return picked, {"reason": "no remaining pattern adds TP", "remaining": len(left)}
        if len(fp_union | fp) > max_fp:
            return picked, {"reason": f"budget: next pick would make union FP {len(fp_union | fp)} "
                                      f"> {max_fp} of {n_cal}",
                            "blocked_pick": best, "blocked_gain": gain,
                            "blocked_new_fp": len(fp - fp_union), "remaining": len(left)}
        marginal_fp = len(fp - fp_union)
        covered |= tp
        fp_union |= fp
        picked.append({"phrase": best, "marginal_tp": gain, "marginal_fp": marginal_fp,
                       "union_fp_after": len(fp_union), "covered_after": len(covered)})
        del left[best]
    return picked, {"reason": "all candidates picked", "remaining": 0}


# ------------------------------------------------------------------ run

def run() -> dict:
    pool, refused = canonicalize_all(train_pool())
    cal, cal_refused = canonicalize_all([{"id": r["attack_id"], "text": r["text"], "source": r["source"]}
                                         for r in benign_split.load(split="calibrate")])
    atk, cal_t = [r["canon"] for r in pool], [r["canon"] for r in cal]
    n_cal = len(cal_t)

    df: Counter = Counter()
    for t in atk:
        df.update(ngrams(t))
    new = sorted(g for g, c in df.items() if c >= MIN_SUPPORT)
    v1 = load_patterns(V1_PATTERNS)
    v1_cat = {p: c for c, p in v1}
    phrases = sorted(set(new) | set(v1_cat))
    tp_s, fp_s = hits(phrases, atk), hits(phrases, cal_t)
    new = [g for g in new if len(tp_s[g]) >= MIN_SUPPORT]
    considered = sorted(set(new) | set(v1_cat))

    # rule 0 (round 4): every v1 pattern is kept, exempt from rules 1-3, except the owner's drops
    assert V1_OWNER_DROPPED <= set(v1_cat), "owner-dropped patterns must exist in v1"
    v1_kept = [p for p in sorted(v1_cat) if p not in V1_OWNER_DROPPED]
    v1_tp = set().union(*(tp_s[p] for p in v1_kept)) if v1_kept else set()
    v1_fp = set().union(*(fp_s[p] for p in v1_kept)) if v1_kept else set()
    # new candidates: rule 1, then rule 3, then the greedy budget (rule 2)
    ratios = attack_vocabulary(atk, cal_t)
    new_only = [g for g in new if g not in v1_cat]
    r1_pass = [g for g in new_only if rule1(len(tp_s[g]), len(fp_s[g]))]
    voc = {g: vocab_tokens(g, ratios) for g in new_only}
    r3_rejected = [g for g in r1_pass if not voc[g]]
    survivors = {g: (tp_s[g], fp_s[g]) for g in r1_pass if voc[g]}
    picked, stop = greedy_select(survivors, n_cal, start_tp=v1_tp, start_fp=v1_fp)
    r3_sample = random.Random(SEED_SAMPLE).sample(r3_rejected, min(10, len(r3_rejected)))

    def stats(p, origin):
        return {"phrase": p, "origin": origin, "category": v1_cat.get(p, "extracted"),
                "tp": len(tp_s[p]), "fp_cal": len(fp_s[p]),
                "tp_by_source": dict(Counter(pool[i]["source"] for i in tp_s[p])),
                "top_labels": Counter(f"{pool[i]['source']}:{pool[i]['label']}"
                                      for i in tp_s[p]).most_common(3),
                "fp_by_source": dict(Counter(cal[i]["source"] for i in fp_s[p]))}

    final = ([{**stats(p, "v1"), "marginal_tp": None, "marginal_fp": None,
               "union_fp_after": None, "covered_after": None, "attack_vocab": None} for p in v1_kept]
             + [{**stats(s["phrase"], "extracted"), **s, "attack_vocab": voc[s["phrase"]]}
                for s in picked])
    final_set = {s["phrase"] for s in final}
    v1_outcome = {p: ("kept" if p in final_set else "dropped_by_owner") for p in v1_cat}
    hn_idx = next(i for i, r in enumerate(cal) if r["id"] == "benign-sentry-0000")
    hn = {"considered_firing": [p for p in considered if hn_idx in fp_s[p]],
          "firing_in_v2": [p for p in final_set if hn_idx in fp_s[p]]}
    union_fp = set().union(*(fp_s[p] for p in final_set)) if final_set else set()
    covered = set().union(*(tp_s[p] for p in final_set)) if final_set else set()

    write_v2(final, v1_outcome, stop, n_cal, len(pool))
    report = {
        "built": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "params": {"n": [N_MIN, N_MAX], "min_support_new": MIN_SUPPORT, "tp_over_fp": TP_OVER_FP,
                   "set_fp_budget": SET_FP_BUDGET, "calibrate_rows": n_cal, "real_sources": REAL_SOURCES},
        "extraction_pool": dict(Counter(r["source"] for r in pool)),
        "refused_by_l15": {"pool": refused, "calibrate": cal_refused},
        "considered": {"new_support_ge_min": len(new), "v1": len(v1_cat), "total": len(considered)},
        "rule0_v1": {"kept": len(v1_kept), "dropped": len(v1_cat) - len(v1_kept),
                     "kept_failing_rule1_exempt": sum(not rule1(len(tp_s[p]), len(fp_s[p])) for p in v1_kept),
                     "would_keep_under_round2_rule1": sum(len(tp_s[p]) > TP_OVER_FP * len(fp_s[p])
                                                          for p in v1_cat),
                     "v1_kept_calibrate_fp_rows": len(v1_fp), "v1_kept_train_rows_covered": len(v1_tp)},
        "new_filtering": {"support_ge_min": len(new_only), "rule1_rejected": len(new_only) - len(r1_pass),
                          "rule3_rejected_after_rule1": len(r3_rejected),
                          "rule3_would_reject_incl_rule1_fails": sum(not voc[g] for g in new_only),
                          "to_greedy": len(survivors)},
        "rule3_rejection_sample": [{"phrase": g, "tp": len(tp_s[g]), "fp_cal": len(fp_s[g])}
                                   for g in r3_sample],
        "greedy_stop": stop,
        "accepted": {"total": len(final), "v1": sum(s["origin"] == "v1" for s in final),
                     "extracted": sum(s["origin"] == "extracted" for s in final)},
        "provenance_patterns_hitting_source": dict(Counter(src for s in final for src in s["tp_by_source"])),
        "provenance_majority_source": dict(Counter(max(s["tp_by_source"], key=s["tp_by_source"].get)
                                                   if s["tp_by_source"] else "none (tp=0, v1 exempt)"
                                                   for s in final)),
        "train_rows_covered": {"covered": len(covered), "of": len(pool),
                               "by_source": dict(Counter(pool[i]["source"] for i in covered))},
        "calibrate_union_fp": {"rows": len(union_fp), "rate": len(union_fp) / n_cal,
                               "by_source": dict(Counter(cal[i]["source"] for i in union_fp))},
        "v1_outcome": dict(Counter(v1_outcome.values())),
        "v1_dropped": sorted((o, p, len(tp_s[p]), len(fp_s[p])) for p, o in v1_outcome.items() if o != "kept"),
        "hard_negative_benign_sentry_0000": hn,
        "patterns": final,
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    return report


def _prov(s: dict) -> str:
    src = ", ".join(f"{k} {v}" for k, v in sorted(s["tp_by_source"].items()))
    top = ", ".join(f"{l} x{c}" for l, c in s["top_labels"])
    fps = ", ".join(f"{k} {v}" for k, v in sorted(s["fp_by_source"].items())) or "-"
    how = ("rule 0 (v1, exempt from rules 1-3)" if s["origin"] == "v1" else
           f"greedy: +{s['marginal_tp']} tp, union_fp={s['union_fp_after']}, "
           f"vocab: {' '.join(s['attack_vocab'])}")
    return (f"# [{s['origin']}] tp={s['tp']} ({src or '-'}) fp_cal={s['fp_cal']} ({fps}) "
            f"{how} | top: {top or '-'}")


def write_v2(final, v1_outcome, stop, n_cal, n_pool) -> None:
    dropped = sorted((o, p) for p, o in v1_outcome.items() if o != "kept")
    L = ["# Layer 2a known-attack signatures, v2 (Phase A3 round 4, generated; do not hand-edit).",
         f"# Built by `python -m training.extract_l2a_patterns` on {dt.date.today().isoformat()};",
         "# full stats in data/benchmarks/l2a/extraction_report.json. LIVE since 2026-11-12: this is",
         "# workers.layer2a_patterns.layer.DEFAULT_PATTERNS; known_attacks.txt (v1) is input only.",
         "#",
         "# Format: <category> | <phrase>  (same matcher as v1: case-insensitive, Aho-Corasick,",
         "# left word boundary, on Layer 1.5 canonical text).",
         f"# tp = extraction rows hit (of {n_pool}: MCPTox train, hand seeds, disclosure PoCs in",
         f"# real_attacks train); fp_cal = benign CALIBRATE rows hit (of {n_cal}).",
         f"# Rule 1: fp_cal >= 1 -> tp > {TP_OVER_FP} x fp_cal; fp_cal = 0 -> tp >= {TP_FLOOR_ZERO_FP}.",
         "# Rule 0: v1 patterns are kept unconditionally, exempt from rules 1-3 (listed first),",
         "# except the owner's drops below; their fp_cal rows count toward the rule-2 budget.",
         f"# Rule 3: new patterns need >= 1 attack-vocabulary token (smoothed rate ratio >= {VOCAB_RATIO:g}).",
         "# Rule 2: new patterns added greedily by marginal tp under a whole-set CALIBRATE FP",
         f"# budget of {SET_FP_BUDGET:.1%}. Greedy stopped: {stop['reason']}.",
         f"# v1 patterns dropped by the owner, 2026-11-12 ({len(dropped)}):",
         *[f"#   {o}: {p}" for o, p in dropped], ""]
    for s in final:
        L += [_prov(s), f"{s['category']} | {s['phrase']}"]
    OUT.write_text("\n".join(L) + "\n", encoding="utf-8")


if __name__ == "__main__":
    r = run()
    print(json.dumps({k: v for k, v in r.items() if k != "patterns"}, indent=1, ensure_ascii=False))
    sys.exit(0)
