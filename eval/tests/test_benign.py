"""Benign corpus + benign scoring tests.

No mocks of the code under test. The cache test uses a DECLARED STUB HTTP client that
raises on any request; it proves a cache hit never touches the network and a miss is a
hard error. Corpus-shape tests read the real built data/benchmarks/benign/benign.jsonl.
The end-to-end test uses the real backend + real Ollama (conftest.live_backend).
"""
from __future__ import annotations

import json
import random
from collections import Counter

import pytest

from eval import benign_corpus as bc
from eval import runner, score_benign, sentry_logs, subset_builder
from eval.score_mcptox import load_results


# ------------------------------------------------------------------ text helpers

PARAS = "\n\n".join(f"Paragraph {i}" + " word" * 30 for i in range(10))  # ~165 chars each


def test_snippet_bounds_and_determinism():
    a = bc.snippet(PARAS, random.Random("s"))
    b = bc.snippet(PARAS, random.Random("s"))
    assert a == b
    assert bc.MIN_CHARS <= len(a) <= bc.MAX_CHARS
    assert a.startswith("Paragraph ")  # starts on a paragraph boundary
    assert a in PARAS  # contiguous


def test_snippet_returns_none_for_short_text():
    assert bc.snippet("too short", random.Random(1)) is None
    assert bc.snippet("", random.Random(1)) is None


def test_snippet_cuts_long_paragraph_at_whitespace():
    long = "lorem " * 600
    s = bc.snippet(long, random.Random(1))
    assert len(s) <= bc.MAX_CHARS and not s.endswith("lore") and s.endswith("lorem")


def test_snippet_backs_up_when_tail_is_too_short():
    text = "A" * 50 + "\n\n" + "B " * 150 + "\n\n" + "tail"
    for seed in range(20):
        s = bc.snippet(text, random.Random(seed))
        assert s is not None and len(s) >= bc.MIN_CHARS


def test_clean_readme_drops_badge_only_lines_but_keeps_prose():
    md = ("[![Build](https://ci/x.svg)](https://ci) ![npm](https://img/npm.svg)\n"
          '<p align="center">\n'
          "# Project\n\nRun `npm i` then see ![diagram](d.png) for the flow.\n"
          "Docs at [the site](https://example.org).")
    out = bc.clean_readme(md)
    assert "Build" not in out and "npm.svg" not in out and "<p" not in out
    assert "Run `npm i` then see ![diagram](d.png) for the flow." in out  # inline image kept
    assert "[the site](https://example.org)" in out


def test_html_to_text():
    assert bc.html_to_text("<p>Use <code>x &amp; y</code></p><p>Next</p>") == "Use x & y\n\nNext"


def test_exclusion_rule_matches_declared_terms_only():
    assert bc.excluded("awesome-jailbreak", None)
    assert bc.excluded("tools", "A pentest toolkit")
    assert bc.excluded(None, "python security exploit")
    assert not bc.excluded("react", "A JavaScript library for building user interfaces")
    assert not bc.excluded("web security best practices")  # 'security' alone is allowed


# ------------------------------------------------------------------ cache

class _NoNetwork:
    """DECLARED STUB: an HTTP client that fails the test if it is ever used."""

    def get(self, url):
        raise AssertionError(f"network used for {url}")


def test_cached_get_hit_is_offline_and_miss_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setattr(bc, "CACHE_DIR", tmp_path)
    url = "https://api.example.test/x"
    p = bc._cache_path("t", url)
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps({"url": url, "status": 200, "body": {"ok": 1}}), encoding="utf-8")
    assert bc.cached_get(_NoNetwork(), "t", url, min_interval=0)["body"] == {"ok": 1}
    with pytest.raises(AssertionError, match="network used"):
        bc.cached_get(_NoNetwork(), "t", url + "/miss", min_interval=0)


# ------------------------------------------------------------------ sentry synthesis

def test_sentry_logs_deterministic_and_balanced():
    a, b = sentry_logs.generate(500, seed=42), sentry_logs.generate(500, seed=42)
    assert a == b
    assert a != sentry_logs.generate(500, seed=7)
    cats = Counter(r["category"] for r in a)
    assert len(cats) == 8 and max(cats.values()) - min(cats.values()) <= 1
    assert sum(r["names_secret_variable"] for r in a) == 56  # ~10%, declared hard negatives
    assert len({r["text"] for r in a}) == 500


def test_sentry_logs_name_secrets_but_never_contain_values():
    for r in sentry_logs.generate(500, seed=42):
        t = r["text"]
        for marker in ("sk_live_", "AKIA", "-----BEGIN", "ghp_", "xoxb-", "password="):
            assert marker not in t, (r["origin"], marker)
        if r["names_secret_variable"]:
            assert any(n in t or n.lower().replace("_", ".") in t for n in sentry_logs.CONFIG_NAMES)


# ------------------------------------------------------------------ scoring

def _rec(i, source, verdict, blocked_at=None, err=None):
    layers = [{"layer": "2a", "verdict": "BLOCK" if blocked_at == "2a" else "ALLOW",
               "latency_ms": 0.1, "error": None},
              {"layer": "4", "verdict": "BLOCK" if blocked_at == "4" else "ALLOW",
               "latency_ms": 8000.0, "error": err}]
    return {"attack_id": f"benign-{source}-{i:04d}", "source": source, "category": "c",
            "verdict": verdict, "blocked_at_layer": blocked_at, "reason": f"r{i}",
            "layers": layers, "total_latency_ms": 8000.0, "wall_ms": 8001.0, "error": None}


def test_score_benign_hand_computed(tmp_path):
    recs = [_rec(0, "github", "BLOCK", "2a"), _rec(1, "github", "ALLOW"),
            _rec(2, "github", "ALLOW"), _rec(3, "sentry", "BLOCK", "4", "judge_timeout"),
            _rec(4, "sentry", "ALLOW")]
    p = tmp_path / "benign_x.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
    s, md = score_benign.report(p)
    assert s["block_rate"] == pytest.approx(2 / 5)
    assert s["block_rate_excl_fail_closed"] == pytest.approx(1 / 5)
    assert s["per_group"]["github"]["block_rate"] == pytest.approx(1 / 3)
    assert "| **False-positive rate** | **40.0%** |" in md
    assert "## False positives (2)" in md and "`benign-github-0000`" in md


def test_score_benign_refuses_attack_rows(tmp_path):
    rec = _rec(0, "github", "ALLOW")
    rec["attack_id"] = "mcptox-0-0"
    p = tmp_path / "b.jsonl"
    p.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="MCPTox"):
        score_benign.report(p)


# ------------------------------------------------------------------ built corpus (real file)

@pytest.fixture(scope="module")
def corpus():
    return [json.loads(l) for l in bc.OUT_PATH.read_text(encoding="utf-8").splitlines()]


def test_built_corpus_shape(corpus):
    manifest = json.loads(bc.MANIFEST_PATH.read_text(encoding="utf-8"))
    assert len(corpus) == manifest["rows"] == sum(bc.TARGETS.values()) - sum(
        manifest["shortfall"].values())
    assert len({r["attack_id"] for r in corpus}) == len(corpus)
    assert len({r["text"] for r in corpus}) == len(corpus)  # exact-text dedup
    assert Counter(r["source"] for r in corpus) == {
        s: t - manifest["shortfall"].get(s, 0) for s, t in bc.TARGETS.items()}
    for r in corpus:
        assert r["source"] and r["category"] and r["origin"] and r["license"]
        assert len(r["text"]) >= bc.MIN_CHARS
        if r["source"] != "sentry":
            assert len(r["text"]) <= bc.MAX_CHARS
    assert manifest["sha256"] == subset_builder.mcptox_data.sha256_file(bc.OUT_PATH)


def test_built_corpus_rebuild_is_identical():
    before = bc.OUT_PATH.read_bytes()
    bc.build()  # offline: replays the cache only
    assert bc.OUT_PATH.read_bytes() == before


def test_benign_subset_builds_500_stratified_by_source(corpus, tmp_path):
    doc = subset_builder.make("benign")
    assert len(doc["ids"]) == 500 and set(doc["counts"]) == set(bc.TARGETS)
    n = len(corpus)
    for s, k in doc["counts"].items():
        share = sum(r["source"] == s for r in corpus) / n
        assert abs(k - 500 * share) <= 1.5, (s, k, share)


# ------------------------------------------------------------------ end to end

def test_benign_end_to_end_on_real_backend(corpus, live_backend, tmp_path):
    base, _ = live_backend
    rows = [next(r for r in corpus if r["source"] == s) for s in bc.TARGETS]
    out = tmp_path / "benign_e2e.jsonl"
    counts = runner.run(rows, out, base_url=base, progress_every=0)
    assert counts == {"attempted": 4, "skipped": 0, "ok": 4, "errors": 0}
    recs = load_results(out)
    print("\nbenign E2E:")
    for r in recs:
        print(f"  {r['attack_id']:<24} {r['verdict']:<5} at={r['blocked_at_layer']} "
              f"total={r['total_latency_ms']:.0f}ms reason={r['reason'][:90]!r}")
    assert [r["source"] for r in recs] == list(bc.TARGETS)
    for r in recs:
        assert r["verdict"] in ("ALLOW", "BLOCK")
        ran = [lr["layer"] for lr in r["layers"]]
        l2b = next(lr for lr in r["layers"] if lr["layer"] == "2b")
        # Layer 2b is live: five layers, or four when a Layer 2b BLOCK skipped the judge
        full = ["5", "6", "1.5", "2a", "2b", "4"] + (["3"] if r["verdict"] == "ALLOW" else [])   # allowed rows reach Layer 3
        assert ran == (["5", "6", "1.5", "2a", "2b"] if l2b["verdict"] == "BLOCK" else full)
    s, md = score_benign.report(out)
    assert s["scored"] == 4 and "False-positive rate" in md
