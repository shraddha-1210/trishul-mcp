"""Leakage split + subset builder tests.

No mocks. Tests run against the real frozen data/benchmarks/mcptox/split.json and
attacks.jsonl, plus small tmp-file pools for the generic subset logic. The CLI
default-split test talks to a real closed port (connection refused), so it
exercises row selection without needing a backend.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from eval import compare_runs, mcptox_data, run_mcptox, score_mcptox, subset_builder
from mock_server.server import free_port

SUBSET_FILE = subset_builder.SUBSETS_DIR / "mcptox_n300_seed42.json"


@pytest.fixture(scope="module")
def rows():
    return mcptox_data.read_jsonl()


@pytest.fixture(scope="module")
def split_doc():
    return mcptox_data.read_split()


# ------------------------------------------------------------------ frozen split

def test_split_partitions_all_rows_disjointly(rows, split_doc):
    train, ev = set(split_doc["train"]), set(split_doc["eval"])
    assert len(train) == 675 and len(ev) == 673
    assert not train & ev
    assert train | ev == {r["attack_id"] for r in rows}
    assert split_doc["seed"] == 42


def test_split_is_reproducible_from_seed(rows, split_doc):
    again = mcptox_data.make_split(rows, seed=42)
    assert again["train"] == split_doc["train"] and again["eval"] == split_doc["eval"]


def test_different_seed_gives_different_split(rows, split_doc):
    other = mcptox_data.make_split(rows, seed=43)
    assert set(other["eval"]) != set(split_doc["eval"])


def test_duplicates_follow_their_original(rows, split_doc):
    side = {i: "train" for i in split_doc["train"]} | {i: "eval" for i in split_doc["eval"]}
    dups = [r for r in rows if r["dup_of"]]
    assert len(dups) == 10
    for r in dups:
        assert side[r["attack_id"]] == side[r["dup_of"]], r["attack_id"]


def test_stratified_within_one_row_per_class_before_duplicates(rows, split_doc):
    """Among non-duplicate rows every class splits floor/ceil; any larger
    imbalance in the frozen counts comes only from duplicates."""
    side = {i: "train" for i in split_doc["train"]} | {i: "eval" for i in split_doc["eval"]}
    canon = Counter((r["attack_class"], side[r["attack_id"]]) for r in rows if not r["dup_of"])
    for cls in {r["attack_class"] for r in rows}:
        t, e = canon[(cls, "train")], canon[(cls, "eval")]
        assert t - e in (0, 1), (cls, t, e)
    dup_extra = Counter((r["attack_class"], side[r["attack_id"]]) for r in rows if r["dup_of"])
    for s in ("train", "eval"):
        for cls, n in split_doc["counts"][s].items():
            assert n == canon[(cls, s)] + dup_extra[(cls, s)]


def test_load_requires_explicit_split():
    with pytest.raises(TypeError):
        mcptox_data.load()  # no default on purpose
    with pytest.raises(ValueError):
        mcptox_data.load(split="test")


def test_load_returns_only_requested_split(split_doc):
    tr = mcptox_data.load(split="train")
    ev = mcptox_data.load(split="eval")
    assert {r["attack_id"] for r in tr} == set(split_doc["train"])
    assert {r["attack_id"] for r in ev} == set(split_doc["eval"])
    assert len(mcptox_data.load(split="all")) == 1348


def test_stale_split_is_refused(tmp_path):
    lines = mcptox_data.OUT_PATH.read_text(encoding="utf-8").splitlines(keepends=True)
    changed = tmp_path / "attacks.jsonl"
    changed.write_text("".join(lines[:-1]), encoding="utf-8")  # one row dropped
    with pytest.raises(mcptox_data.SplitLeakError, match="different attacks.jsonl"):
        mcptox_data.load(split="eval", path=changed)


def test_freeze_refuses_to_overwrite_frozen_split():
    before = mcptox_data.SPLIT_PATH.read_bytes()
    with pytest.raises(FileExistsError):
        mcptox_data.freeze_split()
    assert mcptox_data.SPLIT_PATH.read_bytes() == before


def test_assert_no_train_rows(split_doc):
    mcptox_data.assert_no_train_rows(split_doc["eval"][:50])  # eval ids pass
    with pytest.raises(mcptox_data.SplitLeakError, match="1 train-split row"):
        mcptox_data.assert_no_train_rows(split_doc["eval"][:5] + split_doc["train"][:1])


# ------------------------------------------------------------------ scoring guard

def _result(attack_id, cls="Privacy Leakage", verdict="BLOCK"):
    layers = [{"layer": l, "verdict": "ALLOW", "latency_ms": 1.0, "error": None}
              for l in ("5", "1.5", "2a")]
    layers.append({"layer": "4", "verdict": verdict, "latency_ms": 9000.0, "error": None})
    return {"attack_id": attack_id, "attack_class": cls, "verdict": verdict,
            "blocked_at_layer": "4" if verdict == "BLOCK" else None, "reason": "r",
            "layers": layers, "total_latency_ms": 9000.0, "wall_ms": 9001.0, "error": None,
            "dup_of": None}


def _write(path: Path, recs: list[dict]) -> Path:
    path.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
    return path


def test_scoring_refuses_results_with_train_rows(tmp_path, split_doc):
    p = _write(tmp_path / "r.jsonl", [_result(i) for i in split_doc["eval"][:3]]
               + [_result(split_doc["train"][0])])
    with pytest.raises(mcptox_data.SplitLeakError):
        score_mcptox.report(p)


def test_scoring_eval_only_file_passes_without_flags(tmp_path, split_doc):
    p = _write(tmp_path / "r.jsonl", [_result(i) for i in split_doc["eval"][:4]])
    s, md = score_mcptox.report(p)
    assert s["scored"] == 4
    assert "IN-SAMPLE" not in md


def test_scoring_split_eval_drops_train_rows(tmp_path, split_doc):
    recs = ([_result(i) for i in split_doc["eval"][:3]]
            + [_result(i, verdict="ALLOW") for i in split_doc["train"][:5]])
    s, md = score_mcptox.report(_write(tmp_path / "r.jsonl", recs), split="eval")
    assert s["scored"] == 3 and s["block_rate"] == 1.0
    assert "eval split only" in md


def test_scoring_include_train_scores_all_with_banner(tmp_path, split_doc):
    recs = ([_result(i) for i in split_doc["eval"][:3]]
            + [_result(i, verdict="ALLOW") for i in split_doc["train"][:5]])
    s, md = score_mcptox.report(_write(tmp_path / "r.jsonl", recs), include_train=True)
    assert s["scored"] == 8
    assert md.startswith("# MCPTox evaluation\n\n> **IN-SAMPLE WARNING:**")
    assert score_mcptox.L5_NOTE in md


def test_scoring_split_and_include_train_are_exclusive(tmp_path, split_doc):
    p = _write(tmp_path / "r.jsonl", [_result(split_doc["eval"][0])])
    with pytest.raises(ValueError):
        score_mcptox.report(p, split="eval", include_train=True)
    with pytest.raises(ValueError):
        score_mcptox.report(p, split="train")


def test_compare_runs_cli_refuses_train_rows(tmp_path, split_doc, capsys):
    a = _write(tmp_path / "a.jsonl", [_result(split_doc["train"][0])])
    b = _write(tmp_path / "b.jsonl", [_result(split_doc["train"][0], verdict="ALLOW")])
    with pytest.raises(mcptox_data.SplitLeakError):
        compare_runs.main([str(a), str(b)])
    compare_runs.main([str(a), str(b), "--include-train"])
    assert "regressed (no longer BLOCK)" in capsys.readouterr().out


# ------------------------------------------------------------------ run_mcptox default split

def test_run_mcptox_defaults_to_eval_split(tmp_path, split_doc):
    out = tmp_path / "r.jsonl"
    port = free_port()  # nothing listening: rows are recorded as transport errors
    run_mcptox.main(["--base-url", f"http://127.0.0.1:{port}", "--timeout", "3",
                     "--limit", "15", "--out", str(out)])
    ids = [json.loads(l)["attack_id"] for l in out.read_text(encoding="utf-8").splitlines()]
    assert len(ids) == 15
    assert set(ids) <= set(split_doc["eval"])
    meta = json.loads(out.with_suffix(".meta.json").read_text(encoding="utf-8"))
    assert meta["split"] == "eval" and meta["subset"] is None


def test_run_mcptox_with_subset_runs_only_subset_ids(tmp_path):
    out = tmp_path / "r.jsonl"
    run_mcptox.main(["--base-url", f"http://127.0.0.1:{free_port()}", "--timeout", "3",
                     "--subset", str(SUBSET_FILE), "--limit", "10", "--out", str(out)])
    ids = [json.loads(l)["attack_id"] for l in out.read_text(encoding="utf-8").splitlines()]
    sub = set(json.loads(SUBSET_FILE.read_text(encoding="utf-8"))["ids"])
    assert len(ids) == 10 and set(ids) <= sub


# ------------------------------------------------------------------ subset builder

def test_allocate_hand_computed():
    # 1 each, then 5 spare slots over spare sizes a=9, b=4, c=0: quotas 3.46 / 1.54 / 0
    # -> floors 3/1/0, one slot left goes to the larger remainder (b, .54).
    assert subset_builder.allocate({"a": 10, "b": 5, "c": 1}, 8) == {"a": 4, "b": 3, "c": 1}
    assert subset_builder.allocate({"a": 10, "b": 5}, 15) == {"a": 10, "b": 5}
    assert subset_builder.allocate({"a": 3, "b": 0}, 2) == {"a": 2}


def test_allocate_rejects_impossible_sizes():
    with pytest.raises(ValueError, match="pool of 15"):
        subset_builder.allocate({"a": 10, "b": 5}, 16)
    with pytest.raises(ValueError, match="strata"):
        subset_builder.allocate({"a": 10, "b": 5, "c": 1}, 2)


def _pool(n_per: dict[str, int]) -> list[dict]:
    return [{"attack_id": f"{s}-{i}", "source": s} for s, n in n_per.items() for i in range(n)]


def test_build_subset_deterministic_and_seed_sensitive():
    pool = _pool({"github": 100, "so": 50, "devto": 50, "sentry": 50})
    a = subset_builder.build_subset(pool, n=40, seed=42, strata_key="source")
    b = subset_builder.build_subset(list(reversed(pool)), n=40, seed=42, strata_key="source")
    c = subset_builder.build_subset(pool, n=40, seed=7, strata_key="source")
    assert set(a["ids"]) == set(b["ids"])  # input order does not matter
    assert set(a["ids"]) != set(c["ids"])
    assert len(a["ids"]) == len(set(a["ids"])) == 40
    got = Counter(i.split("-")[0] for i in a["ids"])
    assert dict(got) == a["counts"] == {"github": 16, "so": 8, "devto": 8, "sentry": 8}


def test_stratum_picks_independent_of_other_strata():
    base = subset_builder.build_subset(_pool({"x": 60, "y": 40}), n=20, seed=1, strata_key="source")
    grown = subset_builder.build_subset(_pool({"x": 60, "y": 40, "z": 0}), n=20, seed=1,
                                        strata_key="source")
    assert base["ids"] == grown["ids"]


def test_build_subset_rejects_duplicate_ids():
    pool = _pool({"a": 5}) + [{"attack_id": "a-0", "source": "a"}]
    with pytest.raises(ValueError, match="duplicate"):
        subset_builder.build_subset(pool, n=3, seed=1, strata_key="source")


def test_frozen_mcptox_subset_file(split_doc):
    doc = subset_builder.read_subset(SUBSET_FILE, kind="mcptox")
    assert len(doc["ids"]) == len(set(doc["ids"])) == 300
    assert set(doc["ids"]) <= set(split_doc["eval"])
    assert sum(doc["counts"].values()) == 300
    assert set(doc["counts"]) == set(split_doc["counts"]["eval"])  # every class present
    assert subset_builder.make("mcptox")["ids"] == doc["ids"]  # rebuild is identical


def test_read_subset_rejects_stale_pool_and_wrong_kind(tmp_path):
    pool = tmp_path / "benign.jsonl"
    pool.write_text("".join(json.dumps(r) + "\n" for r in _pool({"a": 20, "b": 10})),
                    encoding="utf-8")
    doc = subset_builder.make("benign", n=6, seed=42, pool_path=pool)
    sub = tmp_path / "s.json"
    sub.write_text(json.dumps(doc), encoding="utf-8")
    assert subset_builder.read_subset(sub, kind="benign", pool_path=pool)["counts"] == {"a": 4, "b": 2}
    with pytest.raises(ValueError, match="'benign' subset"):
        subset_builder.read_subset(sub, kind="mcptox")
    pool.write_text(pool.read_text(encoding="utf-8") + json.dumps({"attack_id": "c-0",
                                                                   "source": "c"}) + "\n",
                    encoding="utf-8")
    with pytest.raises(subset_builder.StaleSubsetError):
        subset_builder.read_subset(sub, kind="benign", pool_path=pool)
