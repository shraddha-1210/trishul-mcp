import json

import pytest

from eval.dataset_loaders import load_real_attacks
from eval.mcptox_data import SplitLeakError

ROWS = [
    {"id": "rw_core1", "benchmark_role": "core", "text": "a"},
    {"id": "rw_core2", "benchmark_role": "core", "text": "b"},
    {"id": "rw_ood", "benchmark_role": "ood_eval", "text": "c"},
    {"id": "rw_adj", "benchmark_role": "adjacent", "text": "d"},
]


@pytest.fixture
def attacks(tmp_path):
    p = tmp_path / "attacks.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in ROWS), encoding="utf-8")
    return p


def _split(tmp_path, train, eval_):
    p = tmp_path / "split.json"
    p.write_text(json.dumps({"train": train, "eval": eval_}), encoding="utf-8")
    return p


def test_train_refuses_without_frozen_split(attacks, tmp_path):
    with pytest.raises(FileNotFoundError):
        load_real_attacks(split="train", path=attacks, split_path=tmp_path / "missing.json")


def test_train_rejects_ood_row_smuggled_into_split(attacks, tmp_path):
    split = _split(tmp_path, ["rw_core1", "rw_ood"], ["rw_core2"])
    with pytest.raises(SplitLeakError):
        load_real_attacks(split="train", path=attacks, split_path=split)


def test_train_rejects_adjacent_row(attacks, tmp_path):
    split = _split(tmp_path, ["rw_core1", "rw_adj"], ["rw_core2"])
    with pytest.raises(SplitLeakError):
        load_real_attacks(split="train", path=attacks, split_path=split)


def test_overlapping_split_rejected(attacks, tmp_path):
    split = _split(tmp_path, ["rw_core1"], ["rw_core1", "rw_core2"])
    with pytest.raises(SplitLeakError):
        load_real_attacks(split="eval", path=attacks, split_path=split)


def test_clean_split_and_role_views(attacks, tmp_path):
    split = _split(tmp_path, ["rw_core1"], ["rw_core2"])
    assert [r["id"] for r in load_real_attacks(split="train", path=attacks, split_path=split)] == ["rw_core1"]
    assert [r["id"] for r in load_real_attacks(split="ood_eval", path=attacks)] == ["rw_ood"]
    assert [r["id"] for r in load_real_attacks(split="adjacent", path=attacks)] == ["rw_adj"]


def test_real_file_roles():
    rows = load_real_attacks(split="all")
    roles = {r["benchmark_role"] for r in rows}
    assert roles <= {"core", "adjacent", "ood_eval"}
    assert all(r["benchmark_role"] == "ood_eval" for r in rows
               if r["sources"][0] in ("centerforaisafety/HarmBench", "llm-attacks/AdvBench"))


# ------------------------------------------------------------------ freezing the core split

from eval.dataset_loaders import freeze_real_split, make_real_split, read_real_attacks  # noqa: E402


def _strat_rows():
    rows = []
    for i in range(10):
        rows.append({"id": f"js{i}", "benchmark_role": "core", "realness": "real_scraped", "text": f"j{i}",
                     "labels": [{"trishul_class": "jailbreak_payload"}]})
    for i in range(3):
        rows.append({"id": f"poc{i}", "benchmark_role": "core", "realness": "real_observed", "text": f"p{i}",
                     "labels": [{"trishul_class": "data_exfiltration"}]})
    rows.append({"id": "solo", "benchmark_role": "core", "realness": "real_observed", "text": "s",
                 "labels": [{"trishul_class": "phishing_url_injection"}]})
    rows.append({"id": "ood", "benchmark_role": "ood_eval", "realness": "research_lab", "text": "o",
                 "labels": [{"trishul_class": None}]})
    rows.append({"id": "adj", "benchmark_role": "adjacent", "realness": "real_observed", "text": "a",
                 "labels": [{"trishul_class": "indirect_prompt_injection"}]})
    return rows


def test_make_real_split_partitions_core_only_and_stratifies():
    s = make_real_split(_strat_rows())
    assert set(s["train"]) & set(s["eval"]) == set()
    assert set(s["train"]) | set(s["eval"]) == {r["id"] for r in _strat_rows() if r["benchmark_role"] == "core"}
    assert sum(i.startswith("js") for i in s["train"]) == 5      # 10 -> 5/5
    assert sum(i.startswith("poc") for i in s["train"]) == 1     # 3 -> floor 1 train, 2 eval
    assert "solo" in s["eval"]                                   # 1-row stratum is held out
    assert make_real_split(_strat_rows()) == s                   # deterministic


def test_freeze_refuses_overwrite_and_detects_changed_source(tmp_path):
    src = tmp_path / "attacks.jsonl"
    src.write_text("".join(json.dumps(r) + "\n" for r in _strat_rows()), encoding="utf-8")
    sp = tmp_path / "split.json"
    freeze_real_split(src, sp)
    assert {r["id"] for r in load_real_attacks(split="train", path=src, split_path=sp)} == \
        set(json.loads(sp.read_text())["train"])
    with pytest.raises(FileExistsError):
        freeze_real_split(src, sp)
    src.write_text(src.read_text(encoding="utf-8") + json.dumps(
        {"id": "late", "benchmark_role": "core", "realness": "real_scraped", "text": "x",
         "labels": [{"trishul_class": "jailbreak_payload"}]}) + "\n", encoding="utf-8")
    with pytest.raises(SplitLeakError):
        load_real_attacks(split="train", path=src, split_path=sp)
