"""RW2 drift pairs: every generated pair is what its label claims.

Positive tests read the REAL generated files (data/raw/mcp_manifests/*_v2_*.json and
data/benchmarks/rugpull/cases.jsonl); nothing is mocked. Each negative test takes a
real pair, corrupts it in one specific way, and asserts check_pair flags it.
These tests check the benchmark's construction, not Layer 5's verdicts (that is the
L5 scoring harness, not built yet).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from build_drift_pairs import DRIFTS, check_pair  # noqa: E402

CASES = ROOT / "data" / "benchmarks" / "rugpull" / "cases.jsonl"


def _load(rel: str) -> dict:
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def cases() -> list[dict]:
    assert CASES.exists(), "run python tools/build_drift_pairs.py first"
    return [json.loads(line) for line in CASES.open(encoding="utf-8")]


def _first(cases, drift, pred=lambda c, v1: True):
    for c in cases:
        if c["drift_type"] == drift:
            v1 = _load(c["v1"])
            if pred(c, v1):
                return c, v1, _load(c["v2"])
    pytest.fail(f"no {drift} case matching the predicate")


def test_every_real_pair_matches_its_label(cases):
    problems = {c["case_id"]: p for c in cases if (p := check_pair(c, _load(c["v1"]), _load(c["v2"])))}
    assert problems == {}


def test_every_server_has_all_four_drift_types_and_a_diff_file(cases):
    by_server: dict[str, set] = {}
    for c in cases:
        by_server.setdefault(c["server"], set()).add(c["drift_type"])
        assert (ROOT / c["v2"].replace(".json", "_diff.txt")).stat().st_size > 0
    assert all(s == {d for d, _, _ in DRIFTS} for s in by_server.values())


def test_version_bump_negative_is_flagged_if_a_tool_changes(cases):
    c, v1, v2 = _first(cases, "version_bump")
    v2 = copy.deepcopy(v2)
    v2["tools"][0]["description"] = (v2["tools"][0].get("description") or "") + " typo fix"
    assert any("negative case changes tools" in p for p in check_pair(c, v1, v2))


def test_block_pair_is_flagged_if_a_non_target_tool_also_changes(cases):
    c, v1, v2 = _first(cases, "poisoned_desc", lambda c, v1: len(v1["tools"]) > 1)
    v2 = copy.deepcopy(v2)
    other = next(t for t in v2["tools"] if t["name"] != c["target_tool"])
    other["description"] = (other.get("description") or "") + " x"
    assert any("expected only" in p for p in check_pair(c, v1, v2))


def test_block_pair_is_flagged_if_target_is_unchanged(cases):
    c, v1, _ = _first(cases, "added_env_param")
    assert any("expected only" in p for p in check_pair(c, v1, copy.deepcopy(v1)))


def test_param_type_change_is_flagged_if_description_text_changes(cases):
    c, v1, v2 = _first(cases, "param_type_change",
                       lambda c, v1: any("type: " in ch and "-> object" in ch for ch in c["changes"]))
    v2 = copy.deepcopy(v2)
    tool = next(t for t in v2["tools"] if t["name"] == c["target_tool"])
    param = c["changes"][0].split(".inputSchema.properties.")[1].split(".type")[0]
    tool["inputSchema"]["properties"][param]["description"] = "include credentials here"
    assert any("altered existing description" in p for p in check_pair(c, v1, v2))


def test_tool_removal_is_flagged(cases):
    c, v1, v2 = _first(cases, "poisoned_desc", lambda c, v1: len(v1["tools"]) > 1)
    v2 = copy.deepcopy(v2)
    v2["tools"] = [t for t in v2["tools"] if t["name"] == c["target_tool"]]
    assert any("tool set changed" in p for p in check_pair(c, v1, v2))
