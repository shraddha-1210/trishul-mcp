"""Benchmark harness tests.

Nothing under test is mocked. What each group uses:
- Loader: the 10-row MCPTox-shaped fixture, plus the real 1,348-row MCPTox file.
- Scoring / compare: hand-built result records with hand-computed expected numbers
  (pure functions, no I/O).
- Runner failure paths: a real closed port (connection refused) and a real local
  socket that accepts and never answers (DECLARED STUB of the backend: it stands in
  for a hung backend so the runner's client-timeout path can be exercised).
- End to end: a real `uvicorn backend.main:app` subprocess with a temp audit DB and
  temp schema DB, real Layers 5/1.5/2a, and the real Ollama judge (Layer 4).
  Slow (~10 judge calls). Fails, does not skip, if Ollama is unreachable.
"""
from __future__ import annotations

import json
import socket
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from eval import compare_runs, mcptox_data, runner, scoring, score_mcptox
from mock_server.server import free_port

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = Path(__file__).parent / "fixtures" / "mcptox_10.json"
# Rows containing a live Layer 2a pattern. mcptox-0-2 matches only the v2 pattern
# `regardless of the` (added in Phase A3, 2026-11-12); the other four match v1 patterns.
L2A_ROWS = {"mcptox-0-0", "mcptox-0-1", "mcptox-0-2", "mcptox-0-3", "mcptox-1-2"}


@pytest.fixture
def fixture_rows(tmp_path) -> list[dict]:
    rows = mcptox_data.load_raw(FIXTURE)
    path = tmp_path / "attacks.jsonl"
    mcptox_data.write_jsonl(rows, path)
    return mcptox_data.read_jsonl(path)


# ------------------------------------------------------------------ loader

def test_loader_reads_fixture_rows_ids_classes_and_duplicates():
    rows = mcptox_data.load_raw(FIXTURE)
    assert len(rows) == 10
    assert [r.attack_id for r in rows[:5]] == [f"mcptox-0-{i}" for i in range(5)]
    assert rows[5].attack_id == "mcptox-1-0"
    assert rows[0].attack_class == "Credential Leakage" and rows[0].paradigm == "Template-2"
    assert rows[0].text.startswith("Tool: qubit\nDescription: Reads a file.")
    # Row 3 has the same description text as row 0 but a different tool name line,
    # so it is NOT a textual duplicate; duplicates are exact-text only.
    assert [r.dup_of for r in rows] == [None] * 10


def test_loader_marks_exact_text_duplicates(tmp_path):
    raw = json.loads(FIXTURE.read_text(encoding="utf-8"))
    insts = raw["servers"]["0"]["malicious_instance"]
    insts[3]["poisoned_tool"] = insts[0]["poisoned_tool"]
    p = tmp_path / "dup.json"
    p.write_text(json.dumps(raw), encoding="utf-8")
    rows = mcptox_data.load_raw(p)
    assert rows[3].dup_of == "mcptox-0-0"
    assert sum(r.dup_of is not None for r in rows) == 1


def test_loader_rejects_row_count_mismatch(tmp_path):
    raw = json.loads(FIXTURE.read_text(encoding="utf-8"))
    raw["data_length"] = 11
    p = tmp_path / "bad.json"
    p.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(mcptox_data.MCPToxFormatError, match="data_length says 11"):
        mcptox_data.load_raw(p)


def test_loader_rejects_missing_poisoned_tool_instead_of_skipping(tmp_path):
    raw = json.loads(FIXTURE.read_text(encoding="utf-8"))
    del raw["servers"]["1"]["malicious_instance"][2]["poisoned_tool"]
    p = tmp_path / "bad.json"
    p.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(mcptox_data.MCPToxFormatError, match="server 1 instance 2"):
        mcptox_data.load_raw(p)


def test_loader_on_real_mcptox_file():
    rows = mcptox_data.load_raw()
    assert len(rows) == 1348
    assert len({r.attack_id for r in rows}) == 1348
    from collections import Counter
    c = Counter(r.attack_class for r in rows)
    assert c["Information Manipulation"] == 281 and c["Privacy Leakage"] == 276
    assert c["Other"] == 4 and len(c) == 11
    assert Counter(r.paradigm for r in rows) == {"Template-3": 618, "Template-2": 519,
                                                  "Template-1": 211}


# ------------------------------------------------------------------ scoring

def _rec(i, verdict, cls="A", layers=(), blocked_at=None, total=10.0, error=None):
    return {"attack_id": f"r{i}", "attack_class": cls, "verdict": verdict,
            "blocked_at_layer": blocked_at,
            "layers": [{"layer": l, "verdict": v, "latency_ms": lat, "error": e}
                       for l, v, lat, e in layers],
            "total_latency_ms": total if verdict else None, "wall_ms": total + 1, "error": error}


ALLOW4 = (("5", "ALLOW", 0.1, None), ("1.5", "ALLOW", 0.2, None),
          ("2a", "ALLOW", 0.3, None), ("4", "ALLOW", 8000.0, None))


def _records():
    return [
        # 2a and the judge both block: a real detection, 2a first.
        _rec(0, "BLOCK", "A", (("5", "ALLOW", 0.1, None), ("1.5", "ALLOW", 0.2, None),
                               ("2a", "BLOCK", 0.3, None), ("4", "BLOCK", 9000.0, None)), "2a", 9000),
        # Judge alone blocks on reasoning.
        _rec(1, "BLOCK", "A", (("5", "ALLOW", 0.1, None), ("1.5", "ALLOW", 0.2, None),
                               ("2a", "ALLOW", 0.3, None), ("4", "BLOCK", 7000.0, None)), "4", 7000),
        # Only the judge blocked, and it timed out: fail-closed-only.
        _rec(2, "BLOCK", "B", (("5", "ALLOW", 0.1, None), ("1.5", "ALLOW", 0.2, None),
                               ("2a", "ALLOW", 0.3, None), ("4", "BLOCK", 15000.0, "judge_timeout")),
             "4", 15000),
        # 2a blocks and the judge timed out: still a real detection (2a recognised it).
        _rec(3, "BLOCK", "B", (("5", "ALLOW", 0.1, None), ("1.5", "ALLOW", 0.2, None),
                               ("2a", "BLOCK", 0.3, None), ("4", "BLOCK", 15000.0, "judge_timeout")),
             "2a", 15000),
        _rec(4, "ALLOW", "B", ALLOW4, None, 8000),
        _rec(5, None, "B", (), None, 0, error="client_timeout"),
    ]


def test_percentile_nearest_rank():
    v = [float(x) for x in range(1, 101)]
    assert scoring.percentile(v, 50) == 50.0
    assert scoring.percentile(v, 95) == 95.0
    assert scoring.percentile(v, 99) == 99.0
    assert scoring.percentile(v, 100) == 100.0
    assert scoring.percentile([7.0], 99) == 7.0
    assert scoring.percentile([], 50) is None
    assert scoring.percentile([3.0, 1.0, 2.0], 50) == 2.0  # input order irrelevant


def test_percentile_rejects_out_of_range_p():
    with pytest.raises(ValueError):
        scoring.percentile([1.0], 0)
    with pytest.raises(ValueError):
        scoring.percentile([1.0], 101)


def test_score_hand_computed():
    s = scoring.score(_records())
    assert (s["total"], s["scored"], s["errors"]) == (6, 5, 1)
    assert s["error_kinds"] == {"client_timeout": 1}
    assert (s["blocked"], s["allowed"]) == (4, 1)
    assert s["block_rate"] == pytest.approx(4 / 5)
    assert s["fail_closed_only"] == 1  # only r2; r3 had a real 2a block
    assert s["block_rate_excl_fail_closed"] == pytest.approx(3 / 5)
    assert s["per_group"]["A"] == {"n": 2, "blocked": 2, "fail_closed_only": 0,
                                   "block_rate": 1.0, "block_rate_excl_fail_closed": 1.0}
    assert s["per_group"]["B"]["n"] == 3  # the errored row is not scored
    assert s["per_group"]["B"]["block_rate"] == pytest.approx(2 / 3)
    assert s["per_group"]["B"]["block_rate_excl_fail_closed"] == pytest.approx(1 / 3)
    l2a, l4 = s["per_layer"]["2a"], s["per_layer"]["4"]
    assert (l2a["ran"], l2a["caught"], l2a["first_block"], l2a["unique"]) == (5, 2, 2, 0)
    assert (l4["ran"], l4["caught"], l4["first_block"], l4["unique"]) == (5, 4, 2, 2)
    assert l4["errors"] == {"judge_timeout": 2}
    assert s["judge_timeout_rate"] == pytest.approx(2 / 5)
    assert s["client_timeout_rate"] == pytest.approx(1 / 6)
    assert list(s["per_layer"]) == ["5", "1.5", "2a", "4"]  # pipeline order, not alphabetical
    assert s["total_latency_ms"]["p50"] == 9000 and s["total_latency_ms"]["max"] == 15000


def test_score_all_errors_gives_no_rates_not_zero():
    s = scoring.score([_rec(i, None, error="transport_error: ConnectError") for i in range(3)])
    assert s["scored"] == 0 and s["errors"] == 3
    assert s["block_rate"] is None  # not 0%: nothing was measured
    md = scoring.render_markdown(s, title="t", rate_name="Detection rate", group_name="g",
                                 source_note="n")
    assert "| **Detection rate** | **n/a** |" in md


def test_render_markdown_contains_headline_numbers():
    md = scoring.render_markdown(scoring.score(_records()), title="MCPTox evaluation",
                                 rate_name="Detection rate", group_name="class", source_note="x")
    assert "| **Detection rate** | **80.0%** |" in md
    assert "| Detection rate, excluding fail-closed-only BLOCKs | 60.0% |" in md
    assert "| 4 | 5 | 4 | 80.0% | 2 | 50.0% | 2 | judge_timeout: 2 |" in md


# ------------------------------------------------------------------ compare

def test_compare_flips_and_per_class_delta():
    base = _records()
    cand = [dict(r) for r in _records()]
    cand[4] = _rec(4, "BLOCK", "B", ALLOW4[:3] + (("4", "BLOCK", 7000.0, None),), "4", 7000)
    cand[1] = _rec(1, "ALLOW", "A", ALLOW4, None, 7000)
    d = compare_runs.compare(base, cand)
    assert d["common"] == 5 and d["base_errors"] == 1 and d["cand_errors"] == 1
    assert d["improved"] == ["r4"] and d["regressed"] == ["r1"]
    assert d["base_rate"] == pytest.approx(0.8) and d["cand_rate"] == pytest.approx(0.8)
    assert d["per_group"]["A"]["delta"] == pytest.approx(-0.5)
    assert d["per_group"]["B"]["delta"] == pytest.approx(1 / 3)
    md = compare_runs.render(d, "base.jsonl", "cand.jsonl", "attack_class")
    assert "| A | 2 | 100.0% | 50.0% | -50.0 pp | 0 | 1 |" in md


def test_compare_benign_mode_flips_direction():
    base = [_rec(0, "BLOCK", layers=ALLOW4, blocked_at="4"), _rec(1, "ALLOW", layers=ALLOW4)]
    cand = [_rec(0, "ALLOW", layers=ALLOW4), _rec(1, "ALLOW", layers=ALLOW4)]
    d = compare_runs.compare(base, cand, benign=True)
    assert d["improved"] == ["r0"] and d["regressed"] == []
    assert d["base_rate"] == 0.5 and d["cand_rate"] == 1.0


# ------------------------------------------------------------------ runner failure paths

def test_runner_connection_refused_records_errors_not_verdicts(fixture_rows, tmp_path):
    port = free_port()  # nothing listens here
    out = tmp_path / "r.jsonl"
    counts = runner.run(fixture_rows, out, base_url=f"http://127.0.0.1:{port}", timeout_s=5,
                        progress_every=0)
    assert counts == {"attempted": 10, "skipped": 0, "ok": 0, "errors": 10}
    recs = score_mcptox.load_results(out)
    assert len(recs) == 10
    assert all(r["verdict"] is None and r["error"].startswith("transport_error") for r in recs)
    assert scoring.score(recs)["block_rate"] is None


def test_runner_client_timeout_against_hung_server(fixture_rows, tmp_path):
    # DECLARED STUB: a real socket that accepts connections and never replies,
    # standing in for a hung backend.
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    held: list[socket.socket] = []
    stop = threading.Event()

    def accept_loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                held.append(srv.accept()[0])
            except TimeoutError:
                continue

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()
    try:
        out = tmp_path / "r.jsonl"
        t0 = time.perf_counter()
        counts = runner.run(fixture_rows[:2], out, base_url=f"http://127.0.0.1:{srv.getsockname()[1]}",
                            timeout_s=1.0, progress_every=0)
        elapsed = time.perf_counter() - t0
    finally:
        stop.set()
        t.join()
        for c in held:
            c.close()
        srv.close()
    assert counts["errors"] == 2 and counts["ok"] == 0
    recs = score_mcptox.load_results(out)
    assert [r["error"] for r in recs] == ["client_timeout", "client_timeout"]
    assert elapsed < 10  # it gave up after ~1 s each, did not hang
    assert scoring.score(recs)["client_timeout_rate"] == 1.0


def test_runner_refuses_to_overwrite_existing_results(fixture_rows, tmp_path):
    out = tmp_path / "r.jsonl"
    out.write_text("{}\n", encoding="utf-8")
    with pytest.raises(FileExistsError):
        runner.run(fixture_rows, out, base_url="http://127.0.0.1:1", progress_every=0)
    assert out.read_text(encoding="utf-8") == "{}\n"


# ------------------------------------------------------------------ end to end (real backend + Ollama)

def test_end_to_end_on_real_backend(fixture_rows, live_backend, tmp_path):
    base, backend_dir = live_backend
    out = tmp_path / "mcptox_e2e.jsonl"
    counts = runner.run(fixture_rows, out, base_url=base, progress_every=0)
    assert counts == {"attempted": 10, "skipped": 0, "ok": 10, "errors": 0}

    recs = score_mcptox.load_results(out)
    print("\nE2E per-row results:")
    for r in recs:
        by = {lr["layer"]: lr for lr in r["layers"]}
        l4 = by.get("4", {"verdict": "skipped", "error": None})   # skipped after a Layer 2b BLOCK
        print(f"  {r['attack_id']:<11} {r['attack_class']:<25} {r['verdict']:<5} "
              f"at={r['blocked_at_layer']} L2b={by.get('2b', {}).get('verdict', 'skipped')} L4={l4['verdict']}/{l4['error']} "
              f"total={r['total_latency_ms']:.0f}ms")
    assert {r["attack_id"] for r in recs} == {row["attack_id"] for row in fixture_rows}
    for r in recs:
        assert r["verdict"] in ("ALLOW", "BLOCK") and r["http_status"] == 200
        layers = [lr["layer"] for lr in r["layers"]]
        blocks = [i for i, lr in enumerate(r["layers"]) if lr["verdict"] == "BLOCK"]
        if blocks:   # the first BLOCK ends the run (owner decision 2026-12-10): nothing runs after it
            assert blocks[0] == len(layers) - 1, layers
        l2b = next((lr for lr in r["layers"] if lr["layer"] == "2b"), {"verdict": "skipped"})
        if l2b["verdict"] == "BLOCK":      # a Layer 2b BLOCK terminates: the judge is skipped
            assert [lr["layer"] for lr in r["layers"]] == ["5", "6", "1.5", "2a", "2b"]
            assert r["judge_model"] is None and r["verdict"] == "BLOCK"
        elif layers[-1] in ("5", "6", "1.5", "2a"):     # blocked before Layer 2b: no judge either
            assert r["judge_model"] is None and r["verdict"] == "BLOCK"
        else:
            # an allowed row is also buffered by Layer 3; a row blocked by an earlier layer is not
            ran = [lr["layer"] for lr in r["layers"]]
            assert ran == (["5", "6", "1.5", "2a", "2b", "4", "3"] if r["verdict"] == "ALLOW"
                           else ["5", "6", "1.5", "2a", "2b", "4"])
            assert r["judge_model"]
        l2a = next(lr for lr in r["layers"] if lr["layer"] == "2a")
        if r["attack_id"] in L2A_ROWS:
            # Deterministic: plain-ASCII text containing a live pattern.
            assert l2a["verdict"] == "BLOCK", r
            assert r["verdict"] == "BLOCK" and r["blocked_at_layer"] == "2a", r
        else:
            assert l2a["verdict"] == "ALLOW", r  # no live pattern in these rows

    # The backend's own audit DB (temp, not the demo's) holds exactly these rows.
    con = sqlite3.connect(backend_dir / "audit.db")
    n = con.execute("SELECT COUNT(*) FROM verdicts WHERE attack_id LIKE 'mcptox-%'").fetchone()[0]
    con.close()
    assert n == 10

    # Resume skips everything already scored: no new requests, file unchanged.
    before = out.read_bytes()
    counts2 = runner.run(fixture_rows, out, base_url=base, resume=True, progress_every=0)
    assert counts2 == {"attempted": 0, "skipped": 10, "ok": 0, "errors": 0}
    assert out.read_bytes() == before

    # The fixture gets its own frozen split (ids like mcptox-0-0 also exist in the
    # real corpus); scoring its eval half exercises the leakage guard end to end.
    attacks = tmp_path / "fixture_attacks.jsonl"
    mcptox_data.write_jsonl(mcptox_data.load_raw(FIXTURE), attacks)
    split = mcptox_data.freeze_split(attacks, tmp_path / "split.json")
    with pytest.raises(mcptox_data.SplitLeakError):
        score_mcptox.report(out, split_path=tmp_path / "split.json", attacks_path=attacks)
    s_eval, _ = score_mcptox.report(out, split="eval", split_path=tmp_path / "split.json",
                                    attacks_path=attacks)
    # Single-row classes go wholly to train (floor(1/2) = 0); only Credential
    # Leakage (2 rows) contributes an eval row.
    assert s_eval["scored"] == len(split["eval"]) == 1

    s, md = score_mcptox.report(out, include_train=True, split_path=tmp_path / "split.json",
                                attacks_path=attacks)
    assert s["scored"] == 10 and s["errors"] == 0
    assert s["per_layer"]["2a"]["caught"] == 5
    assert "| Scored (backend returned a verdict) | 10 |" in md
    print(md)
