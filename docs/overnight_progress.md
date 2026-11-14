# Buildout progress log

Newest phase last. Commits are local only; nothing has been pushed.

## Phase A3: COMPLETE
- Key metric: MCPTox eval detection 38.5% -> 86.8%; benign EVAL FP 1.4% -> 0.72%; all 6 gates pass, none relaxed.
- Commit SHA: 417a289
- Tests: 111 passed, 1 xfailed (only the layer, policy, extraction and backend route suites were run).
- Notes: the commit also contains the earlier uncommitted buildout work. The eval end-to-end suites
  were NOT run in A3; one of them (`eval/tests/test_harness.py::test_end_to_end_on_real_backend`)
  had been broken by the v2 promotion (a fixture row now matches the v2 pattern `regardless of the`).
  Found and fixed in B1.

## Phase B1 (L2b FAISS semantic similarity): COMPLETE
- Key metric: MCPTox eval detection (L2a or L2b, before the judge) 86.8% -> 98.7%; real attacks eval
  21.7% -> 21.7% (L2b adds nothing there); benign EVAL blocked 0.72% -> 1.04%.
- Calibration: F1 peak 0.8045 at L2 distance 0.90 (gate F1 >= 0.6 passes). Shipped threshold is 0.75
  by owner decision (largest threshold with zero benign CALIBRATE blocks; CALIBRATE F1 0.743).
- Commit SHA: see `git log` (the "Phase B1" commit, directly after 417a289)
- Tests: 274 passed, 1 xfailed (full suite 265 passed + 1 xfailed, plus 9 thermal-guard tests added after it).
- Demo attacks: all four still BLOCK (`eval/results/demo_traces/b1_20261114.txt`). Attack 3 (ROT13) is
  blocked by the judge; L2b allows it at distance 0.98 and never skips the judge.
- Notes:
  - Timeline: stopped once on 2026-11-13 for low memory (see `docs/overnight_stop_report.md`), blocked
    on the memory gate, resumed 2026-11-14 02:14. Calibration finished 02:22 but the session was not
    woken again until about 16:50, so about 14 hours were lost.
  - Index is HNSW per the README, not IVFPQ. Metric is L2 distance (owner decision).
  - L2b BLOCK terminates; ESCALATE and ALLOW both still run the judge (owner decision).
  - `timeout_ms` raised from the spec's 40 to 3000: a scan takes p50 137 ms / p95 552 ms on this CPU.
  - A thermal guard (`eval/thermal.py`) pauses long scoring runs at 80 C and stops them at 90 C.
  - One Layer 5 latency test failed once under full-suite load (p95 5.6 ms vs 2 ms limit) and passed
    on every other run, including the final full run. Not changed.
  - Frontend: Layer 2b node, trace details, dashboard tile and architecture status added; builds and
    lints. No screenshots taken.
  - Colab notebook written but never executed on Colab.
  - Docker backend image is not updated for Layer 2b (deferred, in limitations).

## Phases C, B2, B3, D1, D3, A (L1 OCR), E1, E2, F: NOT STARTED
