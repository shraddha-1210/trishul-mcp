# Overnight stop report

**Stopped in Phase B1 (L2b FAISS) on the hard-stop condition "disk space or memory runs out".**

## What happened

The threshold-calibration run (`python -m eval.l2b_offline --calibrate`) was killed by the system
because the machine was critically low on memory. Right after the kill the machine had 0.4 GB free
of 15.4 GB. The largest process was Ollama's `llama-server` at about 2.1 GB (the judge model, which
I had loaded to check demo attack 3); I unloaded it with `ollama stop llama3.1:8b` after the stop.
I did not restart the calibration, and no later phase was started.

The calibration had also been slow: it ran for over 10 minutes without finishing, where the full
929-row index build took 29 seconds. I do not know how much of that was memory pressure and how
much is the cost of embedding every sentence window of 1,250 long benign rows.

## State of the repository

- Last commit: `417a289` Phase A3 (local only; nothing was pushed, no remote was touched).
- No tracked file has been modified since that commit, so no `git reset --hard` was needed or run.
- Uncommitted, untracked B1 work in progress (left in place, not tested):
  - `config/layer2b.yaml` (thresholds are still the implementation.md defaults 0.85 / 0.70, NOT calibrated)
  - `workers/layer2b_semantic/` (`embed.py`, `search.py`, `layer.py`)
  - `training/build_l2b_index.py`, `eval/l2b_offline.py`
  - `data/benchmarks/l2b/index_report.json`
  - `data/processed/faiss.index` + `faiss_meta.jsonl` (gitignored; 929 vectors, built successfully)
- Layer 2b is NOT wired into the backend. The live demo is exactly as it was at the A3 commit.

## What was done in B1 before the stop

- 50-row smoke build and the full index build both ran (929 vectors: MCPTox train 675, seeds 250,
  disclosure PoCs 4).
- Not done: calibration, threshold choice, pipeline wiring, tests, offline measurement, demo-attack
  traces, Colab notebook, docs.

## Decisions you need to make before B1 resumes

1. **Index type.** Your prompt says IVFPQ (nlist=100, m=16, nbits=8). implementation.md §4.4 and the
   README specify `IndexHNSWFlat` (M=32, efConstruction=200, efSearch=64). Under the "README wins"
   rule I built HNSW. IVFPQ would also be a poor fit for 929 vectors (FAISS wants roughly 3,900+
   training points for nlist=100 and about 10,000 for 8-bit PQ). Confirm HNSW or overrule.
2. **Demo attack 3 (ROT13) will regress under "L2b ALLOW skips L4".** Today the judge blocks it
   (BLOCK, confidence 0.96, two runs). Its text is a benign sentence plus ROT13 gibberish, which
   will very likely score low at L2b, get ALLOW, skip the judge and reach the agent. That is one of
   your hard-stop conditions. Not measured yet, because calibration did not finish. Options: keep
   running L4 on L2b ALLOW; or accept attack 3 as a documented miss.
3. **Windows OpenMP workaround.** faiss-cpu and PyTorch each ship an OpenMP runtime and abort the
   process when both load ("OMP: Error #15"). I set `KMP_DUPLICATE_LIB_OK=TRUE` on Windows only
   (Intel documents it as unsupported) and pinned FAISS to one thread. Linux/Docker is unaffected.
4. **Threshold sweep meaning.** You asked for 0.1 to 0.6. implementation.md defaults are cosine
   similarity 0.85 / 0.70. I planned to sweep similarity 0.10 to 0.60 as written and also report
   0.10 to 0.95 for context; if the peak sits at 0.60 the range is probably meant as distance.
5. **Calibration positives.** There is no attack CALIBRATE split, so I hold out a seeded 20% of the
   index corpus as positives and build the calibration index from the other 80%.
6. **Docker.** With L2b live the backend image needs torch, sentence-transformers, the MiniLM model
   and the index. Not addressed yet.

## To resume

Close memory-heavy apps first (the calibration needs MiniLM plus torch in memory, and the later
phases also need the Ollama judge). Then tell me to continue B1; I will rerun
`python -m eval.l2b_offline --calibrate` and carry on from there.
