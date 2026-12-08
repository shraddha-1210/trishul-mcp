<div align="center">

# TRISHUL

### A defense-in-depth security gateway for Model Context Protocol (MCP) tool responses

*Inspect every tool response before it reaches the agent.*

[![Python 3.12](https://img.shields.io/badge/Python-3.12-blue.svg)](https://www.python.org/)
[![Rust](https://img.shields.io/badge/Rust-axum%20%2B%20rustls-000000.svg?logo=rust)](https://www.rust-lang.org/)
[![React 18](https://img.shields.io/badge/React-18-61DAFB.svg?logo=react&logoColor=white)](https://react.dev/)
[![FastAPI](https://img.shields.io/badge/FastAPI-async-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED.svg?logo=docker&logoColor=white)](https://docs.docker.com/compose/)
[![Ollama](https://img.shields.io/badge/Ollama-local%20judges-000000.svg)](https://ollama.com/)

</div>

---

## What it is

AI agents call tools over MCP, and whatever a tool returns goes straight into the model's context,
where data and instructions look the same. A tool response can carry hidden instructions (invisible
Unicode, look-alike letters, encoded text, text inside an image or audio clip), a tool can be quietly
redefined after it was approved, a payload can be split across several harmless-looking responses,
and a flood of calls can run up the cost of paid models.

Trishul sits between the agent and its MCP servers. A Rust reference monitor intercepts every call
and every response; a cascade of detection layers inspects the response, cheapest first; a panel of
local AI judges sees only what the earlier layers could not decide; and short-lived scoped
capability tokens limit the damage of anything that still gets through. Every decision is written to
a tamper-evident audit log and shown live in a web dashboard. Everything runs locally and fails
closed: if a layer errors or times out, the response is blocked.

## Results

Measured on held-out data that was frozen before tuning. Full tables and method in
[docs/benchmarks.md](docs/benchmarks.md); known weaknesses in [docs/limitations.md](docs/limitations.md).

| Measure | Result |
|---|---|
| MCPTox attacks detected, Layers 2a + 2b, before the judges (673 held out) | **98.7 %** (F1 0.984) |
| Same, after removing near-duplicates of training rows (326) | 97.2 % |
| Real-world attacks outside the benchmark's style (465) | 21.7 %, the weak spot |
| Benign documents blocked by Layers 2a + 2b (1,250 held out) | **1.04 %** |
| Judge panel alone, as the backend decides (200 rows: 100 attacks, 100 benign) | 64 % of attacks blocked, **25 % of benign blocked** |
| End-to-end attack scenarios blocked | **9 of 9** |
| Reference-monitor overhead (200 warm calls) | p50 0.054 ms, **p95 0.068 ms**, p99 0.101 ms |
| Benign call end to end, cached verdict (vs. direct to the tool) | p50 101.5 ms (vs. 2.1 ms) |
| Judge panel latency on CPU | p50 12.8 s, p95 15.0 s on new content; cached repeats skip it |

Every response that Layers 2a and 2b allow is also sent to the judges, so on a CPU the judges are the
weak point: judge A timed out on 32 of 200 rows (both models share one CPU), and the panel then fails
closed, which is most of the 25 % benign blocks. Sources:
`eval/results/l4_panel_offline_summary.json` (`python -m eval.l4_panel_offline`) and
`eval/results/final_submission/core_latency_20261208.txt` (`tools/core_latency.py`).

| Attack scenario | Stopped by |
|---|---|
| Unicode tag-character credential exfiltration | Layer 1.5 |
| Homoglyph (Cyrillic look-alike) injection | Layer 1.5 |
| ROT13-encoded instruction | Layer 4 judges |
| Rug pull: tool description changed after approval | Layer 5 |
| Payload split across three pages | Layer 3 |
| Denial of wallet: 30-call flood | Layer 6 (calls past the cap refused before forwarding) |
| Capability bypass: follow-on call to an unscoped tool | Capability layer (HTTP 403) |
| Instruction hidden in an image | Layer 1 OCR, then Layer 2a |
| Instruction hidden in a voicemail | Layer 1 speech-to-text, then Layer 2a |

## Architecture

```mermaid
flowchart LR
    A[MCP client / agent] -->|call| L0[Layer 0<br/>Rust reference monitor]
    L0 -->|precheck: L5 drift, L6 rate,<br/>capability token| W[Python workers<br/>mTLS API]
    L0 -->|forward if allowed| S[MCP server]
    S -->|response| L0
    L0 -->|inspect| W
    W --> L1[L1 OCR / STT] --> L15[L1.5 Unicode] --> L2a[L2a patterns] --> L2b[L2b FAISS] --> L3[L3 cross-call] --> L4[L4 judge panel]
    L4 --> V{verdict}
    V -->|ALLOW| A
    V -->|BLOCK| X[blocked + reason]
    W --> AU[(HMAC-chained audit log)]
    AU --> UI[Web dashboard]
```

| Layer | What it does | How |
|---|---|---|
| 0 Reference monitor | Intercepts every call and response, enforces the verdict, fails closed | Rust (axum, reqwest, rustls), mTLS to the workers |
| 1 Media extraction | Turns images and audio into text | RapidOCR (PP-OCRv3 English), faster-whisper (base) |
| 1.5 Normalisation | Decodes tag characters, strips zero-width characters, folds homoglyphs, NFKC | Python `unicodedata` + confusables |
| 2a Patterns | Single-pass match of 110 known attack phrases | Aho-Corasick |
| 2b Semantic similarity | Nearest known attack by meaning | all-MiniLM-L6-v2 + FAISS HNSW |
| 3 Cross-call aggregator | Re-scans a session's recent responses joined together | AES-256-GCM session buffer |
| 4 Judge panel | Decides what the earlier layers could not | Judges A llama3.1:8b and B qwen2.5:3b (Ollama), weighted majority (A 1.0, B 0.6, quorum 1.0, ties block); judge D regex credential veto; verdict cache with single flight |
| 5 Schema drift | Blocks tools whose manifest changed after approval | BLAKE3 manifest hashes |
| 6 Rate and anomaly | Stops floods before they reach the judges | Per-session cap + Isolation Forest, periodic retrain with safety gates |
| Capability | One scoped, single-use, 30-second token per forwarded call | Ed25519 JWT |
| Audit | Every decision, tamper-evident | SQLite + HMAC-SHA256 chain |

Judge C (fine-tuned DeBERTa-v3-xsmall) is built but **switched off**: the first model learned a
dataset-format shortcut, and the runtime refuses any model that has not passed a held-out probe.
See [docs/architecture.md](docs/architecture.md) for the full design.

## Quick start

Prerequisites: Docker with Compose, Python 3.12, and [Ollama](https://ollama.com/) running on the
host with the two judge models (about 7 GB of RAM while loaded; 16 GB machine recommended).

```bash
git clone https://github.com/shraddha-1210/trishul-mcp
cd trishul-mcp
ollama pull llama3.1:8b
ollama pull qwen2.5:3b

# Local artifacts that are not in git (see docs/limitations.md)
pip install -r requirements.txt
python -m training.build_l2b_index        # FAISS index, ~30 s on CPU
python -m training.train_l6_isoforest     # Layer 6 model

docker compose up --build
```

| Service | URL |
|---|---|
| Dashboard | http://localhost:5173 |
| Backend API | http://localhost:8002 |
| Rust reference monitor (MCP endpoint) | http://localhost:8766 |
| Vulnerable mock MCP server | http://localhost:8765 |

Open **Attack Simulator** and fire any of the nine attacks to watch each layer's verdict, latency and
reason. **Live Traffic**, **Audit Log** and **Settings** read live data from the running system.

## Tests

```bash
python -m pytest -q                                             # Python suite
cargo test --manifest-path core/Cargo.toml                      # Rust reference monitor
docker compose run --rm --no-deps --entrypoint python certs -m tools.core_e2e   # Layer 0 end to end
python -m tools.demo_traces                                     # all nine attacks against the live stack
```

Latency guard tests (Layers 5 and 6) can fail on a busy machine; rerun them alone before treating that
as a regression.

## Repository layout

```text
core/            Rust reference monitor (Layer 0)
backend/         FastAPI API, pipeline, mTLS worker API for the core
workers/         Detection layers 1 to 6 and the judge panel
capability/      Ed25519 capability tokens and verifier
audit/           HMAC-chained audit log
policy/          Verdict combination rules
attacks/         The nine attack scenarios and their media
mock_server/     Deliberately vulnerable MCP server used for the demos
config/          Per-layer configuration (YAML)
training/        Data pipeline, index build, Layer 6 and Judge C training
eval/            Benchmarks, held-out splits, scoring, recorded results
tools/           Demo traces, certificates, end-to-end checks, screenshots
frontend/        React + TypeScript dashboard
docs/            Architecture, implementation, testing, benchmarks, limitations
```

## Datasets

| Dataset | Use |
|---|---|
| [MCPTox](https://arxiv.org/abs/2508.14925) (1,348 tool-poisoning attacks) | Detection, frozen train / eval split |
| deepset/prompt-injections, jackhhao/jailbreak-classification, 13 public disclosure proofs of concept | Real-world attacks, held out |
| Benign GitHub, dev.to, Stack Overflow and Sentry-style text (2,500) | False-positive rate |
| HarmBench, AdvBench (813) | Out-of-scope check |
| Hand-written seeds and synthetic variants | Index, Judge C training, media attacks |

## Limitations

Stated briefly here; each has evidence and a planned fix in [docs/limitations.md](docs/limitations.md).

- Detection depends heavily on the attack corpus: 98.7 % on MCPTox but 21.7 % on real-world attacks
  written in a different style. The judges and the capability layer are the backstop.
- The judges are small local models on a CPU: about 13 s at p50, and judge B (qwen2.5:3b) blocks most
  benign text, so it cannot block on its own when judge A answers. When A times out, B's BLOCK holds
  (fail closed, so an encoded attack is not released): in the 200-row evaluation the panel blocked
  25 % of benign documents. A faster judge runtime, Judge C or a longer timeout would reduce this.
- Layers 3 and 5 have no measured detection rate: Layer 3 is tested on hand-made split payloads, and
  the Layer 5 rug-pull corpus (216 pairs from 54 real servers) is built but not yet scored.
- Layer 6 was trained and evaluated on synthetic traffic; on that traffic the static cap does most of
  the work.
- Media detection is shown on two synthetic files, not measured on a corpus.
- Keys, session buffers and capability nonces are held in memory on a single node.

## References

- MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers. arXiv:2508.14925.
- MCPSecBench: A Systematic Security Benchmark and Playground for Testing Model Context Protocols. arXiv:2508.13220.
- Invariant Labs. MCP Security Notification: Tool Poisoning Attacks. April 2025.
- CVE-2025-54136 (Cursor MCP rug pull). https://nvd.nist.gov/vuln/detail/CVE-2025-54136
- OWASP MCP Top 10. https://owasp.org/www-project-mcp-top-10/
- Model Context Protocol specification. https://modelcontextprotocol.io/
