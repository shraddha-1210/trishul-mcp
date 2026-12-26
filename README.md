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
a tamper-evident audit log and shown live in a web dashboard. Everything runs locally and is built to
fail closed: errors and timeouts end in a BLOCK, with one exception in the judge panel
([how the judges decide](#5-how-the-judges-decide)).

**Contents:** [Results](#results) · [Where it sits](#where-trishul-sits) · [Architecture](#architecture) · [Step by step](#how-it-works-step-by-step) · [Screenshots](#screenshots) · [Uses](#where-it-can-be-used) · [Quick start](#quick-start) · [Tests](#tests) · [Limitations](#limitations) · [Future scope](#future-scope)

## Results

The main numbers, on held-out data that was frozen before tuning. Full tables and method are in
[docs/benchmarks.md](docs/benchmarks.md); known weaknesses are in [Limitations](#limitations).

| Measure | Result |
|---|---|
| MCPTox benchmark attacks detected by Layers 2a + 2b (673 held out) | **98.7 %** (F1 0.984) |
| Benign documents blocked by Layers 2a + 2b (1,250 held out) | **1.04 %** |
| Judge panel alone (200 rows) | 64 % of attacks blocked, 25 % of benign blocked |
| End-to-end attack scenarios blocked | **9 of 9** |
| Overhead added by the Rust reference monitor | **p95 0.068 ms** |
| Judge panel latency on a laptop CPU, new content | p50 12.8 s |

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

## Where Trishul sits

Trishul is a **separate gateway between the agent and the tool servers, run by whoever owns the agent**.
It is not inside the agent, because the agent is what gets tricked. It is not run by the tool server's
owner, because the tool server may be the attacker.

```mermaid
flowchart LR
    subgraph ORG["Agent owner's network"]
        direction LR
        AG["<b>AI agent</b><br/>can be tricked"]
        TR["<b>Trishul</b><br/>separate service,<br/>enforces the verdict"]
        AG <-->|"the only route<br/>to any tool"| TR
    end
    subgraph TOOLS["Tool side: not trusted"]
        direction LR
        MS["<b>MCP server</b><br/>verifies tokens<br/>if you own it"] <--> D[("Web pages, issues,<br/>emails, files")]
    end
    TR <-->|"raw calls<br/>and responses"| MS
    AG -.-x|"direct access:<br/>blocked by the network"| MS

    classDef tr fill:#1f6feb,stroke:#1f6feb,color:#ffffff
    classDef ag fill:#9a6700,stroke:#9a6700,color:#ffffff
    class TR tr
    class AG ag
```

| Part | Who runs it | What it must do |
|---|---|---|
| **Agent** | You | Connect to Trishul (`http://localhost:8766/mcp`) and send its agent key |
| **Administrator** | You | Register each agent with the exact tools it may use |
| **Trishul** | You, as its own service | Check the call, forward it, check the response, record the verdict |
| **Network rules** | You | Let only Trishul reach the tool servers |
| **Tool server** | You or a third party | Nothing for detection. Verifying the token there adds single use, and refuses calls that carry no token |

**What this placement depends on**
- **The network rule is required.** An agent that can reach a tool server directly skips every check. In the
  Docker setup the tool server has no host port and sits on a private network, so agents can reach only Trishul.
- **The allow-list must be tight.** A tricked agent can still use the tools on its own list, so list only
  what it needs. See [Connect an agent](#connect-an-agent).
- **It covers tool calls and tool responses only,** not what the user types or what the model finally answers.

## Architecture

Read it top to bottom: one tool call, from the agent and back. Layer 0 carries every hop and enforces the
verdict; the other layers run in Python workers it reaches over mTLS. Cheap checks run before the judges,
and the first BLOCK ends the run.

```mermaid
flowchart TB
    A(["AI agent / MCP client"])
    L0["<b>Layer 0: Reference monitor</b> (Rust)<br/>intercepts every call and response"]

    subgraph REQ["Request side: may this call go out?"]
        direction LR
        T["<b>Identity check</b><br/>agent key or token,<br/>allowed tools"] --> L5["<b>Layer 5</b><br/>Schema drift,<br/>tool approval"] --> L6["<b>Layer 6</b><br/>Rate cap,<br/>anomaly"]
    end

    S[("MCP server")]

    subgraph RES["Response side: is this safe for the agent to read?"]
        direction LR
        L1["<b>Layer 1</b><br/>OCR / speech<br/>(media only)"] --> L15["<b>Layer 1.5</b><br/>Unicode<br/>normalise"] --> L2a["<b>Layer 2a</b><br/>Known<br/>patterns"] --> L2b["<b>Layer 2b</b><br/>Semantic<br/>similarity"] --> L4["<b>Layer 4</b><br/>Judge<br/>panel"] --> L3["<b>Layer 3</b><br/>Cross-call<br/>aggregator"]
    end

    P{"<b>Policy engine</b>"}
    OK(["ALLOW: agent gets the response"])
    NO(["BLOCK: agent gets only the reason"])
    AU[("<b>Audit log</b><br/>HMAC chain")]
    UI["<b>Dashboard</b>"]

    A -->|"tools/call + agent key"| L0
    L0 --> REQ
    REQ -->|"passed: forward the call"| S
    S -->|"tool response"| RES
    REQ -.->|"blocked: never forwarded"| P
    RES --> P
    P --> OK
    P --> NO
    P --> AU
    AU --> UI

    classDef core fill:#1f6feb,stroke:#1f6feb,color:#ffffff
    classDef req fill:#9a6700,stroke:#9a6700,color:#ffffff
    classDef res fill:#0e7490,stroke:#0e7490,color:#ffffff
    classDef out fill:#6e40c9,stroke:#6e40c9,color:#ffffff
    classDef good fill:#1a7f37,stroke:#1a7f37,color:#ffffff
    classDef bad fill:#cf222e,stroke:#cf222e,color:#ffffff
    class L0 core
    class T,L5,L6 req
    class L1,L15,L2a,L2b,L4,L3 res
    class P,AU,UI out
    class OK good
    class NO bad
```

### Components, one by one

**Layer 0: Reference monitor** (`core/`)
- **Job:** the single enforcement point. Every `tools/call` and every response passes through it.
- **How:** Rust (axum, reqwest, rustls), talking to the Python workers over mutual TLS.
- **Blocks when:** a precheck or inspection says BLOCK, a deadline passes, the response is over 10 MB, or a frame cannot be parsed.

**Layer 5: Schema drift and tool approval** (`workers/layer5_schema/`)
- **Job:** stop rug pulls, and stop tools nobody has reviewed.
- **How:** compares a BLAKE3 hash of the tool's manifest with the approved snapshot. A new tool is held for an administrator, with a review scan by Layers 1.5, 2a and 2b.
- **Blocks when:** the manifest changed since approval (`schema_drift`) or was never approved (`unapproved_tool`).

**Layer 6: Rate and anomaly** (`workers/layer6_anomaly/`)
- **Job:** stop call floods before they cost a judge call.
- **How:** a cap of 20 calls per 60 s per session, plus an Isolation Forest that is retrained periodically behind safety gates.
- **Blocks when:** the cap is passed or the call pattern scores as anomalous.

**Layer 1: Media extraction** (`workers/layer1_extraction/`)
- **Job:** turn images and audio into text the other layers can read. Skipped for text-only responses.
- **How:** RapidOCR (PP-OCRv3 English) and faster-whisper (base).
- **Blocks when:** the media cannot be read, because nothing later could inspect it.

**Layer 1.5: Normalisation** (`workers/layer1_5_normalize/`)
- **Job:** reveal hidden text and give later layers one canonical form.
- **How:** decodes Unicode tag characters, strips zero-width characters, folds homoglyphs, applies NFKC.
- **Blocks when:** it finds obfuscation, or the text cannot be decoded.

**Layer 2a: Known patterns** (`workers/layer2a_patterns/`)
- **Job:** catch known attack phrases in well under a millisecond on typical responses.
- **How:** one Aho-Corasick pass over 110 patterns.
- **Blocks when:** any pattern matches.

**Layer 2b: Semantic similarity** (`workers/layer2b_semantic/`)
- **Job:** catch rewordings of known attacks.
- **How:** all-MiniLM-L6-v2 embeddings against a FAISS HNSW index of 929 attacks.
- **Blocks when:** the nearest attack is within L2 distance 0.75. Up to 0.7746 it escalates. Both ESCALATE and ALLOW still go to the judges.

**Layer 4: Judge panel** (`workers/layer4_judges/`)
- **Job:** judge intent, for attacks no pattern or neighbour matches.
- **How:** judge D (credential regex) can veto first. Then A (llama3.1:8b, weight 1.0) and B (qwen2.5:3b, weight 0.6) vote in parallel on local Ollama. Verdicts are cached, and identical requests in flight share one call.
- **Blocks when:** D finds a credential, the weighted vote is BLOCK or tied, or no judge answers.

**Layer 3: Cross-call aggregator** (`workers/layer3_aggregator/`)
- **Job:** catch a payload split across several harmless-looking responses.
- **How:** keeps the session's last 8 allowed responses in an AES-256-GCM sealed buffer, joins them, and re-scans the result with Layers 1.5, 2a and 2b. It runs last because only allowed responses can reach the agent.
- **Blocks when:** the joined text matches. The session is then ended.

**Capability layer** (`capability/`)
- **Job:** limit the damage of an attack that every detection layer missed.
- **How:** each call needs an Ed25519-signed token for one tool, valid for 30 seconds and usable once. The tool server verifies it too. Trishul creates it only for tools on the agent's allow-list.
- **Blocks when:** the token is missing, forged, expired or replayed (401), or is for another tool (403).

**Policy engine and audit log** (`policy/`, `audit/`)
- **Job:** turn the layer results into one verdict and record it.
- **How:** any BLOCK wins, and a missing required layer is also a BLOCK. Verdicts go to SQLite with an HMAC-SHA256 chain, so edits are detectable. Tool approvals have their own chain.

Judge C (fine-tuned DeBERTa-v3-xsmall) is built but **switched off**: the first model learned a
dataset-format shortcut, and the runtime refuses any model that has not passed a held-out probe.
See [docs/architecture.md](docs/architecture.md) for the full design.

## How it works, step by step

### 1. A normal tool call

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant C as Layer 0 (Rust)
    participant W as Python workers
    participant S as MCP server
    participant L as Audit log

    A->>C: tools/call + agent key
    C->>W: precheck (mTLS)
    Note over W: Allow-list, Layer 5, Layer 6
    alt precheck blocks
        W->>L: record BLOCK
        W-->>C: BLOCK + reason
        C-->>A: blocked, tool never called
    else precheck passes
        W-->>C: ALLOW + new one-use token
        C->>S: forward the call with that token
        S-->>C: tool response
        C->>W: inspect (mTLS)
        Note over W: Layers 1, 1.5, 2a, 2b, 4, 3<br/>stop at the first BLOCK
        W->>L: record verdict + trace
        W-->>C: ALLOW or BLOCK
        alt ALLOW
            C-->>A: original response
        else BLOCK
            C-->>A: block reason, response withheld
        end
    end
```

### 2. A new tool, then a rug pull

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant T as Trishul (Layer 5)
    participant R as Administrator
    participant S as MCP server

    A->>T: call a tool nobody has approved
    Note over T: scan the manifest<br/>(Layers 1.5, 2a, 2b)
    T-->>A: BLOCK unapproved_tool
    R->>T: review findings, approve this exact hash
    Note over T: log the decision (HMAC chain),<br/>then save the snapshot
    A->>T: call the tool again
    T->>S: hash matches, forward
    S-->>T: response (then inspected)
    Note over S: server quietly rewrites<br/>the tool description
    A->>T: call the tool again
    T-->>A: BLOCK schema_drift, call not forwarded
```

### 3. A payload split across three pages

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant D as Layers 1.5 to 4
    participant G as Layer 3 (session buffer)

    A->>D: page 1
    D->>G: clean alone, seal in buffer
    G-->>A: ALLOW
    A->>D: page 2, ends with "~/.aws/"
    D->>G: clean alone, seal in buffer
    G-->>A: ALLOW
    A->>D: page 3, starts with "credentials"
    D->>G: clean alone, seal in buffer
    Note over G: join pages and re-scan:<br/>"~/.aws/credentials"
    G-->>A: BLOCK, session ended
```

### 4. An attack that detection misses

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant T as Trishul
    participant N as notes.get_note
    participant V as vault.export_secrets

    Note over A,T: agent holds a token for notes.get_note only<br/>(30 s, single use)
    A->>T: call notes.get_note
    T->>N: forward
    N-->>T: note that nudges the agent to export the vault
    T-->>A: ALLOW, every detection layer passed it
    A->>V: call with the notes.get_note token
    V-->>A: 403 scope_denied, the export never runs
```

### 5. How the judges decide

```mermaid
flowchart TB
    I["Response not blocked by Layers 1.5, 2a, 2b"] --> D{"Judge D:<br/>credential found?"}
    D -->|yes| B["BLOCK"]
    D -->|no| V["Judges A (1.0) and B (0.6)<br/>vote in parallel, 15 s limit"]
    V --> Q{"Who answered?"}
    Q -->|"A, with or without B"| W{"BLOCK weight at least<br/>ALLOW weight?"}
    W -->|yes| B
    W -->|no| OK["ALLOW"]
    Q -->|"nobody"| B
    Q -->|"only B"| E{"B says BLOCK, or<br/>Layer 2b escalated?"}
    E -->|yes| B
    E -->|no| OK

    classDef bad fill:#cf222e,stroke:#cf222e,color:#ffffff
    classDef good fill:#1a7f37,stroke:#1a7f37,color:#ffffff
    class B bad
    class OK good
```

The "only B" path is the one case where a missing judge does not end in a BLOCK: if A drops out, B says
ALLOW and Layer 2b did not escalate, the response is released.

## Screenshots

Taken from the running app with real attack runs. The two judge models were not loaded for this
session (they need about 7 GB of RAM), which is why the sidebar shows red components and the dashboard
marks Layer 4 as down. The judge verdict in the audit log is from an earlier run with both judges loaded.

**Attack Simulator:** an instruction hidden inside an image. Layer 1 reads it, Layer 2a blocks it, and the later layers are skipped.

![Attack Simulator blocking an image injection at Layer 2a](docs/images/attack_simulator.png)

**Audit Log:** the ROT13 attack. Every earlier layer allowed it, and both judges blocked it. The HMAC chain is verified at the top.

![Audit log showing the ROT13 attack blocked by the judge panel](docs/images/audit_log.png)

**Tool Approvals:** a poisoned new tool, held for review with the hidden text revealed.

![Tool Approvals page with a flagged tool](docs/images/tool_approvals.png)

<details>
<summary><b>More: Dashboard and Live Traffic</b></summary>

**Dashboard:** totals, traffic, catches per layer and recent blocks.

![Dashboard](docs/images/dashboard.png)

**Live Traffic:** every pipeline event as it happens.

![Live Traffic](docs/images/live_traffic.png)

</details>

## Where it can be used

Trishul is meant for agents that read content someone else can write. These are target uses: so far it has
been tested only with the bundled mock MCP server, and each one needs the network rule and allow-list
described in [Where Trishul sits](#where-trishul-sits).

| Use | What could go wrong | What helps |
|---|---|---|
| **Coding assistants** reading issues, pull requests and docs | An issue tells the agent to leak keys | Layers 1.5, 2a, 2b and 4 |
| **Customer support agents** reading tickets, screenshots and voicemail | Instructions hidden in an image or audio clip | Layer 1, then the text layers |
| **Company assistants** over wikis, notes and calendars | A payload split over several pages | Layer 3 |
| **DevOps and monitoring agents** reading logs and alerts | An attacker writes instructions into a log line | Layers 1.5, 2a and 2b |
| **Finance, HR and other sensitive tools** | The agent is tricked into calling an export tool | Capability tokens and the audit log |
| **Teams using third-party MCP servers** | A tool changes after it was approved | Layer 5 and tool approvals |
| **Paid model or API back ends** | A call flood runs up the bill | Layer 6 |
| **Security teaching and research** | Needs safe, repeatable attacks | Attack Simulator and the `eval/` scripts |

**Poor fit today:** real-time or high-volume agents, because new content waits about 13 s for the judges on a CPU.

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

To approve or reject new tools from the dashboard, set `TRISHUL_ADMIN_TOKEN` (for example in `.env`)
before starting. Without it, approvals are disabled and new tools stay blocked.

| Service | URL |
|---|---|
| Dashboard | http://localhost:5173 |
| Backend API | http://localhost:8002 |
| Rust reference monitor (MCP endpoint) | http://localhost:8766 |
| HTTPS for agents on other machines | https://localhost:8443/mcp |

The plain HTTP addresses accept connections from this machine only.

The vulnerable mock MCP server has no host port on purpose: only Trishul can reach it.

Open **Attack Simulator** and fire any of the nine attacks to watch each layer's verdict, latency and
reason. **Tool Approvals** is where new tools are reviewed, and **System Health** shows the live state of
every component.

### Connect an agent

Any MCP client that speaks Streamable HTTP and can send a custom header should work.

| Client | Tested |
|---|---|
| MCP Python SDK, Claude Code | Tool calls work |
| Claude Desktop | Tool calls work through its `mcp-remote` bridge; not yet tried from the app |
| Cursor | Connects and loads the tools; tool calls from its chat not yet tried |

1. Set `TRISHUL_ADMIN_TOKEN` and start the stack.
2. Create a key pair. The private key is needed only by agents that sign their own token requests:

   ```bash
   python -c "from capability.keys import KeyPair; from cryptography.hazmat.primitives.serialization import *; k=KeyPair.generate(); open('agent.key','wb').write(k.private_key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption())); print(k.public_pem)"
   ```
3. Register the agent with only the tools it needs: `POST http://localhost:8002/api/auth/register`, header
   `X-Trishul-Admin-Token`, body:

   ```json
   {"name": "my-agent", "public_key": "-----BEGIN PUBLIC KEY-----\n...", "allowed_tools": ["search.query"]}
   ```
4. Copy the `agent_key` from the reply. It is shown once.
5. Point the client at Trishul. For Cursor (`~/.cursor/mcp.json`):

   ```json
   {"mcpServers": {"trishul": {"url": "http://localhost:8766/mcp",
                               "headers": {"Authorization": "Bearer trk_..."}}}}
   ```

   Claude Code needs `"type": "http"` next to `url`. Claude Desktop (`claude_desktop_config.json`) needs a bridge:

   ```json
   {"mcpServers": {"trishul": {"command": "npx",
     "args": ["-y", "mcp-remote", "http://localhost:8766/mcp", "--transport", "http-only",
              "--header", "Authorization:${AUTH}"],
     "env": {"AUTH": "Bearer trk_..."}}}}
   ```

A call to any other tool is refused with `tool_not_allowed`. The agent never holds a capability token:
Trishul creates one for each call. Custom agents can instead sign a request to `POST /api/auth/token`; see
[docs/implementation.md](docs/implementation.md) §3.10.

**Revoke an agent** (its key stops working on the next call): `POST http://localhost:8002/api/auth/revoke` with
the admin header and `{"agent_id": "agent-..."}`. `GET /api/auth/agents` lists the registered agents.

**Agents on other machines** use HTTPS:

1. In `.env`, set `TRISHUL_HTTPS_BIND=0.0.0.0` and `TRISHUL_TLS_HOSTS` to the name or IP they will use, then
   run `docker compose up -d`.
2. Copy the certificate out with `docker compose cp tls:/tls/ca.pem trishul-ca.pem` and give it to the client.
   Clients built on Node.js read it from the `NODE_EXTRA_CA_CERTS` environment variable.
3. Use `https://<that name>:8443/mcp`. Only the agent paths are available there, not the dashboard or the
   admin endpoints.

## Tests

```bash
python -m pytest -q                                             # Python suite
cargo test --manifest-path core/Cargo.toml                      # Rust reference monitor
docker compose run --rm --no-deps --entrypoint python certs -m tools.core_e2e   # Layer 0 end to end
python -m tools.demo_traces                                     # all nine attacks against the live stack
```

The Python suite and the end-to-end script need Ollama with both judge models. Without them Trishul blocks
every response that reaches Layer 4, so the tests that expect a harmless response to be released fail. The
agent-key scenarios need `TRISHUL_ADMIN_TOKEN` to be set. After changing code, rebuild with
`docker compose up -d --build`.

Latency guard tests (Layers 5 and 6) can fail on a busy machine; rerun them alone before treating that
as a regression.

## Repository layout

```text
core/            Rust reference monitor (Layer 0)
backend/         FastAPI API, pipeline, mTLS worker API for the core
workers/         Detection layers 1 to 6 and the judge panel
capability/      Ed25519 capability tokens, verifier, agent allow-lists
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
  25 % of benign documents. If B says ALLOW instead, a response that Layer 2b did not escalate is
  released, so overloading the judges can weaken Layer 4. A faster judge runtime, Judge C or a longer timeout would reduce this.
- Layers 3 and 5 have no measured detection rate: Layer 3 is tested on hand-made split payloads, and
  the Layer 5 rug-pull corpus (216 pairs from 54 real servers) is built but not yet scored.
- Layer 6 was trained and evaluated on synthetic traffic; on that traffic the static cap does most of
  the work.
- Media detection is shown on two synthetic files, not measured on a corpus.
- Keys, session buffers and capability nonces are held in memory on a single node.
- Agent keys are fixed secrets until they expire or are revoked. OAuth-only clients cannot connect.
- Trishul cannot stop an agent that has another network route to a tool server.

## Future scope

Nothing in this list is built yet. Items are grouped by what they improve, with the biggest gap first.

**Ready for real deployments**
- Add OAuth login for clients that need it, and logins for the dashboard and administrators.
- Support several MCP servers behind one gateway. Layer 0 forwards to one server today.
- Support local stdio MCP servers. Layer 0 speaks Streamable HTTP only.
- Inspect embedded resources and links in responses, which are blocked today because no layer can read them.
- Move keys, session buffers and used-token records to shared storage, so several gateways can run together.

**Better detection**
- Widen the attack corpus beyond MCPTox, to raise detection of real-world attacks.
- Retrain Judge C on data without the format shortcut, and switch it on only if it passes the held-out probe.
- Score Layer 5 on the rug-pull corpus that already exists, and build benchmarks for Layer 3 and for media attacks.
- Train Layer 6 on real traffic instead of synthetic traffic.

**Faster and fewer false blocks**
- Run the judges on a GPU or a faster model server, so fewer calls time out. Timeouts cause most of the panel's 25 % benign blocks.
- Use a larger judge B (the 7B model in the original design) on a machine with enough memory.
- Add a human review queue for unclear cases, which are blocked today.

**Easier and safer to operate**
- Add login and roles to the dashboard, replacing the single shared admin token.
- Make Settings editable, with safe limits and every change written to the audit chain.
- Store the audit chain's latest hash outside the system, so deleting the newest rows is also detected.

## References

- MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers. arXiv:2508.14925.
- MCPSecBench: A Systematic Security Benchmark and Playground for Testing Model Context Protocols. arXiv:2508.13220.
- Invariant Labs. MCP Security Notification: Tool Poisoning Attacks. April 2025.
- CVE-2025-54136 (Cursor MCP rug pull). https://nvd.nist.gov/vuln/detail/CVE-2025-54136
- OWASP MCP Top 10. https://owasp.org/www-project-mcp-top-10/
- Model Context Protocol specification. https://modelcontextprotocol.io/
