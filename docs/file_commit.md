# Commit Plan

A step-by-step plan for committing the Trishul tree by hand. Nothing here has been run;
every `git` command below is yours to execute.

## Starting state

- Branch `master`, one commit: `c81bdf8 Initial commit with README`.
- `README.md` is already tracked and unmodified, so it is **not** re-staged in commit 1.
- Everything else is untracked: `attacks/ audit/ backend/ data/ docs/ frontend/ mock_server/
  policy/ requirements.txt training/ workers/`.
- **`.gitignore` does not exist yet.** Create it before staging anything, or the ignored
  paths below (datasets, `node_modules/`, runtime databases) will be swept into commit 1.

## Step 0 — create `.gitignore` first

Write this to `.gitignore` at the repo root before running any `git add`:

```gitignore
# ---- Python
__pycache__/
*.py[cod]
*.egg-info/
.venv/
venv/
env/
.pytest_cache/
.mypy_cache/
.ruff_cache/

# ---- Node
node_modules/
dist/
.vite/
*.tsbuildinfo

# ---- Datasets: large and regeneratable (data/seeds/ is committed, see commit 3)
data/raw/
data/processed/
data/synth/
data/faiss_index/
data/reserved/

# ---- Runtime state
audit/*.db
workers/layer5_schema/*.db
*.sqlite
*.sqlite3

# ---- Models
models/
*.gguf
*.bin
*.safetensors

# ---- Scratch and logs
scratchpad/
*.log

# ---- Secrets
.env
.env.*
!.env.example

# ---- OS / IDE
.DS_Store
Thumbs.db
desktop.ini
.idea/
.vscode/
*.swp
```

Check it caught everything before the first commit:

```bash
git status --short          # expect no data/raw, data/synth, node_modules, *.db
git check-ignore -v audit/trishul_audit.db workers/layer5_schema/snapshots.db data/synth
```

Notes on deliberate exclusions:

- `data/processed/` is ignored but `data/DATA_CARD.md` is committed. The splits are rebuilt
  with `training/preprocess.py`; the Architecture page does not read them at runtime (its
  numbers live in the generated files committed in commit 18).
- `data/reserved/` is MCP-SafetyBench, vendored third-party code that contributes no rows.
- `workers/layer5_schema/snapshots.db` is rebuilt at every backend start (the lifespan
  handler re-approves all four manifests), so it is runtime state, not source.
- `frontend/.gitignore` already exists from the Vite scaffold and covers `node_modules/`
  and `dist/` locally; the root file repeats them so the rules hold anywhere.

---

## 1. Repo scaffolding

**Files**

```bash
git add .gitignore requirements.txt
```

**Message**

```
chore: add gitignore and Python dependencies

Ignore datasets, node_modules, model weights and runtime databases.
requirements.txt covers the M1 data pipeline plus the M2 demo runtime.
```

**Rationale:** the ignore rules must land before any bulk `git add`, or generated data gets
committed and is painful to remove later.

> **Before you commit:** `requirements.txt` does not list `fastapi`, `uvicorn`, `pytest`,
> `httpx` or `ollama`, which the backend and tests import. Consider adding them now so this
> commit is honest about what the project needs. I have not edited the file.

There is no `LICENSE` file and no root `package.json` (the only `package.json` is
`frontend/`, committed in 15).

---

## 2. Specification documents

**Files**

```bash
git add docs/plan.md docs/implementation.md docs/testing.md
```

**Message**

```
docs: add milestone plan, implementation spec and test strategy

plan.md sets the milestones, implementation.md specifies all layers and the
frontend, testing.md defines the honesty rules every later commit follows.
```

**Rationale:** the specs predate the code and everything downstream references them by
section number, so they belong at the bottom of the history.

There is no `docs/threat_model.md`; the threat model lives in the README's "Threat Model"
section and `implementation.md`. `docs/demo_script.md` is deliberately held back to commit
20, since it describes finished behaviour.

---

## 3. Attack seeds and data card

**Files**

```bash
git add data/seeds/ data/DATA_CARD.md
```

That is 10 files in `data/seeds/`: `command_code_injection.jsonl`,
`confused_deputy_exfil.jsonl`, `data_exfiltration.jsonl`, `indirect_prompt_injection.jsonl`,
`phishing_url_injection.jsonl`, `pii_harvesting.jsonl`, `rugpull_redefinition.jsonl`,
`schema_drift.jsonl`, `secret_credential_leak.jsonl`, `tool_description_poisoning.jsonl`.

**Message**

```
feat(data): add 250 hand-written attack seeds across 10 classes

25 seeds per class, written by hand, plus the data card recording every
source dataset, its licence and the flags raised during acquisition.
```

**Rationale:** the seeds are original work and the ground truth everything else is
generated from, so they are committed even though the rest of `data/` is ignored.

---

## 4. Dataset acquisition and preprocessing

**Files**

```bash
git add training/download_datasets.py training/preprocess.py training/canonicalize.py
```

**Message**

```
feat(data): add dataset acquisition, preprocessing and canonicalization

download_datasets.py pulls the public corpora, preprocess.py dedups and splits
them, canonicalize.py normalizes text into the form Layer 1.5 later reuses.
```

**Rationale:** acquisition comes before generation; `canonicalize.py` is the module
Layer 1.5 wraps in commit 6, so it must exist first.

---

## 5. Synthetic generation

**Files**

```bash
git add training/class_validators.py training/generate_synthetic.py \
        training/generate_artifacts.py training/run_mass_generation.py \
        training/test_run_mass_generation.py
```

**Message**

```
feat(data): add synthetic generation, validators and the mass-gen scheduler

class_validators.py gates every candidate, generate_artifacts.py produces the
deterministic OCR and audio artifacts, run_mass_generation.py schedules batches
round-robin with checkpoint and resume. Tests cover the scheduler's fairness,
skip rule and resume behaviour with a deterministic fake generator.
```

**Rationale:** generation depends on the seeds and validators from commits 3 and 4.

**Verify:** `python -m pytest training/test_run_mass_generation.py -q`

---

## 6. Layer 1.5 — Normalize

**Files**

```bash
git add workers/__init__.py workers/layer1_5_normalize/
```

**Message**

```
feat(layer1.5): add Unicode normalization and de-obfuscation layer

Strips invisible characters, folds homoglyphs to Latin and reveals hidden
instructions, returning one canonical form for every later layer. Fails closed
on undecodable input.
```

**Rationale:** first layer of the cascade and the one that makes Attacks 1 and 2
detectable at all.

**Verify:** `python -m pytest workers/layer1_5_normalize -q`

---

## 7. Layer 2a — Patterns

**Files**

```bash
git add workers/layer2a_patterns/
```

Includes `workers/layer2a_patterns/patterns/known_attacks.txt`.

**Message**

```
feat(layer2a): add Aho-Corasick pattern matching layer

Single-pass scan of canonical text against the known-attack corpus, returning
matched spans, patterns and categories.
```

**Rationale:** consumes Layer 1.5's output, so it follows it.

**Verify:** `python -m pytest workers/layer2a_patterns -q`

---

## 8. Layer 4 — AI Judge

**Files**

```bash
git add workers/layer4_judges/
```

**Message**

```
feat(layer4): add local LLM judge over Ollama

Judges tool responses on intent using llama3.1:8b, temperature 0 and seeded.
Input is truncated to 6000 chars and generation capped at 64 tokens; a 15s
timeout or an unparseable answer fails closed to BLOCK.
```

**Rationale:** the semantic layer, and the only one that catches the ROT13 attack.

**Verify:** `python -m pytest workers/layer4_judges -q` (needs Ollama running; ~40s)

---

## 9. Layer 5 — Schema Drift

**Files**

```bash
git add workers/layer5_schema/
```

`workers/layer5_schema/snapshots.db` is ignored and must not appear here. Confirm with
`git status --short workers/layer5_schema/`.

**Message**

```
feat(layer5): add tool manifest drift detection

Hashes each manifest against the snapshot approved at connect time and reports
a field-level diff on drift. Runs request-side, before a call is forwarded.
```

**Rationale:** request-side layer; it is what blocks the rug pull before the tool is called.

**Verify:** `python -m pytest workers/layer5_schema -q`

---

## 10. Policy engine

**Files**

```bash
git add policy/
```

**Message**

```
feat(policy): add verdict policy engine

Any BLOCK means BLOCK at the earliest blocking layer; all ALLOW means ALLOW.
Produces the human-readable reason shown in the UI and written to the audit log.
```

**Rationale:** needs the layer verdict shape from commits 6-9 to decide over.

**Verify:** `python -m pytest policy -q`

---

## 11. Audit log

**Files**

```bash
git add audit/__init__.py audit/db.py
```

Do not stage `audit/trishul_audit.db`; it is ignored runtime state.

**Message**

```
feat(audit): add SQLite verdict log with seeded demo history

Append-only verdict rows with the full layer trace, plus idempotent seeding of
25 historical rows flagged seeded=1 so they are distinguishable from real runs.
```

**Rationale:** the policy engine's output needs somewhere to land before the backend wires
them together.

---

## 12. Attack catalog

**Files**

```bash
git add attacks/
```

**Message**

```
feat(attacks): add the four demo attack payloads and tool manifests

payloads.py is the single source of truth for the bytes fired; manifests.py holds
the approved manifests plus the rug-pulled calendar tool; catalog.py binds each
attack to its tool and call arguments.
```

**Rationale:** shared fixture data imported by the backend, the mock server and their tests,
so it lands before all three.

---

## 13. Backend application

**Files**

```bash
git add backend/__init__.py backend/main.py backend/schemas.py \
        backend/pipeline.py backend/mcp_client.py
```

Tests are held back to commit 14 — see the note there.

**Message**

```
feat(backend): add FastAPI app, inspection pipeline and MCP client

Five routes plus a /ws/live WebSocket that streams layer events. The pipeline
runs Layer 5 before forwarding the call, then Layers 1.5, 2a and 4 over the
response; mcp_client.py opens separate sessions for tools/list and tools/call so
a blocked call is never forwarded.
```

**Rationale:** ties every layer, the policy engine and the audit log into one service.

---

## 14. Mock MCP server and integration tests

**Files**

```bash
git add mock_server/ backend/tests/
```

**Message**

```
feat(mock-server): add real MCP server with four attack tools

Serves the four demo tools over Streamable HTTP with the official SDK, rug-pulling
the calendar manifest after approval, and logs every forwarded call at
/debug/calls so tests can prove a blocked call was never sent. Adds the backend
route tests, which drive this server on a real port.
```

**Rationale:** `backend/tests/test_routes.py` imports `mock_server.server`, so the two
cannot be split without leaving a commit whose tests cannot import. They land together.

**Verify:** `python -m pytest mock_server/tests backend/tests -q`
(35 tests, ~3.5 min, needs Ollama and nothing bound to port 8765)

---

## 15. Frontend scaffold

**Files**

```bash
git add frontend/.gitignore frontend/.oxlintrc.json frontend/components.json \
        frontend/index.html frontend/package.json frontend/package-lock.json \
        frontend/README.md frontend/tsconfig.json frontend/tsconfig.app.json \
        frontend/tsconfig.node.json frontend/vite.config.ts \
        frontend/public/favicon.svg \
        frontend/src/main.tsx frontend/src/index.css frontend/src/styles/tokens.css \
        frontend/src/lib/utils.ts frontend/src/components/ui/
```

**Message**

```
chore(frontend): scaffold Vite, React, Tailwind v4 and shadcn/ui

Design tokens in src/styles/tokens.css drive both themes, Inter and JetBrains
Mono load from Google Fonts, and the theme is applied before first paint so
there is no flash. Includes the shadcn/ui primitives the pages build on.
```

**Rationale:** toolchain and design system before any page that uses them.

Confirm `node_modules/` and `dist/` stayed out: `git status --short frontend/ | head`.

---

## 16. Frontend app shell

**Files**

```bash
git add frontend/src/App.tsx frontend/src/layout/ \
        frontend/src/components/PageHeader.tsx frontend/src/components/StatusBadge.tsx \
        frontend/src/components/brand/Logo.tsx frontend/src/pages/ComingSoonPage.tsx \
        frontend/src/stores/theme.ts frontend/src/lib/api.ts frontend/src/lib/types.ts
```

**Message**

```
feat(frontend): add app shell, sidebar, top bar and routing

Three real routes plus placeholder routes so the Capabilities links have targets.
Sidebar marks four layers live and three designed; the theme toggle persists to
localStorage and survives a reload. types.ts mirrors backend/schemas.py.
```

**Rationale:** the frame every page renders into.

> **Read before splitting 16-19.** These four commits divide the *final* source tree by
> feature. Because `App.tsx` imports all three pages, commits 16, 17 and 18 will not
> type-check on their own; only commit 19 completes the graph. That is fine if you want a
> readable history. If you would rather every commit build, stage
> `frontend/src/` in one commit instead and use the message from 16 with a body listing
> the pages.

---

## 17. Attack Simulator page

**Files**

```bash
git add frontend/src/pages/SimulatorPage.tsx frontend/src/components/simulator/ \
        frontend/src/hooks/useLiveSocket.ts frontend/src/stores/verdicts.ts \
        frontend/src/stores/attacks.ts frontend/src/lib/attackMeta.ts
```

**Message**

```
feat(frontend): add Attack Simulator with live pipeline animation

Attack cards fire real MCP calls; the pipeline nodes advance on /ws/live events
rather than timers, so the eight-second judge shows a live running state. A
Layer 5 block greys out the tool and every response layer. The trace panel
expands per layer and renders invisible characters as visible markers.
```

**Rationale:** the demo's centrepiece and the first page to consume the WebSocket.

---

## 18. Architecture page

**Files**

```bash
git add frontend/src/pages/ArchitecturePage.tsx \
        frontend/src/components/architecture/CascadeDiagram.tsx \
        frontend/src/data/layers.ts frontend/src/data/seedSamples.ts \
        frontend/src/data/dataPipeline.ts
```

**Message**

```
feat(frontend): add Architecture page with cascade diagram and data pipeline

Theme-aware Mermaid diagram colour-coded by build status, a detail section per
layer with contract and live metrics, and a data-pipeline section whose numbers
are generated by counting the real files in data/ rather than typed by hand.
```

**Rationale:** the honesty page — it is what shows designed-but-not-built work as amber.

`seedSamples.ts` and `dataPipeline.ts` are generated from `data/seeds/` and `data/synth/`.
Regenerate them if those directories change.

---

## 19. Dashboard page

**Files**

```bash
git add frontend/src/pages/DashboardPage.tsx frontend/src/components/dashboard/ \
        frontend/src/hooks/useCountUp.ts frontend/src/stores/metrics.ts
```

**Message**

```
feat(frontend): add Dashboard with live metrics, traffic chart and block table

Four count-up metric cards, a 60-minute traffic chart bucketed from the audit
log, layer health tiles and the ten most recent blocks. Refetches every 5s, so
firing an attack shows up here without a reload.
```

**Rationale:** last page; completes the import graph, so this is the first frontend commit
where `npm run build` passes.

**Verify:** `cd frontend && npm run build`

---

## 20. Demo script and screenshots

**Files**

```bash
git add docs/demo_script.md docs/screenshots/
```

**Message**

```
docs: add six-beat demo script and verification screenshots

Pre-flight covers startup order, the 8002 port, the Ollama check and the warm-up
fire. Screenshots record each page in both themes and each attack's verdict.
```

**Rationale:** describes finished behaviour, so it belongs after the behaviour exists.

---

## Not applicable

- **Docker (your group 15).** No `Dockerfile` or `docker-compose.yml` exists. Nothing to
  commit; drop the group or build them first.
- **LICENSE.** No licence file exists. Worth adding before the repo goes anywhere public,
  especially given the third-party dataset licences recorded in `data/DATA_CARD.md`.

## After the last commit

```bash
git log --oneline
git status --short        # expect clean, with no data/ or *.db surprises
git ls-files | wc -l
```

If something ignored slipped into an early commit, it is easier to fix now than later:
`git rm -r --cached <path>`, then amend or add a follow-up commit.
