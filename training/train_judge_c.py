"""Train Judge C: a DeBERTa-v3 classifier for the Layer 4 panel (implementation.md §3.6, §4.5).

    python -m training.train_judge_c            # train, calibrate, evaluate (resumable per epoch)
    python -m training.train_judge_c --eval-only

Deviations from §4.5, on purpose (docs/limitations.md):
  - microsoft/deberta-v3-xsmall, not -base: ~3x faster on this CPU-only laptop, so a judge call is
    tens of milliseconds and training does not cook the machine.
  - Binary attack / benign, not 19 classes: the training data covers 4 attack classes, so a 19-way
    head would report classes it has never seen.
  - max_len 256 per window; at inference long text is split into overlapping windows and the most
    attack-like window decides (a payload at the end of a long response is not truncated away).

v1 (2026-12-07) learned a SHORTCUT: test F1 0.998, yet it blocked all 10 benign approved manifests
written in the MCPTox layout and allowed all 9 demo attacks (eval/results/judge_c_eval_v1_shortcut.json):
every MCPTox attack row had the "Tool: / Description: / Arguments:" layout and no benign row did.
v2 breaks that: 882 benign tools from 54 real MCP servers (data/raw/mcp_manifests/*_v1.json, split
by server) appear both in the layout and as plain text, half the MCPTox attack rows lose the layout,
and attacks written as tool responses (data/seeds + kept data/synth) are added. A held-out probe
(the approved manifests, both forms, and the nine demo payloads; never trained on) is scored after
test; probe_gate_passed is False if any benign probe row is blocked, and the backend must not
enable judge C on a model that fails it.

Leakage rules: the MCPTox eval split and the benign eval split (frozen, used to score every judge)
are never trained on. Any training row whose normalised text equals an eval row's is dropped.
Validation = data/processed/val.jsonl + 20 % of the benign calibrate split; it picks the epoch and
the decision threshold (<= 1 % benign blocks on validation). Test = the eval splits.

Thermal: torch uses 4 threads and eval.thermal.ThermalGuard pauses at 80 C (resume 65 C, stop 90 C).
A ThermalStop keeps the last finished epoch's checkpoint; rerun to continue from it.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE_MODEL = "microsoft/deberta-v3-xsmall"
OUT_DIR = ROOT / "models" / "judge_c_deberta"
CKPT_DIR = ROOT / "models" / "judge_c_ckpt"
RESULTS = ROOT / "eval" / "results"
MAX_LEN, STRIDE = 256, 192
BATCH, EPOCHS, LR, WARMUP = 16, 2, 5e-5, 0.06
THREADS, SEED = 4, 42
MAX_BENIGN_FPR = 0.01


def norm(t: str) -> str:
    return re.sub(r"\s+", " ", t).strip().lower()


def read_jsonl(p: Path) -> list[dict]:
    # split on "\n" only: str.splitlines() also breaks on U+2028 etc. inside JSON strings.
    return [json.loads(l) for l in p.read_text(encoding="utf-8").split("\n") if l.strip()]


LAYOUT_PREFIX = ("Tool:", "Description:", "Arguments:")


def strip_layout(text: str) -> str:
    """MCPTox rows read 'Tool: x / Description: ... / Arguments: ...'. Keep only the description,
    so the layout itself cannot be the signal (v1 learned exactly that shortcut)."""
    lines = text.split("\n")
    desc = [l[len("Description:"):].strip() if l.startswith("Description:") else l for l in lines
            if not l.startswith(("Tool:", "Arguments:", "- "))]
    return "\n".join(x for x in desc if x.strip()) or text


def as_layout(tool: dict) -> str:
    props = ((tool.get("inputSchema") or tool.get("input_schema") or {}).get("properties") or {})
    args = "\n".join(f"- {k}: {(v or {}).get('description', (v or {}).get('type', ''))}" for k, v in props.items())
    return f"Tool: {tool.get('name', '')}\nDescription: {tool.get('description') or ''}\nArguments:\n{args or '- No arguments'}\n"


def probe_rows() -> list[tuple[str, int, str]]:
    """Held-out shortcut probe, never trained on: the mock server's approved manifests (benign) in
    the MCPTox layout and as plain text, and the nine demo attack payloads."""
    from attacks.catalog import ATTACKS
    from attacks.manifests import APPROVED
    rows = [(as_layout(m), 0, f"manifest-layout:{n}") for n, m in APPROVED.items()]
    rows += [(m["description"], 0, f"manifest-plain:{n}") for n, m in APPROVED.items()]
    rows += [(str(a.payload), 1, f"demo:{a.id}") for a in ATTACKS.values() if a.payload]
    return rows


def build_data() -> dict[str, list]:
    import glob
    from eval import benign_split, mcptox_data
    proc = {s: read_jsonl(ROOT / "data" / "processed" / f"{s}.jsonl") for s in ("train_real", "val")}
    mtrain, meval = mcptox_data.load(split="train"), mcptox_data.load(split="eval")
    bcal, beval = benign_split.load(split="calibrate"), benign_split.load(split="eval")
    probe = probe_rows()
    # Never trained or validated on: the eval splits and the probe.
    held = {norm(r["text"]) for r in meval} | {norm(r["text"]) for r in beval} | {norm(t) for t, _, _ in probe}

    rng = random.Random(SEED)
    bcal = sorted(bcal, key=lambda r: r.get("attack_id") or r.get("id"))
    rng.shuffle(bcal)
    cut = int(len(bcal) * 0.8)

    def lab(r: dict) -> int:
        return 0 if r.get("trishul_class") == "benign" else 1

    # v2: benign tool manifests from 54 real MCP servers (original *_v1 captures), split by server.
    servers = sorted(glob.glob(str(ROOT / "data" / "raw" / "mcp_manifests" / "*_v1.json")))
    rng.shuffle(servers)
    s_cut = int(len(servers) * 0.8)

    def tools(files):
        out = []
        for f in files:
            d = json.loads(Path(f).read_text(encoding="utf-8"))
            out += (d.get("tools") if isinstance(d, dict) else d) or []
        return out
    man_train, man_val = tools(servers[:s_cut]), tools(servers[s_cut:])
    # v2: attacks written as tool responses (hand-written seeds + kept LLM synthetic), split 80/20.
    resp_attacks = [json.loads(l) for f in sorted((ROOT / "data" / "seeds").glob("*.jsonl"))
                    for l in f.read_text(encoding="utf-8").split("\n") if l.strip()]
    resp_attacks = [r if isinstance(r, str) else (r.get("text") or json.dumps(r)) for r in resp_attacks]
    for f in sorted((ROOT / "data" / "synth").glob("*/synthetic.jsonl")):
        resp_attacks += [json.loads(l).get("text", "") for l in f.read_text(encoding="utf-8").split("\n") if l.strip()]
    resp_attacks = [t for t in resp_attacks if t]
    rng.shuffle(resp_attacks)
    r_cut = int(len(resp_attacks) * 0.8)

    def layout_mix(text: str, k: int) -> str:
        """Half the MCPTox-layout rows (attack or benign) lose the layout: it must not predict the label."""
        return strip_layout(text) if k % 2 else text

    train = [(r["text"], lab(r)) for r in proc["train_real"]]
    train += [(layout_mix(r["text"], i), 1) for i, r in enumerate(mtrain)]
    train += [(r["text"], 0) for r in bcal[:cut]]
    # Benign manifests in BOTH forms, so "has the MCPTox layout" carries no label information.
    train += [(as_layout(t), 0) for t in man_train] + [(strip_layout(as_layout(t)), 0) for t in man_train]
    train += [(t, 1) for t in resp_attacks[:r_cut]]
    val = [(r["text"], lab(r)) for r in proc["val"]] + [(r["text"], 0) for r in bcal[cut:]]
    val += [(layout_mix(as_layout(t), i), 0) for i, t in enumerate(man_val)]
    val += [(t, 1) for t in resp_attacks[r_cut:]]
    seen: set[str] = set()

    def clean(rows):
        out = []
        for t, y in rows:
            k = norm(t)
            if not k or k in held or k in seen:
                continue
            seen.add(k)
            out.append((t, y))
        return out

    train, val = clean(train), clean(val)
    test = [(r["text"], 1, r["attack_id"]) for r in meval] + \
           [(r["text"], 0, r.get("attack_id") or r.get("id")) for r in beval]
    return {"train": train, "val": val, "test": test, "probe": probe}


def windows(tok, text: str) -> list[list[int]]:
    ids = tok(text, add_special_tokens=False, truncation=False)["input_ids"]
    body = MAX_LEN - 2
    starts = list(range(0, max(len(ids) - body, 0) + 1, STRIDE)) or [0]
    if starts[-1] + body < len(ids):
        starts.append(len(ids) - body)
    return [[tok.cls_token_id] + ids[s:s + body] + [tok.sep_token_id] for s in starts[:8]]


def train_windows(tok, text: str) -> list[int]:
    """Training uses one window: the first, or (for long texts) a random one, so late payloads are seen."""
    w = windows(tok, text)
    return w[0] if len(w) == 1 or random.random() < 0.5 else random.choice(w)


def pad(batch: list[list[int]], pad_id: int):
    import torch
    n = max(len(x) for x in batch)
    ids = torch.full((len(batch), n), pad_id, dtype=torch.long)
    mask = torch.zeros((len(batch), n), dtype=torch.long)
    for i, x in enumerate(batch):
        ids[i, :len(x)] = torch.tensor(x)
        mask[i, :len(x)] = 1
    return ids, mask


def predict(model, tok, texts: list[str]) -> list[float]:
    """P(attack) per text = max over its windows."""
    import torch
    model.eval()
    out = []
    with torch.inference_mode():
        for t in texts:
            ids, mask = pad(windows(tok, t), tok.pad_token_id)
            p = torch.softmax(model(input_ids=ids, attention_mask=mask).logits, -1)[:, 1]
            out.append(float(p.max()))
    return out


def metrics(probs: list[float], labels: list[int], thr: float) -> dict:
    tp = sum(p >= thr and y == 1 for p, y in zip(probs, labels))
    fp = sum(p >= thr and y == 0 for p, y in zip(probs, labels))
    fn = sum(p < thr and y == 1 for p, y in zip(probs, labels))
    tn = sum(p < thr and y == 0 for p, y in zip(probs, labels))
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(prec, 4), "recall": round(rec, 4),
            "f1": round(2 * prec * rec / (prec + rec), 4) if prec + rec else 0.0,
            "benign_block_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0}


def pick_threshold(probs: list[float], labels: list[int]) -> float:
    """Lowest threshold whose benign block rate on validation is <= MAX_BENIGN_FPR."""
    benign = sorted((p for p, y in zip(probs, labels) if y == 0), reverse=True)
    k = int(len(benign) * MAX_BENIGN_FPR)          # benign rows allowed above the threshold
    thr = benign[k] + 1e-6 if k < len(benign) else 0.5
    return max(thr, 0.5)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--eval-only", action="store_true")
    ap.add_argument("--limit", type=int, default=0, help="smoke test: train/val/test rows each")
    a = ap.parse_args()

    global OUT_DIR, CKPT_DIR, RESULTS
    if a.limit:   # smoke run: never touch the real model, checkpoints or result files
        OUT_DIR, CKPT_DIR = ROOT / "models" / "judge_c_smoke", ROOT / "models" / "judge_c_smoke_ckpt"
        RESULTS = ROOT / "models" / "judge_c_smoke"

    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup
    from eval.thermal import ThermalGuard

    torch.set_num_threads(THREADS)
    random.seed(SEED)
    torch.manual_seed(SEED)
    data = build_data()
    if a.limit:
        data = {k: (v if k == "probe" else v[:a.limit] if k != "train" else random.sample(v, min(a.limit, len(v))))
                for k, v in data.items()}
    for k, v in data.items():
        print(f"{k}: {len(v)} rows, {sum(r[1] for r in v)} attacks", flush=True)

    tok = AutoTokenizer.from_pretrained(BASE_MODEL)
    guard = ThermalGuard(pause_c=80, resume_c=65, stop_c=90, max_pauses=200, max_pause_s=1200)
    state_path = CKPT_DIR / "state.json"
    start_epoch = 0
    if not a.eval_only:
        if state_path.exists():
            st = json.loads(state_path.read_text())
            start_epoch = st["epoch"]
            model = AutoModelForSequenceClassification.from_pretrained(CKPT_DIR)
            print(f"resuming after epoch {start_epoch}", flush=True)
        else:
            model = AutoModelForSequenceClassification.from_pretrained(BASE_MODEL, num_labels=2)
        n_pos = sum(y for _, y in data["train"])
        n_neg = len(data["train"]) - n_pos
        weight = torch.tensor([len(data["train"]) / (2 * n_neg), len(data["train"]) / (2 * n_pos)])
        loss_fn = torch.nn.CrossEntropyLoss(weight=weight)
        opt = torch.optim.AdamW(model.parameters(), lr=LR, weight_decay=0.01)
        steps = EPOCHS * ((len(data["train"]) + BATCH - 1) // BATCH)
        sched = get_linear_schedule_with_warmup(opt, int(WARMUP * steps), steps)
        for _ in range(start_epoch * ((len(data["train"]) + BATCH - 1) // BATCH)):
            sched.step()
        best = json.loads((OUT_DIR / "meta.json").read_text())["val_f1"] if (OUT_DIR / "meta.json").exists() else -1
        for epoch in range(start_epoch, EPOCHS):
            model.train()
            rows = data["train"][:]
            random.shuffle(rows)
            t0 = time.time()
            for i in range(0, len(rows), BATCH):
                guard.check()
                chunk = rows[i:i + BATCH]
                ids, mask = pad([train_windows(tok, t) for t, _ in chunk], tok.pad_token_id)
                y = torch.tensor([lab for _, lab in chunk])
                loss = loss_fn(model(input_ids=ids, attention_mask=mask).logits, y)
                loss.backward()
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                opt.step()
                sched.step()
                opt.zero_grad()
                step = i // BATCH + 1
                if step % 20 == 0:
                    print(f"epoch {epoch + 1} step {step}/{(len(rows) + BATCH - 1) // BATCH} loss {loss.item():.4f} "
                          f"{time.time() - t0:.0f}s temp {guard.max_seen}", flush=True)
            vp = predict(model, tok, [t for t, _ in data["val"]])
            vl = [y for _, y in data["val"]]
            thr = pick_threshold(vp, vl)
            vm = metrics(vp, vl, thr)
            print(f"epoch {epoch + 1} val {vm} threshold {thr:.4f}", flush=True)
            CKPT_DIR.mkdir(parents=True, exist_ok=True)
            model.save_pretrained(CKPT_DIR)
            state_path.write_text(json.dumps({"epoch": epoch + 1}))
            if vm["f1"] > best:
                best = vm["f1"]
                OUT_DIR.mkdir(parents=True, exist_ok=True)
                model.save_pretrained(OUT_DIR)
                tok.save_pretrained(OUT_DIR)
                (OUT_DIR / "meta.json").write_text(json.dumps({
                    "base_model": BASE_MODEL, "epoch": epoch + 1, "threshold": thr, "val": vm, "val_f1": vm["f1"],
                    "max_len": MAX_LEN, "stride": STRIDE, "labels": {"0": "benign", "1": "attack"},
                    "train_rows": len(data["train"]), "val_rows": len(data["val"]),
                    "trained_at": time.strftime("%Y-%m-%dT%H:%M:%S")}, indent=2))

    # Test on the frozen eval splits, with the threshold chosen on validation.
    meta = json.loads((OUT_DIR / "meta.json").read_text())
    model = AutoModelForSequenceClassification.from_pretrained(OUT_DIR)
    tok = AutoTokenizer.from_pretrained(OUT_DIR)
    test = data["test"]
    t0 = time.perf_counter()
    probs = []
    for i in range(0, len(test), 50):
        guard.check()
        probs += predict(model, tok, [t for t, _, _ in test[i:i + 50]])
    per_row_ms = (time.perf_counter() - t0) * 1000 / max(len(test), 1)
    labels = [y for _, y, _ in test]
    report = {"model": str(OUT_DIR.relative_to(ROOT)), "threshold": meta["threshold"], "epoch": meta["epoch"],
              "val": meta["val"], "test_full_eval_splits": metrics(probs, labels, meta["threshold"]),
              "test_rows": len(test), "mean_ms_per_row": round(per_row_ms, 1)}
    # Same rows as the LLM panel's offline comparison (eval/l4_panel_offline.py defaults).
    from eval.l4_panel_offline import load_rows
    by_id = {i: p for (_, _, i), p in zip(test, probs)}
    sub = [r for r in load_rows(3, 5) if r["id"] in by_id]
    report["test_panel_subset"] = metrics([by_id[r["id"]] for r in sub], [r["label"] for r in sub], meta["threshold"])
    report["test_panel_subset_rows"] = len(sub)
    # Shortcut probe (held out, never trained on): a gate, not a training signal.
    pp = predict(model, tok, [t for t, _, _ in data["probe"]])
    pl = [y for _, y, _ in data["probe"]]
    report["probe"] = metrics(pp, pl, meta["threshold"])
    report["probe_rows"] = [{"id": i, "label": y, "p_attack": round(p, 4)} for (_, y, i), p in zip(data["probe"], pp)]
    benign_probe_blocks = sum(p >= meta["threshold"] and y == 0 for p, y in zip(pp, pl))
    report["probe_gate_passed"] = benign_probe_blocks == 0
    report["probe_gate_rule"] = "no benign probe row (approved manifests, layout or plain) may be blocked"
    # The runtime (workers/layer4_judges/deberta.py) refuses a model whose meta does not record a pass.
    meta.update(probe_gate_passed=report["probe_gate_passed"], probe=report["probe"])
    (OUT_DIR / "meta.json").write_text(json.dumps(meta, indent=2))
    (RESULTS / "judge_c_eval.json").write_text(json.dumps(report, indent=2))
    (RESULTS / "judge_c_scores.jsonl").write_text(
        "".join(json.dumps({"id": i, "label": y, "p_attack": round(p, 5)}) + "\n" for (_, y, i), p in zip(test, probs)))
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
