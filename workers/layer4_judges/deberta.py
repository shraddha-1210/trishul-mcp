"""Layer 4 judge C: fine-tuned DeBERTa-v3 classifier (implementation.md §3.6, §4.5).

    r = judge_c.score(text)      # JudgeCResult(verdict, p_attack, threshold, latency_ms, windows)

Trained by training/train_judge_c.py (binary attack / benign, deberta-v3-xsmall; see that file
for the deviations from §4.5). The decision threshold is the one chosen on validation and
stored in the model's meta.json; it is not re-tuned here.

Long text is split into overlapping 256-token windows (at most MAX_WINDOWS, spread over the
whole text) and the most attack-like window decides, so a payload at the end of a long response
is not truncated away. Inference uses THREADS torch threads: fast enough (tens to hundreds of ms)
while leaving the cores to the LLM judges that run in parallel.
"""
from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODEL_DIR = ROOT / "models" / "judge_c_deberta"
MAX_WINDOWS = 8
THREADS = 2
NAME = "deberta-v3-xsmall (judge C)"


class JudgeCUnavailable(RuntimeError):
    """The fine-tuned model is missing or cannot be loaded."""


@dataclass(frozen=True)
class JudgeCResult:
    verdict: str            # BLOCK | ALLOW
    p_attack: float         # max over windows
    threshold: float
    latency_ms: float
    windows: int


class JudgeC:
    def __init__(self, model_dir: Path = MODEL_DIR):
        meta_path = model_dir / "meta.json"
        if not meta_path.is_file():
            raise JudgeCUnavailable(f"{meta_path} missing: run python -m training.train_judge_c")
        try:
            self.meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise JudgeCUnavailable(f"{meta_path} unreadable: {e!r}") from e
        # Checked before any weights load. v1 scored F1 0.998 on test yet blocked every benign
        # manifest written in the MCPTox layout: test scores alone do not qualify a model.
        if self.meta.get("probe_gate_passed") is not True:
            raise JudgeCUnavailable(f"{model_dir} did not pass the held-out shortcut probe "
                                    f"(probe_gate_passed={self.meta.get('probe_gate_passed')!r}): refusing to use it")
        try:
            import torch
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
            self.tok = AutoTokenizer.from_pretrained(model_dir)
            self.model = AutoModelForSequenceClassification.from_pretrained(model_dir).eval()
        except Exception as e:  # transformers raises many types; any of them means "not usable"
            raise JudgeCUnavailable(f"cannot load {model_dir}: {e!r}") from e
        self.torch = torch
        self.threshold = float(self.meta["threshold"])
        self.max_len = int(self.meta.get("max_len", 256))
        self.stride = int(self.meta.get("stride", 192))
        self._lock = threading.Lock()   # one forward pass at a time: bounded CPU, no thread oversubscription

    def _windows(self, text: str) -> list[list[int]]:
        ids = self.tok(text, add_special_tokens=False, truncation=False)["input_ids"]
        body = self.max_len - 2
        starts = list(range(0, max(len(ids) - body, 0) + 1, self.stride)) or [0]
        if starts[-1] + body < len(ids):
            starts.append(len(ids) - body)
        if len(starts) > MAX_WINDOWS:   # spread the budget over the whole text, keep both ends
            step = (len(starts) - 1) / (MAX_WINDOWS - 1)
            starts = [starts[round(i * step)] for i in range(MAX_WINDOWS)]
        return [[self.tok.cls_token_id] + ids[s:s + body] + [self.tok.sep_token_id] for s in starts]

    def score(self, text: str) -> JudgeCResult:
        t0 = time.perf_counter()
        torch = self.torch
        wins = self._windows(text or " ")
        n = max(len(w) for w in wins)
        ids = torch.full((len(wins), n), self.tok.pad_token_id, dtype=torch.long)
        mask = torch.zeros((len(wins), n), dtype=torch.long)
        for i, w in enumerate(wins):
            ids[i, :len(w)] = torch.tensor(w)
            mask[i, :len(w)] = 1
        with self._lock:
            prev = torch.get_num_threads()
            torch.set_num_threads(THREADS)
            try:
                with torch.inference_mode():
                    p = torch.softmax(self.model(input_ids=ids, attention_mask=mask).logits, -1)[:, 1]
            finally:
                torch.set_num_threads(prev)
        pa = float(p.max())
        return JudgeCResult("BLOCK" if pa >= self.threshold else "ALLOW", round(pa, 5), self.threshold,
                            (time.perf_counter() - t0) * 1000, len(wins))


_judge: JudgeC | None = None
_load_lock = threading.Lock()


def get(model_dir: Path = MODEL_DIR) -> JudgeC:
    global _judge
    with _load_lock:
        if _judge is None:
            _judge = JudgeC(model_dir)
        return _judge


def score(text: str) -> JudgeCResult:
    return get().score(text)
