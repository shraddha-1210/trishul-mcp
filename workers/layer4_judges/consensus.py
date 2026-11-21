"""Layer 4 judge panel: consensus over several local Ollama judges (implementation.md Â§3.6).

Implemented judges: A (Llama 3.1 8B) and B (Qwen 2.5; 3B on the demo laptop, see config/layer4.yaml),
both on the same prompt, in parallel; and D (regex_judge.py), a deterministic credential detector
that runs first and is a hard veto. C (DeBERTa) is not implemented.

Vote handling, per Â§3.6 "Failure modes":
  judge timed out / unreachable / HTTP error -> dropout: it casts no vote, noted in `dropouts`
  judge output unparseable                   -> counts as a BLOCK vote (fail closed)
  every judge dropped out                    -> BLOCK, error "panel_unavailable" (there is no
                                                degraded lane: the demo policy has no human)

Consensus rule (config/layer4.yaml):
  any_block    BLOCK if any vote is BLOCK (the parser's default when the key is absent).
  unanimous    BLOCK only if every vote is BLOCK. Shipped in config/layer4.yaml: with qwen2.5:3b,
               any_block blocked 13 of 18 benign rows in the judge-only eval.

`confidence` is the agreement ratio: the share of votes that agree with the final verdict.
`error` is None when the final verdict is backed by at least one real (parsed) judge verdict.
"""
from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

from workers.layer4_judges import layer as single
from workers.layer4_judges import regex_judge

ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = ROOT / "config" / "layer4.yaml"
RULES = ("any_block", "unanimous")
DROPOUT_ERRORS = ("judge_timeout", "judge_unavailable", "judge_http_error")

_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="panel")


class PanelConfigError(RuntimeError):
    """config/layer4.yaml is missing or invalid."""


@dataclass(frozen=True)
class PanelConfig:
    judges: dict[str, str]          # judge id -> Ollama model tag, in panel order
    consensus_rule: str
    timeout_s: float
    secret_veto: bool = True        # judge D: a confirmed credential BLOCKs before any LLM call


@dataclass
class Vote:
    judge: str
    model: str
    verdict: str | None             # "BLOCK" | "ALLOW" | None (dropout)
    confidence: float | None
    reasoning: str
    latency_ms: float
    error: str | None

    def as_dict(self) -> dict:
        return {"model": self.model, "verdict": self.verdict, "confidence": self.confidence,
                "reasoning": self.reasoning, "latency_ms": round(self.latency_ms, 3),
                "error": self.error}


@dataclass
class PanelResult:
    verdict: str                    # "BLOCK" | "ALLOW"
    confidence: float | None        # agreement ratio
    reasoning: str
    latency_ms: float
    error: str | None
    rule: str
    votes: dict[str, Vote] = field(default_factory=dict)
    dropouts: list[str] = field(default_factory=list)
    secret_scan: dict | None = None  # judge D result; None when secret_veto is off

    @property
    def models(self) -> list[str]:
        return [v.model for v in self.votes.values()]

    @property
    def raw_response(self) -> str:
        return " | ".join(f"{j}: {v.reasoning}" for j, v in self.votes.items())


def parse_config(raw: dict) -> PanelConfig:
    if not isinstance(raw, dict):
        raise PanelConfigError("layer4.yaml must be a mapping")
    judges = raw.get("judges")
    if not isinstance(judges, dict) or not judges:
        raise PanelConfigError("judges must be a non-empty mapping of id -> model")
    for jid, model in judges.items():
        if not isinstance(model, str) or not model.strip():
            raise PanelConfigError(f"judge {jid!r} has no model")
    rule = raw.get("consensus_rule", "any_block")
    if rule not in RULES:
        raise PanelConfigError(f"consensus_rule must be one of {RULES}, got {rule!r}")
    timeout_ms = raw.get("judge_timeout_ms", 15000)
    if not isinstance(timeout_ms, (int, float)) or timeout_ms <= 0:
        raise PanelConfigError("judge_timeout_ms must be a positive number")
    # TRISHUL_JUDGES="A" runs a subset (e.g. on a machine that cannot hold both models).
    only = os.environ.get("TRISHUL_JUDGES")
    if only:
        keep = [j.strip() for j in only.split(",") if j.strip()]
        unknown = [j for j in keep if j not in judges]
        if unknown or not keep:
            raise PanelConfigError(f"TRISHUL_JUDGES names unknown judges: {unknown or only!r}")
        judges = {j: judges[j] for j in keep}
    veto = raw.get("secret_veto", True)
    if not isinstance(veto, bool):
        raise PanelConfigError("secret_veto must be true or false")
    return PanelConfig(judges={str(k): str(v) for k, v in judges.items()},
                       consensus_rule=rule, timeout_s=float(timeout_ms) / 1000.0, secret_veto=veto)


@lru_cache(maxsize=1)
def load_config(path: str = str(CONFIG_PATH)) -> PanelConfig:
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except OSError as e:
        raise PanelConfigError(f"cannot read {path}: {e}") from e
    return parse_config(raw)


def combine(votes: dict[str, Vote], rule: str) -> tuple[str, float | None, str | None, list[str]]:
    """(verdict, agreement ratio, error, dropouts) from per-judge votes. Pure; unit-tested."""
    dropouts = [j for j, v in votes.items() if v.verdict is None]
    cast = {j: v for j, v in votes.items() if v.verdict is not None}
    if not cast:
        return "BLOCK", None, "panel_unavailable", dropouts
    blocks = [j for j, v in cast.items() if v.verdict == "BLOCK"]
    if rule == "any_block":
        verdict = "BLOCK" if blocks else "ALLOW"
    else:  # unanimous
        verdict = "BLOCK" if len(blocks) == len(cast) else "ALLOW"
    agree = sum(1 for v in cast.values() if v.verdict == verdict)
    ratio = round(agree / len(cast), 4)
    backed = any(v.verdict == verdict and v.error is None for v in cast.values())
    error = None if backed else next(v.error for v in cast.values() if v.verdict == verdict)
    return verdict, ratio, error, dropouts


def _to_vote(jid: str, model: str, r: single.JudgeResult) -> Vote:
    verdict: str | None = r.verdict
    if r.error in DROPOUT_ERRORS:
        verdict = None
    return Vote(judge=jid, model=model, verdict=verdict, confidence=r.confidence,
                reasoning=r.reasoning, latency_ms=r.latency_ms, error=r.error)


def panel(text: str, tool_name: str, tool_description: str, *,
          config: PanelConfig | None = None, base_url: str | None = None) -> PanelResult:
    cfg = config or load_config()
    t0 = time.perf_counter()
    secret = None
    if cfg.secret_veto:
        d = regex_judge.scan(text)
        secret = {"verdict": d.verdict, "rules": sorted({f.rule for f in d.findings}),
                  "findings": [{"rule": f.rule, "span": list(f.span), "redacted": f.redacted}
                               for f in d.findings],
                  "latency_ms": round(d.latency_ms, 3)}
        if d.verdict == "BLOCK":
            # Hard veto (spec §3.6 step 3). The LLM judges are not asked: nothing they say can
            # release a credential, and skipping them saves a judge call per leak.
            return PanelResult(verdict="BLOCK", confidence=1.0,
                               reasoning=f"D ({regex_judge.MODEL}) VETO: {d.reasoning}",
                               latency_ms=(time.perf_counter() - t0) * 1000, error=None,
                               rule="secret_veto", votes={}, dropouts=[], secret_scan=secret)
    futs = {jid: _pool.submit(single.judge, text, tool_name, tool_description,
                              model=model, base_url=base_url, timeout_s=cfg.timeout_s)
            for jid, model in cfg.judges.items()}
    votes = {jid: _to_vote(jid, cfg.judges[jid], f.result()) for jid, f in futs.items()}
    verdict, ratio, error, dropouts = combine(votes, cfg.consensus_rule)
    reasoning = "; ".join(
        f"{jid} ({v.model}) {v.verdict or 'NO VOTE'}: {v.reasoning}" for jid, v in votes.items())
    return PanelResult(verdict=verdict, confidence=ratio, reasoning=reasoning,
                       latency_ms=(time.perf_counter() - t0) * 1000, error=error,
                       rule=cfg.consensus_rule, votes=votes, dropouts=dropouts,
                       secret_scan=secret)


def warmup(base_url: str | None = None, config: PanelConfig | None = None) -> dict[str, float]:
    """Load and pin every panel model. Returns seconds per judge; raises on the first failure."""
    cfg = config or load_config()
    return {jid: single.warmup(base_url=base_url, model=model) for jid, model in cfg.judges.items()}
