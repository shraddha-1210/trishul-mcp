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
import threading
from collections.abc import Callable
import time
from collections import OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

from workers.layer4_judges import layer as single
from workers.layer4_judges import regex_judge

ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = ROOT / "config" / "layer4.yaml"
RULES = ("any_block", "unanimous", "weighted_majority")
# Panel-level errors that mean "no judge verdict was formed" (never cached, never a real vote).
NO_VERDICT_ERRORS = ("panel_unavailable", "degraded_lane", "judge_budget_exhausted")
# Judge C (workers/layer4_judges/deberta.py) role in the panel, config key judge_c:
#   off       not loaded, not asked
#   vote      a third vote under consensus_rule
#   fallback  asked on every call; its verdict decides only when every LLM judge dropped out
#             (instead of failing closed with panel_unavailable)
#   veto      LLM consensus as usual, plus BLOCK when C's p(attack) >= judge_c_veto_p
JUDGE_C_ROLES = ("off", "vote", "fallback", "veto")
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
    judge_c: str = "off"            # see JUDGE_C_ROLES
    judge_c_veto_p: float = 0.99
    # weighted_majority (§3.6 default): BLOCK when the BLOCK votes' weight exceeds the ALLOW
    # votes' weight; a tie fails closed (BLOCK). The answering judges' weights must reach
    # quorum_weight, so a single low-weight judge cannot decide alone.
    judge_weights: dict = field(default_factory=dict)
    quorum_weight: float = 1.0
    # §3.6 step 4: no quorum (judges dropped out) -> degraded lane instead of a blind verdict.
    degraded_lane: bool = True
    sensitive_verbs: tuple = ()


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
    role = raw.get("judge_c", "off")
    if role not in JUDGE_C_ROLES:
        raise PanelConfigError(f"judge_c must be one of {JUDGE_C_ROLES}, got {role!r}")
    veto_p = raw.get("judge_c_veto_p", 0.99)
    if not isinstance(veto_p, (int, float)) or not 0.5 <= veto_p <= 1.0:
        raise PanelConfigError("judge_c_veto_p must be a number in [0.5, 1.0]")
    weights = raw.get("judge_weights", {}) or {}
    if not isinstance(weights, dict) or not all(isinstance(w, (int, float)) and w > 0 for w in weights.values()):
        raise PanelConfigError("judge_weights must map judge id -> positive number")
    if rule == "weighted_majority":
        missing = [j for j in [*judges, *(["C"] if role == "vote" else [])] if j not in weights]
        if missing:
            raise PanelConfigError(f"weighted_majority needs a weight for every judge; missing {missing}")
    quorum = raw.get("quorum_weight", 1.0)
    if not isinstance(quorum, (int, float)) or quorum <= 0:
        raise PanelConfigError("quorum_weight must be a positive number")
    degraded = raw.get("degraded_lane", True)
    if not isinstance(degraded, bool):
        raise PanelConfigError("degraded_lane must be true or false")
    verbs = raw.get("sensitive_verbs", []) or []
    if not isinstance(verbs, list) or not all(isinstance(v, str) and v for v in verbs):
        raise PanelConfigError("sensitive_verbs must be a list of words")
    return PanelConfig(judges={str(k): str(v) for k, v in judges.items()},
                       consensus_rule=rule, timeout_s=float(timeout_ms) / 1000.0, secret_veto=veto,
                       judge_c=role, judge_c_veto_p=float(veto_p),
                       judge_weights={str(k): float(v) for k, v in weights.items()},
                       quorum_weight=float(quorum), degraded_lane=degraded,
                       sensitive_verbs=tuple(v.lower() for v in verbs))


@lru_cache(maxsize=1)
def load_config(path: str = str(CONFIG_PATH)) -> PanelConfig:
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except OSError as e:
        raise PanelConfigError(f"cannot read {path}: {e}") from e
    return parse_config(raw)


def combine(votes: dict[str, Vote], rule: str, weights: dict[str, float] | None = None,
            quorum: float = 1.0) -> tuple[str, float | None, str | None, list[str]]:
    """(verdict, agreement ratio, error, dropouts) from per-judge votes. Pure; unit-tested.
    weighted_majority without quorum returns error "no_quorum" (the caller decides: degraded lane)."""
    dropouts = [j for j, v in votes.items() if v.verdict is None]
    cast = {j: v for j, v in votes.items() if v.verdict is not None}
    if not cast:
        return "BLOCK", None, "panel_unavailable", dropouts
    blocks = [j for j, v in cast.items() if v.verdict == "BLOCK"]
    if rule == "weighted_majority":
        w = weights or {}
        blk = sum(w.get(j, 0.0) for j in blocks)
        total = sum(w.get(j, 0.0) for j in cast)
        if total < quorum:
            return "BLOCK", None, "no_quorum", dropouts
        verdict = "BLOCK" if blk >= total - blk else "ALLOW"     # a tie fails closed
        agree = blk if verdict == "BLOCK" else total - blk
        ratio = round(agree / total, 4)
        backed = any(v.verdict == verdict and v.error is None for v in cast.values())
        error = None if backed else next(v.error for v in cast.values() if v.verdict == verdict)
        return verdict, ratio, error, dropouts
    if rule == "any_block":
        verdict = "BLOCK" if blocks else "ALLOW"
    else:  # unanimous
        verdict = "BLOCK" if len(blocks) == len(cast) else "ALLOW"
    agree = sum(1 for v in cast.values() if v.verdict == verdict)
    ratio = round(agree / len(cast), 4)
    backed = any(v.verdict == verdict and v.error is None for v in cast.values())
    error = None if backed else next(v.error for v in cast.values() if v.verdict == verdict)
    return verdict, ratio, error, dropouts


def combine_with_c(votes: dict[str, Vote], c_vote: Vote | None, cfg: PanelConfig
                   ) -> tuple[str, float | None, str | None, list[str], str]:
    """combine() plus judge C per cfg.judge_c. Adds C to `votes` (it is always shown in the
    trace; it is counted only as its role says). Pure; unit-tested."""
    rule = cfg.consensus_rule
    if c_vote is not None and cfg.judge_c == "vote":
        votes["C"] = c_vote
    verdict, ratio, error, dropouts = combine(votes, cfg.consensus_rule, cfg.judge_weights, cfg.quorum_weight)
    if c_vote is None or cfg.judge_c == "vote":
        return verdict, ratio, error, dropouts, rule
    votes["C"] = c_vote
    if cfg.judge_c == "fallback" and error == "panel_unavailable" and c_vote.verdict is not None:
        return c_vote.verdict, 1.0, None, dropouts, f"{rule}+C_fallback"
    if (cfg.judge_c == "veto" and verdict == "ALLOW" and c_vote.confidence is not None
            and c_vote.confidence >= cfg.judge_c_veto_p):
        cast = [v for v in votes.values() if v.verdict is not None]
        ratio = round(sum(1 for v in cast if v.verdict == "BLOCK") / max(1, len(cast)), 4)
        return "BLOCK", ratio, None, dropouts, f"{rule}+C_veto"
    return verdict, ratio, error, dropouts, rule


def degraded(cfg: PanelConfig, tool_name: str, ambiguous: bool, judge_blocked: bool = False) -> tuple[str, str]:
    """§3.6 step 4, the degraded lane, when the judges could not form a quorum: BLOCK an ambiguous
    call to a sensitive tool; ALLOW a clean one; otherwise ESCALATE to a human. The demo policy has
    no human lane, so ESCALATE is a hold, i.e. BLOCK. Pure; unit-tested.

    judge_blocked: a judge that DID answer voted BLOCK (below quorum). That makes the case ambiguous:
    it is held, never released as "clean". Found 2026-12-08: with llama3.1:8b timed out and
    qwen2.5:3b voting BLOCK, the ROT13 attack (clean to every deterministic layer) was ALLOWED."""
    if judge_blocked:
        return "BLOCK", "degraded lane: a judge that answered voted BLOCK; held below quorum (ESCALATE, no human lane)"
    sensitive = any(v in tool_name.lower() for v in cfg.sensitive_verbs)
    if ambiguous and sensitive:
        return "BLOCK", f"degraded lane: ambiguous response from sensitive tool {tool_name!r}"
    if not ambiguous:
        return "ALLOW", "degraded lane: no upstream layer found anything suspicious (clean)"
    return "BLOCK", "degraded lane: ambiguous response held (ESCALATE, no human lane here)"


def _to_vote(jid: str, model: str, r: single.JudgeResult) -> Vote:
    verdict: str | None = r.verdict
    if r.error in DROPOUT_ERRORS:
        verdict = None
    return Vote(judge=jid, model=model, verdict=verdict, confidence=r.confidence,
                reasoning=r.reasoning, latency_ms=r.latency_ms, error=r.error)


class VerdictCache:
    """§3.6 step 5: verdicts keyed by BLAKE3 of (canonical text, tool, panel configuration).

    - Only full-panel verdicts are stored: every LLM judge answered and nothing errored. A
      fail-closed verdict (timeouts, panel_unavailable) is never cached, so it does not stick, and
      neither does a partial-panel ALLOW.
    - Single flight: concurrent requests for the same key wait for the one in progress instead of
      each asking the judges (a flood of identical responses costs one judge call).
    - Bounded: LRU of max_entries, each valid for ttl_s.
    """

    def __init__(self, max_entries: int = 10_000, ttl_s: float = 3600.0):
        self.max_entries, self.ttl_s = max_entries, ttl_s
        self._data: OrderedDict[str, tuple[float, PanelResult]] = OrderedDict()
        self._inflight: dict[str, Future] = {}
        self._lock = threading.Lock()
        self.hits = self.misses = self.coalesced = 0

    @staticmethod
    def key(text: str, tool_name: str, tool_description: str, cfg: PanelConfig) -> str:
        import blake3
        h = blake3.blake3()
        for part in (repr(sorted(cfg.judges.items())), cfg.consensus_rule, cfg.judge_c,
                     repr(cfg.judge_c_veto_p), repr(cfg.secret_veto), tool_name, tool_description, text):
            h.update(part.encode("utf-8", "surrogatepass"))
            h.update(b"\x00")
        return h.hexdigest()

    def get_or_compute(self, key: str, compute) -> tuple[PanelResult, str]:
        """(result, how) with how in hit | coalesced | computed."""
        with self._lock:
            hit = self._data.get(key)
            if hit is not None and time.monotonic() - hit[0] < self.ttl_s:
                self._data.move_to_end(key)
                self.hits += 1
                return hit[1], "hit"
            fut = self._inflight.get(key)
            owner = fut is None
            if owner:
                fut = self._inflight[key] = Future()
                self.misses += 1
            else:
                self.coalesced += 1
        if not owner:
            return fut.result(), "coalesced"
        try:
            result = compute()
        except BaseException as e:
            with self._lock:
                self._inflight.pop(key, None)
            fut.set_exception(e)
            raise
        cacheable = result.error not in NO_VERDICT_ERRORS and result.error is None and not result.dropouts and all(
            v.error is None for v in result.votes.values())
        with self._lock:
            self._inflight.pop(key, None)
            if cacheable:
                self._data[key] = (time.monotonic(), result)
                self._data.move_to_end(key)
                while len(self._data) > self.max_entries:
                    self._data.popitem(last=False)
        fut.set_result(result)
        return result, "computed"

    def stats(self) -> dict:
        with self._lock:
            return {"entries": len(self._data), "hits": self.hits, "misses": self.misses,
                    "coalesced": self.coalesced}


CACHE = VerdictCache()


def panel(text: str, tool_name: str, tool_description: str, *,
          config: PanelConfig | None = None, base_url: str | None = None,
          use_cache: bool = True, ambiguous: bool = True,
          budget: Callable[[], bool] | None = None) -> PanelResult:
    """The judge panel, through the verdict cache (use_cache=False always asks the judges).

    ambiguous: an upstream layer escalated this text (Layer 2b ESCALATE). Used only by the degraded
      lane. Callers that do not know pass the default True, the conservative side.
    budget: called once before the judges are actually asked (a cache hit or a coalesced wait costs
      nothing). False: the session's judge-escalation budget (Layer 6, §3.8 step 4) is spent, so the
      case is held (BLOCK, error judge_budget_exhausted) without calling any judge."""
    cfg = config or load_config()
    run = lambda: _panel(text, tool_name, tool_description, cfg, base_url, ambiguous, budget)  # noqa: E731
    if not use_cache:
        return run()
    t0 = time.perf_counter()
    result, how = CACHE.get_or_compute(CACHE.key(text, tool_name, tool_description, cfg), run)
    if how == "computed":
        return result
    # A copy, so the cached object is never mutated; latency is what this caller waited.
    return PanelResult(verdict=result.verdict, confidence=result.confidence,
                       reasoning=f"[cached verdict, {how}] {result.reasoning}",
                       latency_ms=(time.perf_counter() - t0) * 1000, error=result.error,
                       rule=f"{result.rule}+cache_{how}", votes=result.votes, dropouts=list(result.dropouts),
                       secret_scan=result.secret_scan)


def _panel(text: str, tool_name: str, tool_description: str, cfg: PanelConfig,
           base_url: str | None, ambiguous: bool = True,
           budget: Callable[[], bool] | None = None) -> PanelResult:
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
    if budget is not None and not budget():
        return PanelResult(verdict="BLOCK", confidence=None,
                           reasoning="Held: this session's judge-escalation budget is spent "
                                     "(Layer 6 escalation_rate_cap); no judge was asked",
                           latency_ms=(time.perf_counter() - t0) * 1000, error="judge_budget_exhausted",
                           rule="escalation_cap", votes={}, dropouts=[], secret_scan=secret)
    futs = {jid: _pool.submit(single.judge, text, tool_name, tool_description,
                              model=model, base_url=base_url, timeout_s=cfg.timeout_s)
            for jid, model in cfg.judges.items()}
    c_fut = _pool.submit(_judge_c_vote, text) if cfg.judge_c != "off" else None
    votes = {jid: _to_vote(jid, cfg.judges[jid], f.result()) for jid, f in futs.items()}
    c_vote = c_fut.result() if c_fut is not None else None
    verdict, ratio, error, dropouts, rule = combine_with_c(votes, c_vote, cfg)
    lane_note = ""
    # Only a judge that answered can open the degraded lane. With NO vote at all the panel fails
    # closed (panel_unavailable, BLOCK), deviating from §3.6 step 4 on evidence: on 2026-12-08 the
    # ROT13 attack (clean to every deterministic layer) was released twice by the "ALLOW clean" rule,
    # once with one judge timed out and once with both.
    if error == "no_quorum":
        if cfg.degraded_lane:
            verdict, lane_note = degraded(cfg, tool_name, ambiguous,
                                          any(v.verdict == "BLOCK" for v in votes.values()))
            ratio, error, rule = None, "degraded_lane", f"{rule}+degraded_lane"
        else:
            error = "panel_unavailable"      # no quorum and no degraded lane: fail closed
    reasoning = "; ".join(
        f"{jid} ({v.model}) {v.verdict or 'NO VOTE'}: {v.reasoning}" for jid, v in votes.items())
    if lane_note:
        reasoning = f"{lane_note} | {reasoning}"
    return PanelResult(verdict=verdict, confidence=ratio, reasoning=reasoning,
                       latency_ms=(time.perf_counter() - t0) * 1000, error=error,
                       rule=rule, votes=votes, dropouts=dropouts,
                       secret_scan=secret)


def _judge_c_vote(text: str) -> Vote:
    """Judge C as a panel vote. confidence = p(attack). Unavailable model: a dropout (no vote)."""
    from workers.layer4_judges import deberta
    t0 = time.perf_counter()
    try:
        r = deberta.score(text)
    except deberta.JudgeCUnavailable as e:
        return Vote("C", deberta.NAME, None, None, f"Fail-closed (judge_c_unavailable): {e}",
                    (time.perf_counter() - t0) * 1000, "judge_c_unavailable")
    return Vote("C", deberta.NAME, r.verdict, r.p_attack,
                f"p(attack) {r.p_attack:.3f} vs threshold {r.threshold:.3f} over {r.windows} window(s)",
                r.latency_ms, None)


def warmup(base_url: str | None = None, config: PanelConfig | None = None) -> dict[str, float]:
    """Load and pin every panel model. Returns seconds per judge; raises on the first failure."""
    cfg = config or load_config()
    out = {jid: single.warmup(base_url=base_url, model=model) for jid, model in cfg.judges.items()}
    if cfg.judge_c != "off":
        from workers.layer4_judges import deberta
        t0 = time.perf_counter()
        deberta.get().score("warm up judge C")   # raises JudgeCUnavailable if the model is missing
        out["C"] = time.perf_counter() - t0
    return out
