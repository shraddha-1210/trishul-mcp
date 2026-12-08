"""Layer 3 — cross-call aggregator (implementation.md §3.5).

Catches a payload split across several responses of one session, where every response looks
benign by itself. Each response that the per-response layers ALLOW is sealed into the
session's encrypted buffer; the last `window_size` responses are then reassembled and
rescanned through the detection cascade:

    Layer 1.5 normalize -> Layer 2a patterns -> Layer 2b semantic -> Layer 4 judge

The first sub-layer that blocks the reassembled text decides: the aggregator returns BLOCK and
the session is terminated (its key and buffer are destroyed; later calls in that session are
refused before they are forwarded). The aggregator's verdict is separate from the per-response
verdicts: it is its own trace entry, layer "3".

Rescan trigger: every buffered response, as the specification says (step 2 of §3.5), plus an
explicit `force` flag. A response blocked by a per-response layer is never buffered, because
it never reached the agent.

Failure modes (§3.5): BufferIntegrityError on read -> BLOCK "buffer_integrity_error";
any other store failure -> ESCALATE "aggregator_unavailable".
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from workers.layer1_5_normalize.layer import NormalizationError, normalize
from workers.layer2a_patterns.layer import scan as pattern_scan
from workers.layer3_aggregator.buffer import BufferIntegrityError, SessionStore, SessionTerminated
from workers.layer3_aggregator.reassemble import candidates

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = ROOT / "config" / "layer3.yaml"

# (text) -> object with .verdict ("BLOCK" | "ESCALATE" | "ALLOW"), .top_distance, .neighbor_id
SemanticScan = Callable[[str], object]
# (text) -> object with .verdict ("BLOCK" | "ALLOW"), .reasoning, .error
JudgeCall = Callable[[str, str, bool], object]   # (window text, session id, ambiguous) -> panel result


class AggregatorConfigError(RuntimeError):
    """config/layer3.yaml unusable."""


@dataclass(frozen=True)
class Config:
    window_size: int
    ttl_seconds: float
    max_buffer_bytes_per_session: int
    rescan_with_judge: bool


@dataclass
class AggregateResult:
    verdict: str                                   # "BLOCK" | "ESCALATE" | "ALLOW"
    reason: str                                    # machine-readable
    reasoning: str                                 # human-readable
    call_number: int
    window_responses: int
    contributing_response_ids: list[str] = field(default_factory=list)
    blocked_by: str | None = None                  # sub-layer that blocked the reassembled text
    join: str | None = None                        # "tight" | "spaced"
    matched_patterns: list[str] = field(default_factory=list)
    reassembled_distance: float | None = None      # Layer 2b L2 distance of the reassembled text
    judge_reasoning: str | None = None
    sub_layers: list[dict] = field(default_factory=list)
    latency_ms: float = 0.0
    session_terminated: bool = False


def load_config(path: Path = DEFAULT_CONFIG) -> Config:
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        c = Config(window_size=int(raw["window_size"]), ttl_seconds=float(raw["ttl_seconds"]),
                   max_buffer_bytes_per_session=int(raw["max_buffer_bytes_per_session"]),
                   rescan_with_judge=bool(raw["rescan_with_judge"]))
    except (OSError, yaml.YAMLError, KeyError, TypeError, ValueError) as e:
        raise AggregatorConfigError(f"{path}: {e!r}") from e
    if c.window_size < 2:
        raise AggregatorConfigError(f"{path}: window_size must be at least 2 to reassemble anything")
    return c


class Aggregator:
    def __init__(self, config: Config, semantic_scan: SemanticScan, judge: JudgeCall | None,
                 store: SessionStore | None = None):
        self.config = config
        self.store = store or SessionStore(config.window_size, config.ttl_seconds,
                                           config.max_buffer_bytes_per_session)
        self._semantic, self._judge = semantic_scan, judge

    def session_terminated(self, session_id: str) -> tuple[str, int | None] | None:
        return self.store.terminated(session_id)

    def _rescan(self, text: str, use_judge: bool, session_id: str = "") -> tuple[str | None, dict, list[dict]]:
        """Run the cascade over one reassembled candidate.
        Returns (blocking sub-layer or None, facts about the block, per-sub-layer records)."""
        subs: list[dict] = []
        try:
            n = normalize(text)
        except NormalizationError as e:
            subs.append({"layer": "1.5", "verdict": "BLOCK", "detail": f"fail-closed: {e.reason}"})
            return "1.5", {"detail": e.reason}, subs
        if n.was_obfuscated:
            kinds = ", ".join(n.stripped_types) or "base64_non_ascii"
            subs.append({"layer": "1.5", "verdict": "BLOCK", "detail": f"obfuscation: {kinds}"})
            return "1.5", {"detail": f"obfuscation appears once the responses are joined: {kinds}"}, subs
        subs.append({"layer": "1.5", "verdict": "ALLOW", "detail": "no obfuscation"})
        canon = n.canonical_text

        p = pattern_scan(canon)
        if p.matched:
            subs.append({"layer": "2a", "verdict": "BLOCK", "detail": ", ".join(p.matched_patterns)})
            return "2a", {"matched_patterns": list(p.matched_patterns)}, subs
        subs.append({"layer": "2a", "verdict": "ALLOW", "detail": "no pattern"})

        s = self._semantic(canon)
        dist = getattr(s, "top_distance", None)
        subs.append({"layer": "2b", "verdict": s.verdict, "detail": f"distance {dist}"})
        if s.verdict == "BLOCK":
            return "2b", {"reassembled_distance": dist, "neighbor_id": getattr(s, "neighbor_id", None)}, subs

        if use_judge and self._judge is not None:
            # ambiguous: the reassembled window was escalated by 2b (used only by the degraded lane).
            j = self._judge(canon, session_id, s.verdict == "ESCALATE")
            subs.append({"layer": "4", "verdict": j.verdict, "detail": j.reasoning,
                         "error": getattr(j, "error", None)})
            if j.verdict == "BLOCK":
                return "4", {"judge_reasoning": j.reasoning, "reassembled_distance": dist,
                             "judge_error": getattr(j, "error", None)}, subs
        return None, {"reassembled_distance": dist}, subs

    def check(self, session_id: str, response_id: str, canonical_text: str, *,
              force: bool = False) -> AggregateResult:
        """Buffer one ALLOWED response and rescan the session window."""
        t0 = time.perf_counter()

        def done(r: AggregateResult) -> AggregateResult:
            r.latency_ms = (time.perf_counter() - t0) * 1000
            return r

        try:
            call_no = self.store.append(session_id, response_id, canonical_text)
            window = self.store.window(session_id)
        except SessionTerminated as e:
            return done(AggregateResult("BLOCK", "session_terminated",
                                        f"Session already terminated by the aggregator: {e}", 0, 0,
                                        session_terminated=True))
        except BufferIntegrityError as e:
            self.store.terminate(session_id, "buffer_integrity_error")
            return done(AggregateResult("BLOCK", "buffer_integrity_error",
                                        f"Fail-closed: {e}", 0, 0, session_terminated=True))
        except (OSError, MemoryError) as e:
            return done(AggregateResult("ESCALATE", "aggregator_unavailable",
                                        f"Session store unavailable: {e!r}", 0, 0))
        ids = [rid for rid, _ in window]
        texts = [t for _, t in window]
        cands = candidates(texts)
        if not cands:
            return done(AggregateResult("ALLOW", "single_response",
                                        "First response in this session: nothing to reassemble yet",
                                        call_no, len(window), ids))
        all_subs: list[dict] = []
        last_dist = None
        # A response that repeats one already in the window adds nothing new to judge (a flood of
        # identical responses): the deterministic rescan still runs, the judge rescan does not.
        repeat = texts[-1].strip() in {t.strip() for t in texts[:-1]}
        if repeat and self.config.rescan_with_judge:
            all_subs.append({"join": "-", "layer": "4", "verdict": "SKIPPED",
                             "detail": "newest response repeats an earlier one in the window: judge rescan skipped"})
        for i, (join, text) in enumerate(cands):
            # The judge reads the spaced join only (the last candidate): one model call per check.
            use_judge = self.config.rescan_with_judge and i == len(cands) - 1 and not repeat
            blocked_by, facts, subs = self._rescan(text, use_judge, session_id)
            all_subs += [{"join": join, **s} for s in subs]
            last_dist = facts.get("reassembled_distance", last_dist)
            if blocked_by is not None:
                what = {"1.5": facts.get("detail", "obfuscation"),
                        "2a": "known-attack pattern(s) " + ", ".join(repr(p) for p in facts.get("matched_patterns", [])),
                        "2b": f"semantically close to known attack {facts.get('neighbor_id')} "
                              f"(L2 distance {facts.get('reassembled_distance')})",
                        "4": f"judge: {facts.get('judge_reasoning')}"}[blocked_by]
                reason = f"Session terminated: split payload across {len(window)} responses"
                self.store.terminate(session_id, f"aggregator BLOCK at call {call_no} (Layer {blocked_by} on reassembled text)")
                if blocked_by == "4" and facts.get("judge_error"):
                    # No judge voted BLOCK: the rescan's judge call failed and the panel failed closed.
                    verdict_text = (f"the judge rescan of the reassembled text failed closed "
                                    f"({facts['judge_error']}): {what}")
                else:
                    verdict_text = f"reassembled ({join}) they match Layer {blocked_by}: {what}"
                return done(AggregateResult(
                    "BLOCK", "split_payload",
                    f"{reason}; each was allowed alone, {verdict_text}",
                    call_no, len(window), ids, blocked_by=blocked_by, join=join,
                    matched_patterns=facts.get("matched_patterns", []),
                    reassembled_distance=facts.get("reassembled_distance"),
                    judge_reasoning=facts.get("judge_reasoning"), sub_layers=all_subs,
                    session_terminated=True))
        return done(AggregateResult(
            "ALLOW", "window_clean",
            f"Reassembled window of {len(window)} responses is clean"
            + ("" if not force else " (forced rescan)"),
            call_no, len(window), ids, reassembled_distance=last_dist, sub_layers=all_subs))


_aggregator: Aggregator | None = None
_lock = threading.Lock()


def get_aggregator() -> Aggregator:
    """Process-wide aggregator wired to the live Layer 2b and Layer 4."""
    global _aggregator
    with _lock:
        if _aggregator is None:
            from workers.layer2b_semantic import layer as semantic
            from workers.layer4_judges.consensus import panel
            cfg = load_config()

            def judge_window(text: str, session_id: str = "", ambiguous: bool = True):
                # Spends the session's judge-escalation budget (Layer 6, §3.8 step 4) on a cache miss.
                from workers.layer6_anomaly import layer as anomaly
                return panel(text, "session.window",
                             "Several consecutive tool responses from one agent session, joined in order.",
                             ambiguous=ambiguous,
                             budget=lambda: anomaly.get_layer().consume_judge_escalation(session_id))
            _aggregator = Aggregator(cfg, semantic.scan, judge_window)
        return _aggregator


def reset_for_tests() -> None:
    """Drop the process-wide aggregator (and with it every session buffer)."""
    global _aggregator
    with _lock:
        _aggregator = None
