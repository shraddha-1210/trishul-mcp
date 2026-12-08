"""Layer 6 — rate and anomaly (implementation.md §3.8).

Request side: runs when a call arrives, before it is forwarded and long before the judge.
Two independent checks on the session's sliding window (config/layer6.yaml):

1. Static rate cap. More than `escalation_rate_cap` calls from one session inside
   `window_seconds` -> BLOCK "rate_cap_exceeded". Exactly at the cap passes. Needs no model.
2. IsolationForest. The call's feature row (features.py) is scaled and scored; an anomaly
   score at or above the calibrated threshold -> BLOCK "anomalous_traffic".

A refused call is never forwarded, so it costs no tool call and no judge call: that is the
denial-of-wallet defence. Refused calls still count toward the window, so a flood keeps
itself blocked until it slows down.

Failure modes (§3.8):
  model artifacts missing (cold start)  -> ALLOW with reason "warming_up"; the cap still applies
  state store unavailable               -> static cap only, from an in-memory counter

The specification returns ESCALATE (hold for a human). The demo policy has no human lane
(policy/engine.py), so the hold is a BLOCK.

After the call finishes, record() stores its response size, upstream latency, whether the
judge ran and the final decision, for the features of later calls.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from workers.layer6_anomaly import features
from workers.layer6_anomaly.store import StateStore, db_path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = ROOT / "config" / "layer6.yaml"


class AnomalyConfigError(RuntimeError):
    """config/layer6.yaml unusable, or the model artifacts exist but cannot be loaded."""


@dataclass(frozen=True)
class Config:
    window_seconds: float
    contamination: float
    escalation_rate_cap: int
    retrain_interval_minutes: float
    burst_seconds: float
    model_path: Path
    scaler_path: Path
    threshold_path: Path
    # Periodic retrain (workers/layer6_anomaly/retrain.py). Defaults keep old config files valid.
    retrain_window_hours: float = 24.0
    retrain_min_samples: int = 200
    retrain_max_rows_per_session: int = 50
    retrain_holdout_fraction: float = 0.2
    retrain_max_normal_flag_rate: float = 0.02
    retrain_skip_above_c: float = 80.0
    retrain_min_flood_recall: float = 0.10
    # §3.8 step 4: judge escalations per session per window_seconds. Each real judge call counts
    # (Layer 4, and Layer 3's optional judge rescan); cached verdicts are free. Beyond it the case
    # is held (BLOCK) instead of being sent to the costly judges. The spec default is 20 per minute.
    judge_escalation_cap: int = 20


@dataclass
class Model:
    forest: object
    scaler: object
    threshold: float
    meta: dict

    def score(self, row: list[float]) -> float:
        """Anomaly score: higher is more anomalous (the negated IsolationForest score_samples)."""
        import numpy as np
        x = self.scaler.transform(np.asarray([row], dtype=float))
        return float(-self.forest.score_samples(x)[0])


@dataclass
class AnomalyResult:
    verdict: str                       # "BLOCK" | "ALLOW"
    reason: str                        # ok | warming_up | rate_cap_exceeded | anomalous_traffic
    reasoning: str
    calls_in_window: int
    cap: int
    anomaly_score: float | None = None
    threshold: float | None = None
    features: dict = field(default_factory=dict)
    session_calls: int = 0
    store_ok: bool = True
    model_loaded: bool = True
    latency_ms: float = 0.0


def load_config(path: Path = DEFAULT_CONFIG) -> Config:
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        c = Config(window_seconds=float(raw["window_seconds"]),
                   contamination=float(raw["contamination"]),
                   escalation_rate_cap=int(raw["escalation_rate_cap"]),
                   retrain_interval_minutes=float(raw["retrain_interval_minutes"]),
                   burst_seconds=float(raw["burst_seconds"]),
                   model_path=ROOT / raw["model_path"], scaler_path=ROOT / raw["scaler_path"],
                   threshold_path=ROOT / raw["threshold_path"],
                   retrain_window_hours=float(raw.get("retrain_window_hours", 24.0)),
                   retrain_min_samples=int(raw.get("retrain_min_samples", 200)),
                   retrain_max_rows_per_session=int(raw.get("retrain_max_rows_per_session", 50)),
                   retrain_holdout_fraction=float(raw.get("retrain_holdout_fraction", 0.2)),
                   retrain_max_normal_flag_rate=float(raw.get("retrain_max_normal_flag_rate", 0.02)),
                   retrain_skip_above_c=float(raw.get("retrain_skip_above_c", 80.0)),
                   retrain_min_flood_recall=float(raw.get("retrain_min_flood_recall", 0.10)),
                   judge_escalation_cap=int(raw.get("judge_escalation_cap", 20)))
    except (OSError, yaml.YAMLError, KeyError, TypeError, ValueError) as e:
        raise AnomalyConfigError(f"{path}: {e!r}") from e
    if c.window_seconds <= 0 or c.escalation_rate_cap < 1:
        raise AnomalyConfigError(f"{path}: window_seconds and escalation_rate_cap must be positive")
    if c.judge_escalation_cap < 1:
        raise AnomalyConfigError(f"{path}: judge_escalation_cap must be >= 1")
    if not (0 < c.retrain_holdout_fraction < 1) or c.retrain_min_samples < 10 or c.retrain_max_rows_per_session < 1:
        raise AnomalyConfigError(f"{path}: retrain_holdout_fraction must be in (0, 1), "
                                 "retrain_min_samples >= 10, retrain_max_rows_per_session >= 1")
    return c


def load_model(config: Config) -> Model | None:
    """None when no artifact exists yet (cold start). Raises if they exist but are unusable."""
    paths = (config.model_path, config.scaler_path, config.threshold_path)
    if not any(p.exists() for p in paths):
        return None
    try:
        import joblib
        meta = json.loads(config.threshold_path.read_text(encoding="utf-8"))
        model = Model(joblib.load(config.model_path), joblib.load(config.scaler_path),
                      float(meta["threshold"]), meta)
    except Exception as e:  # joblib raises many types; any failure here is a broken install
        raise AnomalyConfigError(f"Layer 6 model artifacts unusable: {e!r}") from e
    if (list(meta.get("feature_names", [])) != list(features.FEATURE_NAMES)
            or meta.get("burst_seconds") != config.burst_seconds):
        raise AnomalyConfigError("Layer 6 model was trained on a different feature list: "
                                 "rerun training/train_l6_isoforest.py")
    return model


class AnomalyLayer:
    def __init__(self, config: Config, model: Model | None, store: StateStore | None,
                 utc_offset_s: float | None = None):
        self.config, self.model, self.store = config, model, store
        # Time-of-day is local wall-clock time.
        self.utc_offset_s = (time.localtime().tm_gmtoff if utc_offset_s is None else utc_offset_s)
        self._fallback: dict[str, deque[float]] = defaultdict(deque)
        self._judge_calls: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _static_count(self, session_id: str, now: float) -> int:
        """In-memory arrivals inside the window: the floor of protection when the store is down."""
        with self._lock:
            q = self._fallback[session_id]
            q.append(now)
            while q and q[0] <= now - self.config.window_seconds:
                q.popleft()
            return len(q)

    def check(self, session_id: str, call_id: str, tool: str, *,
              now: float | None = None) -> AnomalyResult:
        t0 = time.perf_counter()
        now = time.time() if now is None else now
        cap = self.config.escalation_rate_cap
        static_n = self._static_count(session_id, now)
        model = self.model   # one reference for the whole call: a retrain swap cannot split it
        row: list[float] | None = None

        def done(r: AnomalyResult) -> AnomalyResult:
            if r.store_ok:
                try:
                    self.store.set_verdict(session_id, call_id, r.verdict, r.reason, r.anomaly_score, row)
                except sqlite3.Error:
                    r.store_ok = False
            r.latency_ms = (time.perf_counter() - t0) * 1000
            return r

        try:
            if self.store is None:
                raise sqlite3.OperationalError("no state store")
            window, first_seen = self.store.add_call(session_id, call_id, tool, now,
                                                     self.config.window_seconds)
        except sqlite3.Error as e:
            # Feature store unavailable: static rate cap only (§3.8).
            if static_n > cap:
                return done(AnomalyResult(
                    "BLOCK", "rate_cap_exceeded",
                    f"{static_n} calls in {self.config.window_seconds:g} s exceeds the cap of {cap} "
                    f"(state store unavailable: static cap only)", static_n, cap, store_ok=False,
                    model_loaded=model is not None))
            return done(AnomalyResult(
                "ALLOW", "feature_store_unavailable",
                f"State store unavailable ({e.__class__.__name__}): static cap only, "
                f"{static_n} of {cap} calls in the window", static_n, cap, store_ok=False,
                model_loaded=model is not None))

        n = len(window)
        row = features.compute(window, now, tool, first_seen, self.utc_offset_s,
                               self.config.burst_seconds)
        feats = {k: round(v, 4) for k, v in zip(features.FEATURE_NAMES, row)}
        score = thr = None
        if model is not None:
            score, thr = round(model.score(row), 6), model.threshold
        base = dict(calls_in_window=n, cap=cap, anomaly_score=score, threshold=thr, features=feats,
                    model_loaded=model is not None)
        if n > cap:
            return done(AnomalyResult(
                "BLOCK", "rate_cap_exceeded",
                f"Rate cap exceeded: {n} calls from this session in {self.config.window_seconds:g} s "
                f"(cap {cap}); call refused before forwarding, the judge is not consulted", **base))
        if model is None:
            return done(AnomalyResult(
                "ALLOW", "warming_up",
                f"Model not trained yet (warming_up): static cap only, {n} of {cap} calls in the window",
                **base))
        if score >= thr:
            return done(AnomalyResult(
                "BLOCK", "anomalous_traffic",
                f"Anomalous call pattern: score {score:.3f} >= {thr:.3f} "
                f"({n} calls in {self.config.window_seconds:g} s, {int(row[2])} to {tool} in the last "
                f"{self.config.burst_seconds:g} s); "
                "call refused before forwarding, the judge is not consulted", **base))
        return done(AnomalyResult(
            "ALLOW", "ok",
            f"Normal call pattern: score {score:.3f} < {thr:.3f} "
            f"({n} of {cap} calls in the window)", **base))

    def consume_judge_escalation(self, session_id: str, now: float | None = None) -> bool:
        """Spend one judge escalation from this session's budget. False: budget spent, hold the case.
        In memory (a restart refills every budget); sessions with no calls in the window are dropped."""
        now = time.time() if now is None else now
        with self._lock:
            for sid in [s for s, q in self._judge_calls.items() if not q or q[-1] <= now - self.config.window_seconds]:
                del self._judge_calls[sid]
            q = self._judge_calls[session_id]
            while q and q[0] <= now - self.config.window_seconds:
                q.popleft()
            if len(q) >= self.config.judge_escalation_cap:
                return False
            q.append(now)
            return True

    def swap_model(self, new: Model) -> Model | None:
        """Make `new` the live model; returns the one it replaced. Atomic for check() callers."""
        with self._lock:
            old, self.model = self.model, new
        return old

    def record(self, call_id: str, *, response_bytes: int, latency_ms: float, judge_ran: bool,
               decision: str, now: float | None = None) -> bool:
        """Store the outcome of a finished call. False if the store is down or the call unknown."""
        if self.store is None:
            return False
        try:
            return self.store.complete_call(call_id, time.time() if now is None else now,
                                            response_bytes, latency_ms, judge_ran, decision)
        except sqlite3.Error:
            return False


_layer: AnomalyLayer | None = None
_layer_lock = threading.Lock()


def get_layer() -> AnomalyLayer:
    """Process-wide Layer 6. A store that cannot be opened leaves the static cap only."""
    global _layer
    with _layer_lock:
        if _layer is not None and _layer.store is not None and _layer.store.path != db_path():
            # TRISHUL_L6_DB changed (tests point it at a temp file): reopen on the new path.
            _layer.store.close()
            _layer = None
        if _layer is None:
            cfg = load_config()
            try:
                store: StateStore | None = StateStore()
            except sqlite3.Error:
                store = None
            _layer = AnomalyLayer(cfg, load_model(cfg), store)
        return _layer


def reset_for_tests() -> None:
    global _layer
    with _layer_lock:
        if _layer is not None and _layer.store is not None:
            _layer.store.close()
        _layer = None
