"""Layer 6 periodic retrain (implementation.md §3.8 step 5: "Periodically retrain the
IsolationForest on the latest normal window").

    result = run_once(get_layer())          # the backend calls this every retrain_interval_minutes

What one run does:
1. Collect "normal" traffic: feature rows of calls from the last `retrain_window_hours` that
   Layer 6 allowed AND whose final verdict was ALLOW, at most `retrain_max_rows_per_session`
   per session, so one session cannot dominate (or poison) the baseline.
2. Skip if there are fewer than `retrain_min_samples` rows, or the CPU is at or above
   `retrain_skip_above_c` (thermal: the laptop must not be pushed by background work).
3. Hold out `retrain_holdout_fraction` of the rows (by session), fit StandardScaler +
   IsolationForest on the rest (single-threaded, same hyperparameters as the offline trainer).
4. Threshold: on the labelled synthetic calibration probes (benign + denial-of-wallet sessions,
   seed 602, static cap off), the threshold that catches the most flood sessions while flagging
   no more benign sessions than the live model (+1 % slack): same benign cost, compared fairly.
5. Promotion gates. The candidate replaces the live model only if
     0. the candidate alone catches at least retrain_min_flood_recall of the probe floods, and
     a. on the synthetic probes, scored with the static cap OFF (the cap alone catches every
        probe flood, which would hide a degraded model), it catches at least as many flood
        sessions as the live model (minus one of slack) and flags no more benign sessions
        (plus 1 % slack), and
     b. it flags at most `retrain_max_normal_flag_rate` of the held-out real normal rows.
   Otherwise the live model stays and the result says which gate failed.
6. Promote: write the artifacts to temp files and os.replace them over the configured paths
   (the previous artifacts are kept as *.prev for rollback), then swap the in-memory model.

Not done here: per-tool or per-server models, and drift alarms. Synthetic probes are what
anchors "still catches floods"; they are synthetic, like the original training data.
"""
from __future__ import annotations

import json
import os
import random
import shutil
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import numpy as np

from workers.layer6_anomaly import features
from workers.layer6_anomaly.layer import AnomalyLayer, Model

PROBE_BENIGN, PROBE_DOW = 300, 100      # synthetic calibration sessions per run (cheap: no model calls)
NO_CAP = 10**9   # probes are scored with the static cap switched off: the cap alone catches every
                 # probe flood, so a cap-inclusive score cannot see the model getting worse
_PROBES: list | None = None


@dataclass
class RetrainResult:
    status: str            # promoted | rejected | skipped | error
    reason: str
    at: str
    rows: int = 0
    sessions: int = 0
    seconds: float = 0.0
    candidate: dict = field(default_factory=dict)
    live: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return asdict(self)


def _cpu_temperature() -> float | None:
    """Host CPU temperature where it can be read (eval/thermal.py on Windows); None elsewhere."""
    try:
        from eval.thermal import temperature
    except ImportError:   # the Docker image ships without eval/: no sensor there anyway
        return None
    return temperature()


def _probes(cfg) -> list:
    global _PROBES
    if _PROBES is None:
        from training import train_l6_isoforest as offline
        _PROBES = offline.build("calibrate", cfg.window_seconds, cfg.burst_seconds,
                                n_benign=PROBE_BENIGN, n_dow=PROBE_DOW)
    return _PROBES


def _probe_outcome(forest, scaler, threshold: float | None, cfg, max_benign_fp: int | None = None) -> dict:
    """Model-only session outcome on the probes (cap off).

    threshold None: choose one at the live model's operating point. Among thresholds that flag
    at most `max_benign_fp` benign probe sessions, take the one that catches the most floods
    (ties: the higher threshold, fewer benign calls refused). Comparing the candidate at the same
    benign cost as the live model is what makes "catches at least as many floods" meaningful;
    an F1 peak would pick a different, more aggressive operating point."""
    from training import train_l6_isoforest as offline
    data = _probes(cfg)
    scores = offline.score_all(forest, scaler, data)
    if threshold is None:
        table = offline.sweep(data, scores, NO_CAP)
        if max_benign_fp is None:
            threshold = offline.pick_f1_peak(table)["threshold"]
        else:
            ok = [r for r in table if r["fp"] <= max_benign_fp]
            if not ok:       # cannot match the live benign cost at any threshold
                return {**offline.evaluate(data, scores, float("inf"), NO_CAP), "no_matching_threshold": True}
            best = max(r["tp"] for r in ok)
            threshold = max(r["threshold"] for r in ok if r["tp"] == best)
    return offline.evaluate(data, scores, threshold, NO_CAP)


def _fit(rows: np.ndarray, contamination: float):
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    scaler = StandardScaler().fit(rows)
    forest = IsolationForest(n_estimators=100, contamination=contamination, random_state=42, n_jobs=1)
    forest.fit(scaler.transform(rows))
    return forest, scaler


def _persist(model: Model, cfg) -> None:
    """Replace the configured artifacts atomically, keeping the previous ones as *.prev."""
    import joblib
    for path, obj in ((cfg.model_path, model.forest), (cfg.scaler_path, model.scaler)):
        tmp = path.with_suffix(path.suffix + ".tmp")
        joblib.dump(obj, tmp)
        if path.exists():
            shutil.copy2(path, path.with_suffix(path.suffix + ".prev"))
        os.replace(tmp, path)
    tmp = cfg.threshold_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(model.meta, indent=1), encoding="utf-8")
    if cfg.threshold_path.exists():
        shutil.copy2(cfg.threshold_path, cfg.threshold_path.with_suffix(".json.prev"))
    os.replace(tmp, cfg.threshold_path)


def run_once(layer: AnomalyLayer, *, now: float | None = None, persist: bool = True,
             read_temperature=_cpu_temperature) -> RetrainResult:
    cfg = layer.config
    t0 = time.perf_counter()
    now = time.time() if now is None else now
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))

    def out(status: str, reason: str, **kw) -> RetrainResult:
        return RetrainResult(status, reason, stamp, seconds=round(time.perf_counter() - t0, 2), **kw)

    temp = read_temperature()
    if temp is not None and temp >= cfg.retrain_skip_above_c:
        return out("skipped", f"CPU at {temp:.0f} C >= {cfg.retrain_skip_above_c:.0f} C: retrain deferred")
    if layer.store is None:
        return out("skipped", "state store unavailable: no traffic history to learn from")
    pairs = layer.store.normal_rows(now - cfg.retrain_window_hours * 3600, cfg.retrain_max_rows_per_session)
    sessions = sorted({sid for sid, _ in pairs})
    if len(pairs) < cfg.retrain_min_samples:
        return out("skipped", f"{len(pairs)} normal calls in the last {cfg.retrain_window_hours:g} h "
                              f"< retrain_min_samples {cfg.retrain_min_samples}", rows=len(pairs),
                   sessions=len(sessions))
    if any(len(r) != len(features.FEATURE_NAMES) for _, r in pairs):
        return out("error", "stored feature rows do not match the current feature list")

    # Hold out whole sessions, so the gate scores traffic the candidate never saw.
    rng = random.Random(int(now))
    held = set(rng.sample(sessions, max(1, int(len(sessions) * cfg.retrain_holdout_fraction))))
    train = np.asarray([r for sid, r in pairs if sid not in held], dtype=float)
    hold = np.asarray([r for sid, r in pairs if sid in held], dtype=float)
    if len(train) < cfg.retrain_min_samples * (1 - cfg.retrain_holdout_fraction) * 0.5 or len(hold) == 0:
        return out("skipped", "too few sessions to hold out a fair sample", rows=len(pairs), sessions=len(sessions))

    forest, scaler = _fit(train, cfg.contamination)
    live_model = layer.model
    live = (_probe_outcome(live_model.forest, live_model.scaler, live_model.threshold, cfg)
            if live_model is not None else {})
    # The candidate is held to the live model's benign cost (+1 % slack), or 1 % with no live model.
    allowed_fp = (live["fp"] if live else 0) + max(1, int(0.01 * PROBE_BENIGN))
    cand = _probe_outcome(forest, scaler, None, cfg, max_benign_fp=allowed_fp)
    kw = dict(rows=len(pairs), sessions=len(sessions), candidate=cand, live=live)
    if cand.get("no_matching_threshold"):
        return out("rejected", f"no threshold keeps the candidate at <= {allowed_fp} benign probe sessions", **kw)
    thr = cand["threshold"]
    hold_scores = -forest.score_samples(scaler.transform(hold))
    cand["holdout_normal_flag_rate"] = round(float(np.mean(hold_scores >= thr)), 4)

    floor = cfg.retrain_min_flood_recall * PROBE_DOW
    if cand["tp"] < floor:
        # The live model may itself catch almost nothing without the cap (the shipped one: 1 of
        # 100), so "as good as live" alone is no bar: a poisoned baseline would pass it.
        return out("rejected", f"candidate alone catches {cand['tp']} of {PROBE_DOW} flood probe sessions "
                               f"< floor {floor:g} (retrain_min_flood_recall)", **kw)
    if live and cand["tp"] < live["tp"] - 1:
        return out("rejected", f"candidate catches {cand['tp']} flood probe sessions, live model {live['tp']}", **kw)
    if cand["fp"] > allowed_fp:      # unreachable by construction; kept as a guard
        return out("rejected", f"candidate flags {cand['fp']} benign probe sessions, allowed {allowed_fp}", **kw)
    if cand["holdout_normal_flag_rate"] > cfg.retrain_max_normal_flag_rate:
        return out("rejected", f"candidate flags {cand['holdout_normal_flag_rate']:.1%} of held-out real "
                               f"normal calls > {cfg.retrain_max_normal_flag_rate:.0%}", **kw)

    import sklearn
    meta = {"threshold": thr, "threshold_rule": f"max model-only flood catches at <= {allowed_fp} benign probe "
                                                "sessions (synthetic calibration probes, cap off)",
            "feature_names": list(features.FEATURE_NAMES), "burst_seconds": cfg.burst_seconds,
            "window_seconds": cfg.window_seconds, "contamination": cfg.contamination,
            "n_estimators": 100, "random_state": 42, "sklearn": sklearn.__version__,
            "trained_on": f"periodic retrain: {len(train)} real normal calls from {len(sessions) - len(held)} "
                          f"sessions, last {cfg.retrain_window_hours:g} h", "retrained_at": stamp,
            "probe_outcome": cand}
    new = Model(forest, scaler, float(thr), meta)
    if persist:
        _persist(new, cfg)
    layer.swap_model(new)
    return out("promoted", f"threshold {thr:.6f}; probes tp {cand['tp']} fp {cand['fp']}; "
                           f"held-out normal flag rate {cand['holdout_normal_flag_rate']:.2%}", **kw)
