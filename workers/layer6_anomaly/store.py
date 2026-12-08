"""Layer 6 state: per-session metadata and the recent calls of every session, in SQLite.

Two tables:
  l6_sessions  one row per session: first/last seen, call and block counters, worst score.
  l6_calls     one row per incoming call: arrival time, tool, and (once the call completed)
               response size, upstream latency, whether the judge ran, and the final decision.

The sliding window Layer 6 scores is a SELECT over l6_calls. One connection, guarded by a
lock (calls arrive on worker threads). journal_mode=MEMORY and synchronous=OFF: this is rate
metadata, not an audit record, so a crash may lose the last calls; in exchange a check costs
no fsync. Path: TRISHUL_L6_DB, default workers/layer6_anomaly/l6_state.sqlite.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path

from workers.layer6_anomaly.features import CallRecord

DEFAULT_DB = Path(__file__).resolve().parent / "l6_state.sqlite"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS l6_sessions (
    session_id    TEXT PRIMARY KEY,
    first_seen    REAL NOT NULL,
    last_seen     REAL NOT NULL,
    calls         INTEGER NOT NULL DEFAULT 0,
    blocked_calls INTEGER NOT NULL DEFAULT 0,
    max_score     REAL,
    last_verdict  TEXT,
    last_reason   TEXT
);
CREATE TABLE IF NOT EXISTS l6_calls (
    call_id        TEXT PRIMARY KEY,
    session_id     TEXT NOT NULL,
    ts             REAL NOT NULL,
    tool           TEXT NOT NULL,
    completed_ts   REAL,
    response_bytes INTEGER,
    latency_ms     REAL,
    judge_ran      INTEGER,
    decision       TEXT,
    l6_verdict     TEXT,
    l6_score       REAL,
    features       TEXT
);
CREATE INDEX IF NOT EXISTS idx_l6_calls_session_ts ON l6_calls(session_id, ts);
"""


def db_path() -> Path:
    return Path(os.environ.get("TRISHUL_L6_DB", DEFAULT_DB))


class StateStore:
    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path is not None else db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._conn.execute("PRAGMA journal_mode=MEMORY")
        self._conn.execute("PRAGMA synchronous=OFF")
        self._conn.executescript(_SCHEMA)
        # Stores created before the periodic retrain have no features column: add it.
        cols = {r[1] for r in self._conn.execute("PRAGMA table_info(l6_calls)")}
        if "features" not in cols:
            self._conn.execute("ALTER TABLE l6_calls ADD COLUMN features TEXT")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def add_call(self, session_id: str, call_id: str, tool: str, now: float,
                 window_seconds: float) -> tuple[list[CallRecord], float]:
        """Record an incoming call. Returns (the session's window including this call,
        the session's first_seen)."""
        with self._lock:
            c = self._conn
            c.execute("BEGIN")
            try:
                c.execute("INSERT INTO l6_sessions (session_id, first_seen, last_seen, calls) "
                          "VALUES (?, ?, ?, 1) ON CONFLICT(session_id) DO UPDATE SET "
                          "last_seen = excluded.last_seen, calls = calls + 1",
                          (session_id, now, now))
                c.execute("INSERT INTO l6_calls (call_id, session_id, ts, tool) VALUES (?, ?, ?, ?)",
                          (call_id, session_id, now, tool))
                first_seen = c.execute("SELECT first_seen FROM l6_sessions WHERE session_id = ?",
                                       (session_id,)).fetchone()[0]
                rows = c.execute(
                    "SELECT ts, tool, completed_ts, response_bytes, latency_ms, judge_ran "
                    "FROM l6_calls WHERE session_id = ? AND ts > ? AND ts <= ?",
                    (session_id, now - window_seconds, now)).fetchall()
                c.execute("COMMIT")
            except BaseException:
                c.execute("ROLLBACK")
                raise
        window = [CallRecord(ts, t, done, size, lat, None if jr is None else bool(jr))
                  for ts, t, done, size, lat, jr in rows]
        return window, first_seen

    def set_verdict(self, session_id: str, call_id: str, verdict: str, reason: str,
                    score: float | None, feature_row: list[float] | None = None) -> None:
        with self._lock:
            c = self._conn
            c.execute("BEGIN")
            try:
                c.execute("UPDATE l6_calls SET l6_verdict = ?, l6_score = ?, features = ? WHERE call_id = ?",
                          (verdict, score, None if feature_row is None else json.dumps(feature_row), call_id))
                c.execute(
                    "UPDATE l6_sessions SET last_verdict = ?, last_reason = ?, "
                    "blocked_calls = blocked_calls + ?, "
                    "max_score = CASE WHEN ? IS NULL THEN max_score "
                    "WHEN max_score IS NULL OR ? > max_score THEN ? ELSE max_score END "
                    "WHERE session_id = ?",
                    (verdict, reason, int(verdict == "BLOCK"), score, score, score, session_id))
                c.execute("COMMIT")
            except BaseException:
                c.execute("ROLLBACK")
                raise

    def complete_call(self, call_id: str, now: float, response_bytes: int, latency_ms: float,
                      judge_ran: bool, decision: str) -> bool:
        """Fill in what is known once the call finished. Returns False for an unknown call."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE l6_calls SET completed_ts = ?, response_bytes = ?, latency_ms = ?, "
                "judge_ran = ?, decision = ? WHERE call_id = ?",
                (now, response_bytes, latency_ms, int(judge_ran), decision, call_id))
            return cur.rowcount == 1

    def session(self, session_id: str) -> dict | None:
        with self._lock:
            cur = self._conn.execute("SELECT * FROM l6_sessions WHERE session_id = ?", (session_id,))
            row = cur.fetchone()
            return None if row is None else dict(zip([d[0] for d in cur.description], row))

    def normal_rows(self, since_ts: float, max_per_session: int) -> list[tuple[str, list[float]]]:
        """Feature rows of calls that passed Layer 6 AND whose final decision was ALLOW, newest
        first, at most max_per_session per session (one session cannot dominate a retrain)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT session_id, features FROM ("
                "  SELECT session_id, features, ROW_NUMBER() OVER "
                "    (PARTITION BY session_id ORDER BY ts DESC) AS rn"
                "  FROM l6_calls WHERE ts >= ? AND l6_verdict = 'ALLOW' AND decision = 'ALLOW'"
                "    AND features IS NOT NULL"
                ") WHERE rn <= ? ORDER BY session_id", (since_ts, max_per_session)).fetchall()
        return [(sid, json.loads(f)) for sid, f in rows]

    def prune(self, older_than_ts: float) -> int:
        """Drop calls that can no longer be in any window. Session rows are kept."""
        with self._lock:
            return self._conn.execute("DELETE FROM l6_calls WHERE ts < ?", (older_than_ts,)).rowcount
