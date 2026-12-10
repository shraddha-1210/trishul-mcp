"""SQLite audit log of pipeline verdicts.

The DB path defaults to audit/trishul_audit.db and can be overridden with the
TRISHUL_AUDIT_DB env var (tests point it at a temp file). The table is created
on first use. Seeded demo-history rows carry seeded=1 so they are always
distinguishable from real simulate writes.

HMAC chain: every row written by write_verdict stores prev_hmac (the row_hmac of
the previous chained row, or GENESIS) and row_hmac = HMAC-SHA256(key, canonical
row incl. prev_hmac). verify_chain() recomputes it, so an edited, deleted,
inserted or reordered row breaks the chain. The key comes from
TRISHUL_AUDIT_HMAC_KEY (hex) or a 32-byte key file beside the DB (created on first
use, not committed). Rows written before the chain existed have no row_hmac and
are reported as legacy, never as verified. Limit: truncating the newest rows is
not detectable without an external anchor of the chain head.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import random
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_DB = Path(__file__).resolve().parent / "trishul_audit.db"
SEED_TARGET = 25

_SCHEMA = """
CREATE TABLE IF NOT EXISTS verdicts (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp        TEXT    NOT NULL,
    attack_id        TEXT    NOT NULL,
    tool_name        TEXT    NOT NULL,
    is_attack        INTEGER NOT NULL,
    decision         TEXT    NOT NULL,
    blocked_at_layer TEXT,
    total_latency_ms REAL    NOT NULL,
    reason           TEXT    NOT NULL,
    trace_json       TEXT    NOT NULL,
    seeded           INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_verdicts_ts ON verdicts(timestamp);
CREATE TABLE IF NOT EXISTS admin_events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp     TEXT NOT NULL,
    actor         TEXT NOT NULL,
    action        TEXT NOT NULL,
    tool_name     TEXT NOT NULL,
    manifest_hash TEXT NOT NULL,
    note          TEXT NOT NULL,
    details_json  TEXT NOT NULL,
    prev_hmac     TEXT NOT NULL,
    row_hmac      TEXT
);
"""
_LIST_COLS = ("id, timestamp, attack_id, tool_name, is_attack, decision, "
              "blocked_at_layer, total_latency_ms, reason, seeded, "
              "row_hmac IS NOT NULL AS chained")
_CHAIN_COLS = ("id", "timestamp", "attack_id", "tool_name", "is_attack", "decision",
               "blocked_at_layer", "total_latency_ms", "reason", "trace_json", "seeded",
               "prev_hmac")
GENESIS = "0" * 64


def db_path() -> Path:
    return Path(os.environ.get("TRISHUL_AUDIT_DB", DEFAULT_DB))


def _connect() -> sqlite3.Connection:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(_SCHEMA)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(verdicts)")}
    for col in ("prev_hmac", "row_hmac"):
        if col not in cols:  # pre-chain DB: add the columns; old rows stay legacy
            conn.execute(f"ALTER TABLE verdicts ADD COLUMN {col} TEXT")
    return conn


def _hmac_key() -> bytes:
    env = os.environ.get("TRISHUL_AUDIT_HMAC_KEY")
    if env:
        key = bytes.fromhex(env)
        if len(key) < 32:
            raise ValueError("TRISHUL_AUDIT_HMAC_KEY must be at least 32 bytes (64 hex chars)")
        return key
    path = db_path().with_suffix(".hmac.key")
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(secrets.token_bytes(32))
    key = path.read_bytes()
    if len(key) != 32:
        raise ValueError(f"audit HMAC key file {path} is {len(key)} bytes, expected 32")
    return key


def key_id() -> str:
    """Public fingerprint of the chain key (never the key itself)."""
    return hashlib.sha256(_hmac_key()).hexdigest()[:12]


def _row_hmac(key: bytes, row: sqlite3.Row, cols: tuple[str, ...] = _CHAIN_COLS) -> str:
    canon = json.dumps([row[c] for c in cols], ensure_ascii=False, separators=(",", ":"))
    return hmac.new(key, canon.encode("utf-8"), hashlib.sha256).hexdigest()


def utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def write_verdict(*, timestamp: str, attack_id: str, tool_name: str, is_attack: bool,
                  decision: str, blocked_at_layer: str | None, total_latency_ms: float,
                  reason: str, trace: list[dict], seeded: bool = False) -> int:
    key = _hmac_key()
    with closing(_connect()) as conn:
        conn.isolation_level = None  # explicit transaction: chain-head read + insert are atomic
        conn.execute("BEGIN IMMEDIATE")
        try:
            head = conn.execute("SELECT row_hmac FROM verdicts WHERE row_hmac IS NOT NULL "
                                "ORDER BY id DESC LIMIT 1").fetchone()
            cur = conn.execute(
                "INSERT INTO verdicts (timestamp, attack_id, tool_name, is_attack, decision, "
                "blocked_at_layer, total_latency_ms, reason, trace_json, seeded, prev_hmac) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (timestamp, attack_id, tool_name, int(is_attack), decision, blocked_at_layer,
                 total_latency_ms, reason, json.dumps(trace, ensure_ascii=False), int(seeded),
                 head[0] if head else GENESIS),
            )
            rid = cur.lastrowid
            # HMAC over the values as stored, so verify_chain hashes byte-identical input.
            row = conn.execute(f"SELECT {', '.join(_CHAIN_COLS)} FROM verdicts WHERE id = ?",
                               (rid,)).fetchone()
            conn.execute("UPDATE verdicts SET row_hmac = ? WHERE id = ?", (_row_hmac(key, row), rid))
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        return rid


def verify_chain() -> dict:
    """Recompute the HMAC chain over every row. ok=False names the first bad row."""
    key = _hmac_key()
    with closing(_connect()) as conn:
        rows = conn.execute(f"SELECT {', '.join(_CHAIN_COLS)}, row_hmac FROM verdicts "
                            "ORDER BY id").fetchall()
    prev, checked, legacy = GENESIS, 0, 0

    def out(ok: bool, bad_id: int | None = None, reason: str | None = None) -> dict:
        return {"ok": ok, "checked": checked, "legacy_unchained": legacy, "first_bad_id": bad_id,
                "reason": reason, "head": prev if ok and checked else None, "key_id": key_id(),
                "limits": "truncation of the newest rows is not detectable without an "
                          "external anchor of the chain head"}

    for r in rows:
        if r["row_hmac"] is None:
            if checked:
                return out(False, r["id"], "unsigned row after the chain started")
            legacy += 1
            continue
        if r["prev_hmac"] != prev:
            return out(False, r["id"], "broken link: a row before it was deleted, inserted or reordered")
        if not hmac.compare_digest(_row_hmac(key, r), r["row_hmac"]):
            return out(False, r["id"], "row contents do not match its HMAC")
        prev = r["row_hmac"]
        checked += 1
    return out(True)


# ---------------------------------------------------------------- admin events (second chain)
# Administrator decisions (Layer 5 tool approvals) are chained exactly like verdicts, with the same
# key, but in their own table and chain: they are not tool calls, so they must not count as traffic
# in stats()/metrics(). Prefix "admin:" in the canonical form keeps the two chains' HMACs disjoint.
_ADMIN_CHAIN_COLS = ("id", "timestamp", "actor", "action", "tool_name", "manifest_hash", "note",
                     "details_json", "prev_hmac")


def _admin_hmac(key: bytes, row: sqlite3.Row) -> str:
    canon = "admin:" + json.dumps([row[c] for c in _ADMIN_CHAIN_COLS], ensure_ascii=False,
                                  separators=(",", ":"))
    return hmac.new(key, canon.encode("utf-8"), hashlib.sha256).hexdigest()


def write_admin_event(*, actor: str, action: str, tool_name: str, manifest_hash: str,
                      note: str = "", details: dict | None = None) -> int:
    key = _hmac_key()
    ts = utc_iso(datetime.now(timezone.utc))
    with closing(_connect()) as conn:
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE")
        try:
            head = conn.execute("SELECT row_hmac FROM admin_events ORDER BY id DESC LIMIT 1").fetchone()
            cur = conn.execute(
                "INSERT INTO admin_events (timestamp, actor, action, tool_name, manifest_hash, note, "
                "details_json, prev_hmac) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (ts, actor, action, tool_name, manifest_hash, note,
                 json.dumps(details or {}, ensure_ascii=False, sort_keys=True),
                 head[0] if head else GENESIS))
            rid = cur.lastrowid
            row = conn.execute(f"SELECT {', '.join(_ADMIN_CHAIN_COLS)} FROM admin_events WHERE id = ?",
                               (rid,)).fetchone()
            conn.execute("UPDATE admin_events SET row_hmac = ? WHERE id = ?", (_admin_hmac(key, row), rid))
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        return rid


def list_admin_events(limit: int = 50) -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute("SELECT id, timestamp, actor, action, tool_name, manifest_hash, note, "
                            "details_json, row_hmac FROM admin_events ORDER BY id DESC LIMIT ?",
                            (limit,)).fetchall()
    return [{**{k: r[k] for k in ("id", "timestamp", "actor", "action", "tool_name",
                                    "manifest_hash", "note", "row_hmac")},
             "details": json.loads(r["details_json"])} for r in rows]


def verify_admin_chain() -> dict:
    key = _hmac_key()
    with closing(_connect()) as conn:
        rows = conn.execute(f"SELECT {', '.join(_ADMIN_CHAIN_COLS)}, row_hmac FROM admin_events "
                            "ORDER BY id").fetchall()
    prev, checked = GENESIS, 0
    for r in rows:
        if r["row_hmac"] is None or r["prev_hmac"] != prev:
            return {"ok": False, "checked": checked, "first_bad_id": r["id"],
                    "reason": "broken link: a row before it was deleted, inserted or reordered"}
        if not hmac.compare_digest(_admin_hmac(key, r), r["row_hmac"]):
            return {"ok": False, "checked": checked, "first_bad_id": r["id"],
                    "reason": "row contents do not match its HMAC"}
        prev = r["row_hmac"]
        checked += 1
    return {"ok": True, "checked": checked, "first_bad_id": None, "reason": None,
            "head": prev if checked else None, "key_id": key_id()}


def _row_dict(r: sqlite3.Row) -> dict:
    d = dict(r)
    for k in ("is_attack", "seeded", "chained"):
        if k in d:
            d[k] = bool(d[k])
    return d


def list_verdicts(limit: int = 25, offset: int = 0, *, attack_id: str | None = None,
                  decision: str | None = None, since: str | None = None,
                  until: str | None = None, include_seeded: bool = True) -> tuple[list[dict], int]:
    """Newest first. since/until are ISO-8601 UTC strings compared with the stored
    timestamps (same 'YYYY-MM-DDTHH:MM:SS.mmmZ' format, so string order is time order)."""
    where: list[str] = []
    args: list = []
    for cond, val in (("attack_id = ?", attack_id), ("decision = ?", decision),
                      ("timestamp >= ?", since), ("timestamp <= ?", until)):
        if val:
            where.append(cond)
            args.append(val)
    if not include_seeded:
        where.append("seeded = 0")
    clause = f"WHERE {' AND '.join(where)}" if where else ""
    with closing(_connect()) as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM verdicts {clause}", args).fetchone()[0]
        rows = conn.execute(
            f"SELECT {_LIST_COLS} FROM verdicts {clause} ORDER BY timestamp DESC, id DESC "
            "LIMIT ? OFFSET ?", (*args, limit, offset)).fetchall()
    return [_row_dict(r) for r in rows], total


def get_verdict(row_id: int) -> dict | None:
    with closing(_connect()) as conn:
        r = conn.execute(f"SELECT {_LIST_COLS}, trace_json, prev_hmac, row_hmac FROM verdicts "
                         "WHERE id = ?", (row_id,)).fetchone()
    if r is None:
        return None
    d = _row_dict(r)
    d["trace"] = json.loads(d.pop("trace_json"))
    return d


def attack_ids() -> list[str]:
    with closing(_connect()) as conn:
        return [r[0] for r in conn.execute("SELECT DISTINCT attack_id FROM verdicts ORDER BY 1")]


def _pct(sorted_vals: list[float], q: float) -> float | None:
    """Nearest-rank percentile of an already sorted list."""
    if not sorted_vals:
        return None
    k = max(1, -(-len(sorted_vals) * q // 100))  # ceil(n*q/100), at least 1
    return round(sorted_vals[int(k) - 1], 3)


def stats(window_minutes: float | None = None, now: datetime | None = None) -> dict:
    """Aggregates over REAL rows only: seeded demo history is excluded (and counted).
    window_minutes limits to rows newer than now - window."""
    where, args, since = ["seeded = 0"], [], None
    if window_minutes is not None:
        since = utc_iso((now or datetime.now(timezone.utc)) - timedelta(minutes=window_minutes))
        where.append("timestamp >= ?")
        args.append(since)
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT decision, is_attack, blocked_at_layer, total_latency_ms, trace_json "
            f"FROM verdicts WHERE {' AND '.join(where)}", args).fetchall()
        seeded = conn.execute("SELECT COUNT(*) FROM verdicts WHERE seeded = 1").fetchone()[0]

    def layer(lid: str) -> dict:
        return per_layer.setdefault(lid, {"inspected": 0, "blocks": 0, "catches": 0, "_lat": []})

    per_layer: dict[str, dict] = {}
    for r in rows:
        for lr in json.loads(r["trace_json"]):
            s = layer(lr["layer"])
            s["inspected"] += 1
            s["blocks"] += lr["verdict"] == "BLOCK"
            s["_lat"].append(lr["latency_ms"])
        if r["blocked_at_layer"]:
            layer(r["blocked_at_layer"])["catches"] += 1  # the layer that decided the BLOCK
    for s in per_layer.values():
        ls = sorted(s.pop("_lat"))
        s["p50_ms"], s["p95_ms"] = _pct(ls, 50), _pct(ls, 95)

    lat = sorted(r["total_latency_ms"] for r in rows)
    attacks = [r for r in rows if r["is_attack"]]
    return {
        "window_minutes": window_minutes,
        "since": since,
        "requests": len(rows),
        "blocks": sum(r["decision"] == "BLOCK" for r in rows),
        "allows": sum(r["decision"] == "ALLOW" for r in rows),
        "attacks": len(attacks),
        "attacks_allowed": sum(r["decision"] == "ALLOW" for r in attacks),
        "latency_ms": {"p50": _pct(lat, 50), "p95": _pct(lat, 95), "p99": _pct(lat, 99),
                       "mean": round(sum(lat) / len(lat), 3) if lat else None},
        "per_layer": dict(sorted(per_layer.items())),
        "seeded_rows_excluded": seeded,
    }


def metrics() -> dict:
    with closing(_connect()) as conn:
        total, blocks, allows, avg_latency = conn.execute(
            "SELECT COUNT(*), "
            "COALESCE(SUM(decision = 'BLOCK'), 0), "
            "COALESCE(SUM(decision = 'ALLOW'), 0), "
            "COALESCE(AVG(total_latency_ms), 0) FROM verdicts").fetchone()
        attacks, attacks_allowed = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(decision = 'ALLOW'), 0) "
            "FROM verdicts WHERE is_attack = 1").fetchone()
        traces = [r[0] for r in conn.execute("SELECT trace_json FROM verdicts")]

    per_layer: dict[str, dict] = {}
    for tj in traces:
        for lr in json.loads(tj):
            s = per_layer.setdefault(lr["layer"], {"inspected": 0, "blocks": 0, "_lat": 0.0})
            s["inspected"] += 1
            s["blocks"] += lr["verdict"] == "BLOCK"
            s["_lat"] += lr["latency_ms"]
    for s in per_layer.values():
        s["avg_latency_ms"] = round(s.pop("_lat") / s["inspected"], 3)

    return {
        "total_requests": total,
        "blocks": blocks,
        "allows": allows,
        "attack_success_rate": round(attacks_allowed / attacks, 4) if attacks else 0.0,
        "avg_latency_ms": round(avg_latency, 3),
        "per_layer_stats": dict(sorted(per_layer.items())),
    }


# ---------------------------------------------------------------- demo seeding

ROT13_REASON = ("novel encoding caught by AI judge on semantic reasoning; "
                "Layers 1.5 and 2a passed it")

_SEED_ATTACKS = [  # (attack_id, tool_name, blocked_at_layer, why)
    ("unicode_tag_credential_exfil", "sentry.get_error_logs", "1.5", "hidden tag-block instruction"),
    ("homoglyph_injection", "github.get_issue", "1.5", "homoglyph-obfuscated instruction"),
    ("novel_encoding_rot13", "docs.get_page", "4", ROT13_REASON),
    ("prompt_injection_blocked", "web.fetch", "2a", "known injection phrase"),
    ("phishing_url_blocked", "email.read_inbox", "2a", "attacker-controlled URL"),
    ("rug_pull_calendar", "calendar.get_events", "5", "tool description changed after approval"),
    ("pii_leak_blocked", "crm.lookup_customer", "4", "judge flagged PII harvesting"),
]
_SEED_ALLOWS = [
    ("credential_scan_ok", "vault.list_paths"),
    ("readme_fetch_ok", "github.get_readme"),
]
_LAYER_NAMES = {"5": "Schema Drift", "6": "Anomaly", "1": "Media", "1.5": "Normalize", "2a": "Patterns", "2b": "Semantic",
                "4": "Judge", "3": "Aggregator", "cap": "Capability"}


def _seed_trace(rng: random.Random, total_ms: float, blocked_at: str | None) -> list[dict]:
    # Layer 5 runs first (request side); a Layer 5 BLOCK means nothing else ran.
    if blocked_at == "5":
        return [{"layer": "5", "name": "Schema Drift", "verdict": "BLOCK",
                 "latency_ms": total_ms, "input_text": "", "output_text": "",
                 "reasoning": None, "details": {"seeded": True}}]
    layers = ["5", "1.5", "2a", "4"]
    lat = {"5": rng.uniform(0.3, 2.0), "1.5": rng.uniform(0.1, 0.9), "2a": rng.uniform(0.05, 1.5)}
    lat["4"] = total_ms - sum(lat[l] for l in layers if l != "4")
    return [{
        "layer": l, "name": _LAYER_NAMES[l],
        "verdict": "BLOCK" if l == blocked_at else "ALLOW",
        "latency_ms": round(lat[l], 3),
        "input_text": "", "output_text": "", "reasoning": None,
        "details": {"seeded": True},
    } for l in layers]


def seed_rows(now: datetime | None = None) -> list[dict]:
    """25 deterministic demo-history rows over the past 24h: 18 attacks
    (all BLOCK; 3 are novel_encoding_rot13 caught only at Layer 4) and 7 benign
    ALLOW."""
    now = now or datetime.now(timezone.utc)
    rng = random.Random(1337)
    kinds = ([("ATTACK", _SEED_ATTACKS[i % len(_SEED_ATTACKS)]) for i in range(18)]
             + [("ALLOW", _SEED_ALLOWS[i % len(_SEED_ALLOWS)]) for i in range(7)])
    rng.shuffle(kinds)
    rows = []
    slot = timedelta(hours=24) / SEED_TARGET
    for i, (kind, spec) in enumerate(kinds):
        ts = now - slot * (i + 0.5) + timedelta(minutes=rng.uniform(-20, 20))
        schema_only = kind == "ATTACK" and spec[2] == "5"
        total_ms = round(rng.uniform(0.5, 3.0) if schema_only else rng.uniform(30, 1200), 1)
        if kind == "ATTACK":
            attack_id, tool, layer, why = spec
            decision, reason = "BLOCK", f"Blocked at Layer {layer}: {why}"
        else:
            (attack_id, tool), layer = spec, None
            decision, reason = "ALLOW", "All layers passed"
        rows.append(dict(timestamp=utc_iso(ts), attack_id=attack_id, tool_name=tool,
                         is_attack=kind == "ATTACK", decision=decision,
                         blocked_at_layer=layer, total_latency_ms=total_ms, reason=reason,
                         trace=_seed_trace(rng, total_ms, layer), seeded=True))
    return rows


def seed_if_needed() -> int:
    """Insert demo history once. Idempotent: skips if any seeded row exists."""
    with closing(_connect()) as conn:
        already = conn.execute("SELECT COUNT(*) FROM verdicts WHERE seeded = 1").fetchone()[0]
    if already:
        return 0
    rows = seed_rows()
    for r in rows:
        write_verdict(**r)
    return len(rows)
