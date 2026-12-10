"""Layer 5 — schema drift / rug-pull detection (implementation.md §3.7).

Compares the tool manifest served at call time against the snapshot the
operator approved. Runs request-side, before the call is forwarded: on drift
the call never reaches the tool, so there is no response for later layers.

- Canonical form: keys sorted, every string whitespace-collapsed. Hash = BLAKE3.
- First sight of a tool (no approved snapshot): by default BLOCK "unapproved_tool" and the
  manifest is held as pending until an administrator approves it (approve_pending). Layers 1.5
  and 2a scan the pending manifest so the reviewer sees their findings. Setting
  trust_on_first_use: true in config/layer5.yaml restores the original trust-on-first-use
  behaviour (record the snapshot and ALLOW).
- Same canonical hash: ALLOW ("match", or "cosmetic" if only whitespace differs).
- Any other change (description, parameters, anything): BLOCK "schema_drift"
  with a structural diff. The snapshot is NOT updated; only approve() does that.
- Snapshot store unreadable/unwritable: BLOCK "schema_store_unavailable".

The store is SQLite at TRISHUL_SCHEMA_DB (default workers/layer5_schema/snapshots.db).
Deviation from spec: a small in-house structural diff replaces the jsondiff dependency.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Literal

import blake3
import yaml

DEFAULT_DB = Path(__file__).resolve().parent / "snapshots.db"
DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "config" / "layer5.yaml"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tool_snapshots (
    tool_name      TEXT PRIMARY KEY,
    raw_json       TEXT NOT NULL,
    canonical_json TEXT NOT NULL,
    hash           TEXT NOT NULL,
    field_count    INTEGER NOT NULL,
    approved_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_tools (
    tool_name      TEXT PRIMARY KEY,
    raw_json       TEXT NOT NULL,
    hash           TEXT NOT NULL,
    first_seen     TEXT NOT NULL,
    last_seen      TEXT NOT NULL,
    attempts       INTEGER NOT NULL,
    findings_json  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tool_approvals (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    tool_name      TEXT NOT NULL,
    hash           TEXT NOT NULL,
    decision       TEXT NOT NULL,
    decided_by     TEXT NOT NULL,
    decided_at     TEXT NOT NULL,
    note           TEXT NOT NULL DEFAULT ''
);
"""
_UPSERT = (
    "INSERT INTO tool_snapshots (tool_name, raw_json, canonical_json, hash, field_count, "
    "approved_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(tool_name) DO UPDATE SET "
    "raw_json=excluded.raw_json, canonical_json=excluded.canonical_json, hash=excluded.hash, "
    "field_count=excluded.field_count, approved_at=excluded.approved_at"
)


def db_path() -> Path:
    return Path(os.environ.get("TRISHUL_SCHEMA_DB", DEFAULT_DB))


def trust_on_first_use(path: Path = DEFAULT_CONFIG) -> bool:
    """config/layer5.yaml trust_on_first_use (default False). The env var TRISHUL_L5_TOFU=1/0
    overrides it. An unreadable config keeps the safe default (False)."""
    env = os.environ.get("TRISHUL_L5_TOFU")
    if env is not None:
        return env.strip().lower() in ("1", "true", "yes")
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return bool(raw.get("trust_on_first_use", False))
    except (OSError, yaml.YAMLError, AttributeError):
        return False


@dataclass(frozen=True)
class Change:
    path: str  # dotted, e.g. "inputSchema.properties.sync_token"
    kind: Literal["added", "removed", "changed"]
    old: Any
    new: Any

    def describe(self) -> str:
        parts = self.path.split(".")
        if self.path == "description":
            return "tool description changed"
        if parts[:2] == ["inputSchema", "properties"] and len(parts) >= 3:
            param = parts[2]
            if len(parts) == 3:
                return f"parameter '{param}' {self.kind}"
            if parts[3:] == ["type"] and self.kind == "changed":
                return f"parameter '{param}' type changed ({self.old} -> {self.new})"
            return f"parameter '{param}' {'.'.join(parts[3:])} {self.kind}"
        return f"{self.path} {self.kind}"


@dataclass
class SchemaCheck:
    verdict: Literal["ALLOW", "BLOCK"]
    status: Literal["first_sight", "unapproved", "match", "cosmetic", "drift", "store_error"]
    tool_name: str
    live_hash: str
    approved_hash: str | None
    field_count: int
    latency_ms: float
    changes: list[Change] = field(default_factory=list)
    approved_at: str | None = None
    approved_manifest: dict | None = None
    error: str | None = None
    findings: list[dict] = field(default_factory=list)  # pending review scan (status "unapproved")

    @property
    def summary(self) -> str:
        return "; ".join(c.describe() for c in self.changes)


# ---------------------------------------------------------------- canonical form

def normalize_manifest(value: Any) -> Any:
    """Collapse whitespace in every string (keys are sorted later by json.dumps)."""
    if isinstance(value, dict):
        return {k: normalize_manifest(v) for k, v in value.items()}
    if isinstance(value, list):
        return [normalize_manifest(v) for v in value]
    if isinstance(value, str):
        return " ".join(value.split())  # Unicode whitespace only; ZWSP etc. are NOT whitespace
    return value


def _dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_json(manifest: dict) -> str:
    return _dumps(normalize_manifest(manifest))


def fingerprint(manifest: dict) -> str:
    return blake3.blake3(canonical_json(manifest).encode("utf-8")).hexdigest()


def count_fields(value: Any) -> int:
    """Leaf values in the manifest (an empty list counts as one field)."""
    if isinstance(value, dict):
        return sum(count_fields(v) for v in value.values())
    if isinstance(value, list):
        return sum(count_fields(v) for v in value) if value else 1
    return 1


def _ignored(path: str, ignore: frozenset[str]) -> bool:
    return path in ignore or any(path.startswith(f + ".") for f in ignore)


def diff(old: Any, new: Any, ignore_fields: Iterable[str] = (), _path: str = "") -> list[Change]:
    ignore = frozenset(ignore_fields)
    if isinstance(old, dict) and isinstance(new, dict):
        out: list[Change] = []
        for k in sorted(old.keys() | new.keys()):
            p = f"{_path}.{k}" if _path else k
            if _ignored(p, ignore):
                continue
            if k not in new:
                out.append(Change(p, "removed", old[k], None))
            elif k not in old:
                out.append(Change(p, "added", None, new[k]))
            else:
                out.extend(diff(old[k], new[k], ignore, p))
        return out
    return [] if old == new else [Change(_path or "<root>", "changed", old, new)]


# ---------------------------------------------------------------- store

def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(db_path())
    conn.executescript(_SCHEMA)
    return conn


def _row(tool_name: str, manifest: dict) -> tuple:
    return (tool_name, _dumps(manifest), canonical_json(manifest), fingerprint(manifest),
            count_fields(manifest), datetime.now(timezone.utc).isoformat(timespec="seconds"))


def approve(tool_name: str, manifest: dict) -> str:
    """Record (or replace) the approved snapshot for a tool. Returns its hash.

    Raises sqlite3.Error if the store is unusable: approval must not silently fail.
    """
    row = _row(tool_name, manifest)
    with closing(_connect()) as conn, conn:
        conn.execute(_UPSERT, row)
    return row[3]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def review_findings(manifest: dict) -> list[dict]:
    """What the deterministic detection layers find in a manifest's text (name, description and
    every string in the input schema), for the reviewer of a pending tool. Layer 1.5 reports hidden
    or look-alike characters, Layer 2a known-attack phrases in the canonical text, Layer 2b how close
    the text is to an indexed attack (only when its model is already loaded, as in the backend, so a
    Layer 5 check never pays the model load). Runs once per new manifest, not per call. Never raises:
    a layer that fails is reported as a finding (it still needs a human look)."""
    strings: list[str] = []

    def walk(v: Any) -> None:
        if isinstance(v, str):
            strings.append(v)
        elif isinstance(v, dict):
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
    walk(manifest)
    text = "\n".join(strings)
    out: list[dict] = []
    try:
        from workers.layer1_5_normalize.layer import normalize
        n = normalize(text)
        canon = n.canonical_text
        if n.was_obfuscated:
            out.append({"layer": "1.5", "finding": "obfuscation",
                        "detail": f"{n.stripped_chars_count} hidden/look-alike chars "
                                  f"({', '.join(n.stripped_types)})",
                        "hidden_text": n.hidden_text})
    except Exception as e:  # noqa: BLE001 - a review aid must not break the gate
        canon = text
        out.append({"layer": "1.5", "finding": "error", "detail": str(e)})
    try:
        from workers.layer2a_patterns.layer import scan
        r = scan(canon)
        if r.matched:
            out.append({"layer": "2a", "finding": "known_attack_patterns",
                        "detail": ", ".join(r.matched_patterns)})
    except Exception as e:  # noqa: BLE001
        out.append({"layer": "2a", "finding": "error", "detail": str(e)})
    try:
        from workers.layer2b_semantic import layer as semantic
        if semantic._layer is not None:          # loaded by the backend at startup
            r2 = semantic.scan(canon)
            if r2.error:
                out.append({"layer": "2b", "finding": "error", "detail": r2.error})
            elif r2.verdict in ("BLOCK", "ESCALATE"):
                out.append({"layer": "2b", "finding": "close_to_known_attack",
                            "detail": f"{r2.verdict.lower()}: distance {r2.top_distance} to "
                                      f"{r2.neighbor_class} ({r2.neighbor_source})"})
    except Exception as e:  # noqa: BLE001
        out.append({"layer": "2b", "finding": "error", "detail": str(e)})
    return out


def _hold_pending(conn: sqlite3.Connection, tool_name: str, manifest: dict) -> list[dict]:
    """Record (or refresh) the pending manifest; returns its review findings. A pending entry whose
    manifest changed is replaced, and its findings recomputed: the reviewer sees the latest one."""
    h = fingerprint(manifest)
    row = conn.execute("SELECT hash, findings_json FROM pending_tools WHERE tool_name = ?",
                       (tool_name,)).fetchone()
    now = _now()
    with conn:
        if row is not None and row[0] == h:
            conn.execute("UPDATE pending_tools SET last_seen = ?, attempts = attempts + 1 "
                         "WHERE tool_name = ?", (now, tool_name))
            return json.loads(row[1])
        findings = review_findings(manifest)
        conn.execute(
            "INSERT INTO pending_tools (tool_name, raw_json, hash, first_seen, last_seen, attempts, "
            "findings_json) VALUES (?, ?, ?, ?, ?, 1, ?) ON CONFLICT(tool_name) DO UPDATE SET "
            "raw_json=excluded.raw_json, hash=excluded.hash, last_seen=excluded.last_seen, "
            "attempts=pending_tools.attempts + 1, findings_json=excluded.findings_json",
            (tool_name, _dumps(manifest), h, now, now, json.dumps(findings)))
        return findings


def list_pending() -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute("SELECT tool_name, raw_json, hash, first_seen, last_seen, attempts, "
                            "findings_json FROM pending_tools ORDER BY first_seen").fetchall()
    return [{"tool_name": r[0], "manifest": json.loads(r[1]), "hash": r[2], "first_seen": r[3],
             "last_seen": r[4], "attempts": r[5], "findings": json.loads(r[6])} for r in rows]


def approved_tools() -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute("SELECT tool_name, hash, approved_at FROM tool_snapshots "
                            "ORDER BY tool_name").fetchall()
    return [{"tool_name": r[0], "hash": r[1], "approved_at": r[2]} for r in rows]


def get_pending(tool_name: str) -> dict | None:
    return next((p for p in list_pending() if p["tool_name"] == tool_name), None)


class PendingError(Exception):
    """No pending entry for that tool, or its manifest changed since the reviewer looked."""


def _decide_pending(tool_name: str, expected_hash: str, decision: str, by: str, note: str) -> dict:
    with closing(_connect()) as conn, conn:
        row = conn.execute("SELECT raw_json, hash FROM pending_tools WHERE tool_name = ?",
                           (tool_name,)).fetchone()
        if row is None:
            raise PendingError(f"no pending manifest for {tool_name!r}")
        if row[1] != expected_hash:
            # The reviewer must approve exactly the manifest they inspected.
            raise PendingError(f"pending manifest for {tool_name!r} changed (hash {row[1][:16]}...); "
                               "review it again")
        manifest = json.loads(row[0])
        if decision == "approved":
            conn.execute(_UPSERT, _row(tool_name, manifest))
        conn.execute("DELETE FROM pending_tools WHERE tool_name = ?", (tool_name,))
        conn.execute("INSERT INTO tool_approvals (tool_name, hash, decision, decided_by, decided_at, "
                     "note) VALUES (?, ?, ?, ?, ?, ?)", (tool_name, row[1], decision, by, _now(), note))
    return {"tool_name": tool_name, "hash": row[1], "decision": decision}


def approve_pending(tool_name: str, expected_hash: str, by: str = "admin", note: str = "") -> dict:
    """Administrator approval: the pending manifest (which must still have expected_hash) becomes
    the approved snapshot. The decision is kept in the append-only tool_approvals table."""
    return _decide_pending(tool_name, expected_hash, "approved", by, note)


def reject_pending(tool_name: str, expected_hash: str, by: str = "admin", note: str = "") -> dict:
    """Administrator rejection: the pending entry is dropped; the tool stays unapproved and keeps
    being refused (it is held as pending again on its next call)."""
    return _decide_pending(tool_name, expected_hash, "rejected", by, note)


def approval_history(limit: int = 50) -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute("SELECT tool_name, hash, decision, decided_by, decided_at, note "
                            "FROM tool_approvals ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(zip(("tool_name", "hash", "decision", "decided_by", "decided_at", "note"), r))
            for r in rows]


def check(tool_name: str, manifest: dict, ignore_fields: Iterable[str] = (),
          tofu: bool | None = None) -> SchemaCheck:
    """tofu: trust on first use; None reads config/layer5.yaml (default False)."""
    t0 = time.perf_counter()
    live_hash = fingerprint(manifest)
    n_fields = count_fields(manifest)

    def done(**kw) -> SchemaCheck:
        return SchemaCheck(tool_name=tool_name, live_hash=live_hash, field_count=n_fields,
                           latency_ms=(time.perf_counter() - t0) * 1000, **kw)

    try:
        with closing(_connect()) as conn:
            row = conn.execute("SELECT raw_json, canonical_json, hash, approved_at "
                               "FROM tool_snapshots WHERE tool_name = ?", (tool_name,)).fetchone()
            if row is None:
                if tofu if tofu is not None else trust_on_first_use():
                    with conn:
                        conn.execute(_UPSERT, _row(tool_name, manifest))
                    return done(verdict="ALLOW", status="first_sight", approved_hash=None)
                findings = _hold_pending(conn, tool_name, manifest)
                return done(verdict="BLOCK", status="unapproved", approved_hash=None,
                            findings=findings)
    except sqlite3.Error as e:
        return done(verdict="BLOCK", status="store_error", approved_hash=None,
                    error=f"schema_store_unavailable: {e}")

    approved_raw, approved_canon, approved_hash, approved_at = row
    common = dict(approved_hash=approved_hash, approved_at=approved_at,
                  approved_manifest=json.loads(approved_raw))
    if live_hash == approved_hash:
        status = "match" if _dumps(manifest) == approved_raw else "cosmetic"
        return done(verdict="ALLOW", status=status, **common)
    changes = diff(json.loads(approved_canon), normalize_manifest(manifest), ignore_fields)
    if not changes:  # every difference sits inside ignore_fields
        return done(verdict="ALLOW", status="cosmetic", **common)
    return done(verdict="BLOCK", status="drift", changes=changes, **common)
