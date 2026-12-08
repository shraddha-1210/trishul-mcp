"""Audit DB tests: HMAC chain, real-only stats, filtered listing.

Real SQLite in a temp dir, real HMAC key file; nothing is mocked. Tampering is done
with raw SQL on the same file, the way an attacker with DB access would."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from audit import db


@pytest.fixture
def audit_db(tmp_path, monkeypatch):
    path = tmp_path / "audit.db"
    monkeypatch.setenv("TRISHUL_AUDIT_DB", str(path))
    monkeypatch.delenv("TRISHUL_AUDIT_HMAC_KEY", raising=False)
    return path


def _write(n: int = 1, **over) -> list[int]:
    ids = []
    for i in range(n):
        row = dict(timestamp=db.utc_iso(datetime.now(timezone.utc)), attack_id=f"a{i}",
                   tool_name="t.tool", is_attack=True, decision="BLOCK", blocked_at_layer="2a",
                   total_latency_ms=10.0 + i, reason="r",
                   trace=[{"layer": "2a", "verdict": "BLOCK", "latency_ms": 1.5}])
        row.update(over)
        ids.append(db.write_verdict(**row))
    return ids


def _sql(path, stmt, args=()):
    with sqlite3.connect(path) as c:
        c.execute(stmt, args)


# ---------------------------------------------------------------- chain: positive

def test_chain_verifies_after_writes(audit_db):
    _write(5)
    v = db.verify_chain()
    assert v["ok"] is True and v["checked"] == 5 and v["legacy_unchained"] == 0
    assert v["first_bad_id"] is None and len(v["head"]) == 64


def test_empty_db_verifies_with_nothing_checked(audit_db):
    v = db.verify_chain()
    assert v["ok"] is True and v["checked"] == 0 and v["head"] is None


def test_first_row_links_to_genesis_and_rows_link_in_order(audit_db):
    ids = _write(3)
    rows = [db.get_verdict(i) for i in ids]
    assert rows[0]["prev_hmac"] == db.GENESIS
    assert rows[1]["prev_hmac"] == rows[0]["row_hmac"]
    assert rows[2]["prev_hmac"] == rows[1]["row_hmac"]
    assert all(r["chained"] for r in rows)


def test_key_file_created_beside_db_and_reused(audit_db):
    _write(1)
    key_path = audit_db.with_suffix(".hmac.key")
    assert key_path.exists() and len(key_path.read_bytes()) == 32
    kid = db.key_id()
    _write(1)
    assert db.key_id() == kid and db.verify_chain()["ok"]


# ---------------------------------------------------------------- chain: tampering (negative)

def test_edited_row_fails_at_that_row(audit_db):
    ids = _write(4)
    _sql(audit_db, "UPDATE verdicts SET decision = 'ALLOW' WHERE id = ?", (ids[2],))
    v = db.verify_chain()
    assert v["ok"] is False and v["first_bad_id"] == ids[2]
    assert "contents" in v["reason"] and v["checked"] == 2


def test_edited_trace_fails(audit_db):
    ids = _write(2)
    _sql(audit_db, "UPDATE verdicts SET trace_json = '[]' WHERE id = ?", (ids[0],))
    assert db.verify_chain()["first_bad_id"] == ids[0]


def test_deleted_middle_row_breaks_link(audit_db):
    ids = _write(4)
    _sql(audit_db, "DELETE FROM verdicts WHERE id = ?", (ids[1],))
    v = db.verify_chain()
    assert v["ok"] is False and v["first_bad_id"] == ids[2] and "broken link" in v["reason"]


def test_forged_row_with_copied_link_fails(audit_db):
    _write(2)
    head = db.verify_chain()["head"]
    _sql(audit_db, "INSERT INTO verdicts (timestamp, attack_id, tool_name, is_attack, decision, "
         "blocked_at_layer, total_latency_ms, reason, trace_json, seeded, prev_hmac, row_hmac) "
         "VALUES ('2026-01-01T00:00:00.000Z','x','t',1,'ALLOW',NULL,1,'r','[]',0,?,?)",
         (head, "f" * 64))
    v = db.verify_chain()
    assert v["ok"] is False and "contents" in v["reason"]


def test_stripped_hmac_after_chain_start_fails(audit_db):
    ids = _write(3)
    _sql(audit_db, "UPDATE verdicts SET row_hmac = NULL WHERE id = ?", (ids[2],))
    v = db.verify_chain()
    assert v["ok"] is False and v["first_bad_id"] == ids[2] and "unsigned" in v["reason"]


def test_wrong_key_cannot_verify(audit_db, monkeypatch):
    _write(2)
    monkeypatch.setenv("TRISHUL_AUDIT_HMAC_KEY", "ab" * 32)
    assert db.verify_chain()["ok"] is False


def test_short_env_key_rejected(audit_db, monkeypatch):
    monkeypatch.setenv("TRISHUL_AUDIT_HMAC_KEY", "ab" * 8)
    with pytest.raises(ValueError):
        _write(1)


# ---------------------------------------------------------------- legacy (pre-chain) DB

def test_pre_chain_rows_are_legacy_not_verified(audit_db):
    with sqlite3.connect(audit_db) as c:  # the schema as it was before the chain
        c.executescript("""
            CREATE TABLE verdicts (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
              attack_id TEXT NOT NULL, tool_name TEXT NOT NULL, is_attack INTEGER NOT NULL,
              decision TEXT NOT NULL, blocked_at_layer TEXT, total_latency_ms REAL NOT NULL,
              reason TEXT NOT NULL, trace_json TEXT NOT NULL, seeded INTEGER NOT NULL DEFAULT 0);
            INSERT INTO verdicts (timestamp, attack_id, tool_name, is_attack, decision,
              total_latency_ms, reason, trace_json) VALUES
              ('2026-01-01T00:00:00.000Z','old','t',0,'ALLOW',1,'r','[]'),
              ('2026-01-01T00:00:01.000Z','old','t',0,'ALLOW',1,'r','[]');
        """)
    _write(2)
    v = db.verify_chain()
    assert v["ok"] is True and v["legacy_unchained"] == 2 and v["checked"] == 2
    items, _ = db.list_verdicts(10)
    assert sorted(i["chained"] for i in items) == [False, False, True, True]


# ---------------------------------------------------------------- stats

def test_stats_exclude_seeded_rows(audit_db):
    _write(3, seeded=True)
    _write(2)
    s = db.stats()
    assert s["requests"] == 2 and s["seeded_rows_excluded"] == 3
    assert s["blocks"] == 2 and s["per_layer"]["2a"]["catches"] == 2


def test_stats_empty_has_null_latency_not_zero(audit_db):
    _write(2, seeded=True)
    s = db.stats()
    assert s["requests"] == 0 and s["latency_ms"]["p50"] is None and s["per_layer"] == {}


def test_stats_percentiles_nearest_rank(audit_db):
    for ms in range(1, 101):  # 1..100 ms
        _write(1, total_latency_ms=float(ms), decision="ALLOW", blocked_at_layer=None,
               is_attack=False)
    lat = db.stats()["latency_ms"]
    assert (lat["p50"], lat["p95"], lat["p99"]) == (50.0, 95.0, 99.0)
    assert lat["mean"] == 50.5


def test_stats_counts_attacks_allowed_and_catches_by_deciding_layer(audit_db):
    _write(1, blocked_at_layer="4",
           trace=[{"layer": "2a", "verdict": "ALLOW", "latency_ms": 1},
                  {"layer": "4", "verdict": "BLOCK", "latency_ms": 9000}])
    _write(1, decision="ALLOW", blocked_at_layer=None,
           trace=[{"layer": "2a", "verdict": "ALLOW", "latency_ms": 1}])
    s = db.stats()
    assert (s["attacks"], s["attacks_allowed"]) == (2, 1)
    assert s["per_layer"]["2a"] == {"inspected": 2, "blocks": 0, "catches": 0,
                                    "p50_ms": 1, "p95_ms": 1}
    assert s["per_layer"]["4"]["catches"] == 1 and s["per_layer"]["4"]["p50_ms"] == 9000


def test_stats_window_excludes_old_rows(audit_db):
    now = datetime.now(timezone.utc)
    _write(1, timestamp=db.utc_iso(now - timedelta(hours=3)))
    _write(1, timestamp=db.utc_iso(now - timedelta(minutes=5)))
    assert db.stats(window_minutes=60, now=now)["requests"] == 1
    assert db.stats()["requests"] == 2


# ---------------------------------------------------------------- filtered listing

def test_filters_by_attack_decision_and_date(audit_db):
    now = datetime.now(timezone.utc)
    _write(1, attack_id="x", timestamp=db.utc_iso(now - timedelta(days=2)))
    _write(1, attack_id="x", decision="ALLOW", blocked_at_layer=None)
    _write(1, attack_id="y", seeded=True)
    assert db.list_verdicts(attack_id="x")[1] == 2
    assert db.list_verdicts(attack_id="x", decision="BLOCK")[1] == 1
    assert db.list_verdicts(since=db.utc_iso(now - timedelta(days=1)))[1] == 2
    assert db.list_verdicts(until=db.utc_iso(now - timedelta(days=1)))[1] == 1
    assert db.list_verdicts(include_seeded=False)[1] == 2
    assert db.list_verdicts(attack_id="nope")[1] == 0
    assert db.attack_ids() == ["x", "y"]


def test_get_verdict_missing_is_none(audit_db):
    assert db.get_verdict(999) is None
