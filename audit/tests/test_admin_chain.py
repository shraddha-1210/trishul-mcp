"""Admin decision chain (Layer 5 tool approvals): same HMAC key as the verdict chain, own table.

Real SQLite in a temp dir, real key file; tampering is raw SQL on the same file."""
from __future__ import annotations

import sqlite3

import pytest

from audit import db


@pytest.fixture(autouse=True)
def audit_db(tmp_path, monkeypatch):
    path = tmp_path / "audit.db"
    monkeypatch.setenv("TRISHUL_AUDIT_DB", str(path))
    monkeypatch.delenv("TRISHUL_AUDIT_HMAC_KEY", raising=False)
    return path


def _events(n: int) -> list[int]:
    return [db.write_admin_event(actor="admin", action="tool_approve", tool_name=f"t{i}.tool",
                                 manifest_hash="ab" * 32, note=f"n{i}",
                                 details={"findings": [{"layer": "2a"}]}) for i in range(n)]


def test_empty_chain_verifies():
    assert db.verify_admin_chain()["ok"] is True and db.verify_admin_chain()["checked"] == 0


def test_events_chain_and_verify():
    _events(3)
    v = db.verify_admin_chain()
    assert (v["ok"], v["checked"]) == (True, 3)
    ev = db.list_admin_events()
    assert [e["tool_name"] for e in ev] == ["t2.tool", "t1.tool", "t0.tool"]   # newest first
    assert ev[0]["details"] == {"findings": [{"layer": "2a"}]}


def test_edited_event_breaks_the_chain(audit_db):
    _events(3)
    with sqlite3.connect(audit_db) as conn:
        conn.execute("UPDATE admin_events SET action = 'tool_reject' WHERE id = 2")
    v = db.verify_admin_chain()
    assert (v["ok"], v["first_bad_id"]) == (False, 2)


def test_deleted_event_breaks_the_chain(audit_db):
    _events(3)
    with sqlite3.connect(audit_db) as conn:
        conn.execute("DELETE FROM admin_events WHERE id = 2")
    v = db.verify_admin_chain()
    assert (v["ok"], v["first_bad_id"]) == (False, 3)


def test_admin_events_do_not_touch_the_verdict_chain_or_metrics():
    _events(2)
    assert db.verify_chain()["checked"] == 0
    assert db.metrics()["total_requests"] == 0
