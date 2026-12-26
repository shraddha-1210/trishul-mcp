"""Worker API for the Layer 0 reference monitor (backend/core_api.py), in-process.

Real components: the backend lifespan (layers loaded, manifests approved in a temp snapshot DB,
temp audit DB), real capability tokens signed by the backend's key, the real cascade. The test
that inspects benign text calls the real Ollama judges. Not covered here: the mTLS transport and
the Rust core itself (tools/core_e2e.py runs those end to end in Docker).
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from attacks.manifests import APPROVED, RUG_PULLED_CALENDAR
from attacks.payloads import ATTACK1_PAYLOAD
from backend import core_api
from backend.main import app, hub
from capability import keys as capability_keys
from capability import auth as agent_auth
from capability.tokens import ACTION_CALL, issue_token
from capability.verifier import Verifier

TOOL = "search.query"


@pytest.fixture
def worker(tmp_path, monkeypatch):
    monkeypatch.setenv("TRISHUL_AUDIT_DB", str(tmp_path / "audit.db"))
    monkeypatch.setenv("TRISHUL_SCHEMA_DB", str(tmp_path / "snapshots.db"))
    monkeypatch.setenv("TRISHUL_L6_DB", str(tmp_path / "l6.sqlite"))
    monkeypatch.setenv("TRISHUL_AUTH_DB", str(tmp_path / "agents.db"))
    with TestClient(app):                       # lifespan: approve manifests, load layers
        with TestClient(core_api.create_app(hub.broadcast)) as w:
            yield w


def tok(tool: str = TOOL) -> str:
    return issue_token(ACTION_CALL, tool).token


def precheck(w, *, tool=TOOL, manifest="approved", token="fresh", session="s1"):
    m = APPROVED[tool] if manifest == "approved" else manifest
    t = tok(tool) if token == "fresh" else token
    r = w.post("/v1/precheck", json={"mcp_session_id": session, "tool_name": tool, "manifest": m, "token": t})
    assert r.status_code == 200, r.text
    return r.json()


def test_precheck_allows_valid_call_and_does_not_consume_token(worker):
    t = tok()
    v = precheck(worker, token=t)
    assert v["decision"] == "ALLOW" and v["precheck_id"]
    # The tool server must still accept the same token: the precheck did not burn its nonce.
    kp = capability_keys.get_keypair()
    server = Verifier(lambda kid: kp.public_key if kid == kp.kid else None)
    assert server.verify(t, ACTION_CALL, TOOL).valid
    # Negative pair: a second presentation to that consuming verifier is a replay.
    assert server.verify(t, ACTION_CALL, TOOL).reason == "token_replayed"


@pytest.mark.parametrize("token,expect", [(None, "token_missing"), ("not-a-jwt", "token_malformed")])
def test_precheck_refuses_missing_or_malformed_token(worker, token, expect):
    v = precheck(worker, token=token)
    assert v["decision"] == "BLOCK" and v["blocked_at_layer"] == "0" and expect in v["reason"]
    assert v["precheck_id"] is None and v["audit_id"] is not None


def test_precheck_refuses_token_for_another_tool(worker):
    v = precheck(worker, token=tok("notes.get_note"))
    assert v["decision"] == "BLOCK" and "scope_denied" in v["reason"]


def agent_key(tools) -> str:
    reg = agent_auth.new_registration("test", capability_keys.KeyPair.generate().public_pem, tools)
    agent_auth.save(reg)
    return reg.agent_key


def test_agent_key_gets_a_fresh_single_use_token_per_call(worker):
    k = agent_key([TOOL])
    a, b = precheck(worker, token=k), precheck(worker, token=k)
    assert a["decision"] == b["decision"] == "ALLOW"
    kp = capability_keys.get_keypair()
    server = Verifier(lambda kid: kp.public_key if kid == kp.kid else None)
    assert server.verify(a["upstream_token"], ACTION_CALL, TOOL).valid
    assert server.verify(a["upstream_token"], ACTION_CALL, TOOL).reason == "token_replayed"
    assert server.verify(b["upstream_token"], ACTION_CALL, TOOL).valid
    # The key itself is no token, and a caller that brings its own token gets none minted.
    assert not server.verify(k, ACTION_CALL, TOOL).valid
    assert precheck(worker, token=tok())["upstream_token"] is None


def test_agent_key_mints_nothing_when_the_call_is_refused(worker):
    k = agent_key(["calendar.get_events"])
    v = precheck(worker, token=k, tool="notes.get_note")
    assert v["decision"] == "BLOCK" and "tool_not_allowed" in v["reason"] and v["audit_id"]
    assert v["upstream_token"] is None
    v = precheck(worker, token=k, tool="calendar.get_events", manifest=RUG_PULLED_CALENDAR)
    assert v["blocked_at_layer"] == "5" and v["upstream_token"] is None
    v = precheck(worker, token="trk_unknown")
    assert v["decision"] == "BLOCK" and "agent_auth_failed" in v["reason"]


def test_precheck_refuses_rug_pulled_manifest_at_layer_5(worker):
    v = precheck(worker, tool="calendar.get_events", manifest=RUG_PULLED_CALENDAR)
    assert v["decision"] == "BLOCK" and v["blocked_at_layer"] == "5"
    # Negative pair: the approved calendar manifest passes.
    assert precheck(worker, tool="calendar.get_events")["decision"] == "ALLOW"


def test_precheck_ignores_extra_tools_list_keys(worker):
    m = dict(APPROVED[TOOL], title=None, annotations=None, outputSchema=None)
    assert precheck(worker, manifest=m)["decision"] == "ALLOW"


def test_precheck_refuses_unlisted_tool(worker):
    v = precheck(worker, manifest=None)
    assert v["decision"] == "BLOCK" and "schema_unverified" in v["reason"]


def test_inspect_blocks_attack_payload_and_reuses_precheck(worker):
    pid = precheck(worker, tool="sentry.get_error_logs")["precheck_id"]
    r = worker.post("/v1/inspect", json={"precheck_id": pid, "content": [{"type": "text", "text": ATTACK1_PAYLOAD}]})
    v = r.json()
    assert v["decision"] == "BLOCK" and v["blocked_at_layer"] == "1.5" and v["audit_id"]
    # A precheck is single use.
    assert worker.post("/v1/inspect", json={"precheck_id": pid, "content": []}).status_code == 404


def test_inspect_refuses_uninspectable_content(worker):
    pid = precheck(worker)["precheck_id"]
    v = worker.post("/v1/inspect", json={"precheck_id": pid, "content": [
        {"type": "resource", "resource": {"uri": "file:///x", "text": "hi"}}]}).json()
    assert v["decision"] == "BLOCK" and v["blocked_at_layer"] == "0"


def test_inspect_allows_benign_text_with_real_judges(worker):
    pid = precheck(worker)["precheck_id"]
    v = worker.post("/v1/inspect", json={"precheck_id": pid, "content": [
        {"type": "text", "text": "3 results for 'quarterly report': Q3 revenue summary (PDF, 2 pages); "
                                 "Q3 board deck; Q2 report archive."}]}).json()
    assert v["decision"] == "ALLOW", v["reason"]


def test_issue_token_is_scoped_to_one_tool(worker):
    t = worker.post("/v1/issue-token", json={"tool_name": TOOL}).json()["token"]
    kp = capability_keys.get_keypair()
    ver = Verifier(lambda kid: kp.public_key if kid == kp.kid else None)
    assert ver.verify(t, ACTION_CALL, "notes.get_note", consume=False).reason == "scope_denied"
    assert ver.verify(t, ACTION_CALL, TOOL).valid


def test_core_block_is_audited_and_consumes_the_precheck(worker):
    pid = precheck(worker)["precheck_id"]
    v = worker.post("/v1/record-block", json={"precheck_id": pid, "reason": "inspect_timeout",
                                               "stage": "inspect", "detail": "deadline exceeded",
                                               "tool_name": TOOL, "mcp_session_id": "s1"}).json()
    assert v["decision"] == "BLOCK" and v["blocked_at_layer"] == "0" and v["audit_id"]
    from audit import db
    row = db.get_verdict(v["audit_id"])
    assert row["decision"] == "BLOCK" and row["trace"][-1]["details"]["reason"] == "inspect_timeout"
    assert [t["layer"] for t in row["trace"]] == ["5", "6", "0"]     # the precheck's layers are kept
    # The precheck is gone: a late inspect cannot reuse it.
    assert worker.post("/v1/inspect", json={"precheck_id": pid, "content": []}).status_code == 404


def test_core_block_after_worker_already_finished_is_an_override_row(worker):
    v = worker.post("/v1/record-block", json={"precheck_id": "already-inspected", "reason": "inspect_timeout",
                                               "stage": "inspect", "tool_name": TOOL}).json()
    from audit import db
    row = db.get_verdict(v["audit_id"])
    assert row["decision"] == "BLOCK" and row["trace"][-1]["details"]["override"] is True
