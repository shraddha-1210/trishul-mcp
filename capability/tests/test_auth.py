"""Agent registration and token requests over the real HTTP API, with a real SQLite store, real
Ed25519 signatures and the real token verifier. Nothing is mocked. The backend lifespan is not run
(no models are needed); the Layer 0 precheck side is in backend/tests/test_core_api.py.
"""
from __future__ import annotations

import base64
import secrets
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from audit import db
from backend.main import app
from capability import auth, keys
from capability.keys import KeyPair
from capability.tokens import ACTION_CALL
from capability.verifier import Verifier

ADMIN = {"X-Trishul-Admin-Token": "test-admin"}
TOOL, VAULT = "search.query", "vault.export_secrets"


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("TRISHUL_AUDIT_DB", str(tmp_path / "audit.db"))
    monkeypatch.setenv("TRISHUL_AUTH_DB", str(tmp_path / "agents.db"))
    monkeypatch.setenv("TRISHUL_ADMIN_TOKEN", "test-admin")
    return TestClient(app)


def register(api, kp, tools=(TOOL,), headers=ADMIN, **extra):
    return api.post("/api/auth/register", headers=headers,
                    json={"name": "tester", "public_key": kp.public_pem, "allowed_tools": list(tools), **extra})


def signed(kp, agent_id, tool=TOOL, *, timestamp=None, nonce=None, signed_tool=None):
    ts = time.time() if timestamp is None else timestamp
    nonce = nonce or secrets.token_urlsafe(16)
    sig = kp.private_key.sign(auth.signing_payload(agent_id, signed_tool or tool, ts, nonce))
    return {"agent_id": agent_id, "tool_name": tool, "timestamp": ts, "nonce": nonce,
            "signature": base64.b64encode(sig).decode()}


def reason(r):
    return r.json()["detail"]["error"]


@pytest.fixture
def agent(api):
    kp = KeyPair.generate()
    r = register(api, kp)
    assert r.status_code == 201, r.text
    return kp, r.json()


def test_registration_succeeds_is_audited_and_stores_no_plain_key(api, agent, tmp_path):
    _, reg = agent
    assert reg["agent_id"].startswith("agent-") and reg["allowed_tools"] == [TOOL]
    ev = db.list_admin_events()[0]
    assert ev["action"] == "agent_register" and ev["details"]["allowed_tools"] == [TOOL]
    assert db.verify_admin_chain()["ok"]
    dump = "\n".join(sqlite3.connect(tmp_path / "agents.db").iterdump())
    assert reg["agent_id"] in dump and reg["agent_key"] not in dump


@pytest.mark.parametrize("headers,status", [({}, 401), ({"X-Trishul-Admin-Token": "wrong"}, 401)])
def test_an_agent_cannot_register_itself(api, headers, status):
    assert register(api, KeyPair.generate(), [VAULT], headers).status_code == status
    assert db.list_admin_events() == []


def test_registration_is_disabled_without_an_admin_token(api, monkeypatch):
    monkeypatch.delenv("TRISHUL_ADMIN_TOKEN")
    assert register(api, KeyPair.generate()).status_code == 503


@pytest.mark.parametrize("tools", [[], ["*"], ["search.*"], [""], [" search.query"]])
def test_allow_list_must_be_exact_names(api, tools):
    assert register(api, KeyPair.generate(), tools).status_code == 422


def test_registration_refuses_a_bad_public_key(api):
    r = api.post("/api/auth/register", headers=ADMIN,
                 json={"name": "x", "public_key": "not a key", "allowed_tools": [TOOL]})
    assert r.status_code == 422


def test_token_request_succeeds_and_the_token_is_scoped_and_single_use(api, agent):
    kp, reg = agent
    r = api.post("/api/auth/token", json=signed(kp, reg["agent_id"]))
    assert r.status_code == 200, r.text
    server = Verifier(lambda kid: keys.get_keypair().public_key if kid == keys.get_keypair().kid else None)
    assert server.verify(r.json()["token"], ACTION_CALL, VAULT).reason == "scope_denied"
    assert server.verify(r.json()["token"], ACTION_CALL, TOOL).valid
    assert server.verify(r.json()["token"], ACTION_CALL, TOOL).reason == "token_replayed"


def test_tool_outside_the_allow_list_is_403(api, agent):
    kp, reg = agent
    r = api.post("/api/auth/token", json=signed(kp, reg["agent_id"], VAULT))
    assert r.status_code == 403 and reason(r) == "tool_not_allowed" and "token" not in r.json()


def test_wrong_key_and_unknown_agent_get_the_same_401(api, agent):
    kp, reg = agent
    wrong = api.post("/api/auth/token", json=signed(KeyPair.generate(), reg["agent_id"]))
    unknown = api.post("/api/auth/token", json=signed(kp, "agent-nobody"))
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() and reason(wrong) == "agent_auth_failed"


def test_signature_for_one_tool_cannot_be_used_for_another(api):
    kp = KeyPair.generate()
    aid = register(api, kp, [TOOL, VAULT]).json()["agent_id"]
    r = api.post("/api/auth/token", json=signed(kp, aid, VAULT, signed_tool=TOOL))
    assert r.status_code == 401 and reason(r) == "agent_auth_failed"


def test_expired_agent_is_refused_on_both_paths(api):
    kp = KeyPair.generate()
    reg = register(api, kp, ttl_days=1e-9).json()
    time.sleep(0.01)
    r = api.post("/api/auth/token", json=signed(kp, reg["agent_id"]))
    assert r.status_code == 401 and reason(r) == "agent_expired"
    with pytest.raises(auth.AuthError) as e:
        auth.authorize_key(reg["agent_key"], TOOL)
    assert e.value.status == 401 and e.value.reason == "agent_expired"


@pytest.mark.parametrize("offset", [-60, 60])
def test_stale_or_future_request_is_refused(api, agent, offset):
    kp, reg = agent
    r = api.post("/api/auth/token", json=signed(kp, reg["agent_id"], timestamp=time.time() + offset))
    assert r.status_code == 401 and reason(r) == "request_expired"


def test_signed_request_cannot_be_replayed(api, agent):
    kp, reg = agent
    body = signed(kp, reg["agent_id"])
    assert api.post("/api/auth/token", json=body).status_code == 200
    r = api.post("/api/auth/token", json=body)
    assert r.status_code == 401 and reason(r) == "request_replayed"


def test_agent_key_authorizes_only_listed_tools(api, agent):
    _, reg = agent
    assert auth.authorize_key(reg["agent_key"], TOOL).agent_id == reg["agent_id"]
    for key, tool, status in ((reg["agent_key"], VAULT, 403), ("trk_wrong", TOOL, 401)):
        with pytest.raises(auth.AuthError) as e:
            auth.authorize_key(key, tool)
        assert e.value.status == status


# ---------------------------------------------------------------- revocation

def revoke(api, agent_id, headers=ADMIN):
    return api.post("/api/auth/revoke", headers=headers, json={"agent_id": agent_id, "note": "key leaked"})


def test_revoked_agent_is_refused_on_both_paths_and_others_are_not(api, agent):
    kp, reg = agent
    other = register(api, KeyPair.generate()).json()
    assert api.post("/api/auth/token", json=signed(kp, reg["agent_id"])).status_code == 200
    assert auth.authorize_key(reg["agent_key"], TOOL)

    assert revoke(api, reg["agent_id"]).status_code == 200
    r = api.post("/api/auth/token", json=signed(kp, reg["agent_id"]))
    assert (r.status_code, reason(r)) == (401, "agent_auth_failed")
    with pytest.raises(auth.AuthError) as e:
        auth.authorize_key(reg["agent_key"], TOOL)
    assert e.value.status == 401
    assert auth.authorize_key(other["agent_key"], TOOL).agent_id == other["agent_id"]

    ev = db.list_admin_events()[0]
    assert (ev["action"], ev["tool_name"]) == ("agent_revoke", reg["agent_id"]) and "key leaked" in ev["note"]
    assert db.verify_admin_chain()["ok"]
    assert revoke(api, reg["agent_id"]).status_code == 404


@pytest.mark.parametrize("headers", [{}, {"X-Trishul-Admin-Token": "wrong"}])
def test_only_the_admin_can_list_or_revoke(api, agent, headers):
    _, reg = agent
    assert revoke(api, reg["agent_id"], headers).status_code == 401
    assert api.get("/api/auth/agents", headers=headers).status_code == 401
    assert auth.authorize_key(reg["agent_key"], TOOL)         # still registered


def test_agent_list_shows_allow_lists_but_no_keys(api, agent):
    kp, reg = agent
    r = api.get("/api/auth/agents", headers=ADMIN)
    assert [(a["agent_id"], a["allowed_tools"]) for a in r.json()["agents"]] == [(reg["agent_id"], [TOOL])]
    assert reg["agent_key"] not in r.text and auth._hash(reg["agent_key"]) not in r.text
