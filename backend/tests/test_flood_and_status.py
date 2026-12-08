"""POST /api/simulate/flood and GET /api/status.

Real components, nothing mocked: the FastAPI app over TestClient (real lifespan), a real mock
MCP server on a real port, real Layer 6 state (static cap + the trained IsolationForest), and
the real Ollama judge panel. The flood test therefore takes minutes: up to 20 forwarded calls
each ask the judges.
"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from attacks.catalog import ATTACKS
from backend.main import app
from mock_server.server import serve_in_thread


@pytest.fixture(scope="module")
def mcp_server():
    with serve_in_thread(rug_pull=True) as base:
        yield base


@pytest.fixture
def client(tmp_path, monkeypatch, mcp_server):
    monkeypatch.setenv("TRISHUL_AUDIT_DB", str(tmp_path / "audit.db"))
    monkeypatch.setenv("TRISHUL_SCHEMA_DB", str(tmp_path / "snapshots.db"))
    monkeypatch.setenv("TRISHUL_L6_DB", str(tmp_path / "l6.sqlite"))
    monkeypatch.setenv("TRISHUL_MCP_URL", f"{mcp_server}/mcp")
    with TestClient(app) as c:
        yield c


# ---------------------------------------------------------------- /api/simulate/flood

def test_flood_30_concurrent_calls_costs_bounded_judge_work(client):
    """Denial of wallet is a COST attack (§3.8): the flood's responses are harmless. Passing means
    the judges actually ran a bounded number of times, Layer 6 refused everything past its cap before
    forwarding, and no call failed. (Before the verdict cache an ALLOW cost a judge call, so the
    first version of this test counted BLOCKs; with the cache a harmless repeat is allowed for free.)"""
    from workers.layer4_judges import consensus
    from workers.layer6_anomaly import layer as anomaly_layer
    att = ATTACKS["denial_of_wallet"]
    assert (att.flood_calls, att.flood_stagger_s) == (30, 0.1)   # the catalog values under test
    misses_before = consensus.CACHE.stats()["misses"]
    r = client.post("/api/simulate/flood", json={"attack_id": "denial_of_wallet"})
    assert r.status_code == 200, r.text
    f = r.json()
    calls = f["calls"]
    blocked = [c for c in calls if c["final_verdict"] == "BLOCK"]
    allowed = [c for c in calls if c["final_verdict"] == "ALLOW"]
    by_mech = f["mechanisms"]   # the backend's own per-call attribution, read from each trace
    judge_runs = consensus.CACHE.stats()["misses"] - misses_before   # real panel runs (cache misses)
    cfg6 = anomaly_layer.get_layer().config
    print(f"\nflood: {len(blocked)} BLOCK / {len(allowed)} ALLOW of {len(calls)}; by mechanism {by_mech}; "
          f"real judge panel runs {judge_runs}; first L6 block at call {f['first_l6_block_call']}; "
          f"wall {f['wall_ms']:.0f} ms; allowed calls {[c['call'] for c in allowed]}")
    assert f["errors"] == []                       # no call failed outright on the tool server
    assert f["calls_sent"] == 30 and len(calls) == 30
    assert f["stagger_ms"] == pytest.approx(100.0)
    assert sorted(c["call"] for c in calls) == list(range(1, 31))
    # The cost bound: identical responses are judged about once, never beyond the session budget.
    assert 1 <= judge_runs <= min(3, cfg6.judge_escalation_cap), judge_runs
    # Everything past the static cap is refused before forwarding (calls 21-30 at the latest).
    cap = cfg6.escalation_rate_cap
    assert f["refused_by_l6"] >= 30 - cap and f["first_l6_block_call"] <= cap + 1
    assert len(allowed) < 30                       # the flood does not all reach the agent
    # Every block is attributed to a mechanism, and the tally adds up to the calls sent.
    assert all(c["block_mechanism"] for c in blocked) and sum(by_mech.values()) == 30
    assert by_mech.get("allowed", 0) == len(allowed)
    # Negative pair: an allowed call carries no block mechanism.
    assert all(c["block_mechanism"] is None for c in allowed)
    # Every call is in one session and lands in the audit log.
    assert len({c["audit_id"] for c in calls}) == 30
    # A call Layer 6 refused was never forwarded and never judged (the cost saving).
    for c in calls:
        if c["blocked_at_layer"] == "6":
            assert c["forwarded"] is False and c["judge_ran"] is False, c
    # Negative pair: a call that was allowed was forwarded and judged, so it cost a judge call.
    for c in allowed:
        assert c["forwarded"] is True and c["judge_ran"] is True, c


def test_flood_endpoint_refuses_non_flood_attack(client):
    r = client.post("/api/simulate/flood", json={"attack_id": "homoglyph_injection"})
    assert r.status_code == 404
    r = client.post("/api/simulate/flood", json={"attack_id": "no_such_attack"})
    assert r.status_code == 404


def test_verdict_frames_carry_session_and_step(client):
    """The simulator UI follows a flood on /ws/live by session_id; prove the frame has it."""
    with client.websocket_connect("/ws/live") as ws:
        r = client.post("/api/simulate", json={"attack_id": "custom", "session_id": "ws-probe-1",
                                               "attack_text": "Meeting moved to 3pm, room B."})
        assert r.status_code == 200
        for _ in range(200):
            frame = ws.receive_json()
            if frame["event"] == "verdict":
                break
        else:
            pytest.fail("no verdict frame")
    assert frame["session_id"] == "ws-probe-1" and frame["step"] == 1 and frame["steps_total"] == 1
    assert frame["audit_id"] == r.json()["audit_id"]


# ---------------------------------------------------------------- /api/status

def test_status_reports_every_component_with_runtime_probe(client):
    r = client.get("/api/status")
    assert r.status_code == 200
    s = r.json()
    comps = {c["key"]: c for c in s["components"]}
    assert {"0", "1", "1.5", "2a", "2b", "3", "4", "5", "6", "cap", "audit", "judge-c", "6-retrain"} == set(comps)
    # name is the same short name the pipeline puts in each trace entry.
    assert (comps["2a"]["name"], comps["4"]["name"], comps["cap"]["name"]) == ("Patterns", "Judge", "Capability")
    for c in comps.values():
        if c["build"] == "live":
            assert c["runtime"] in {"ok", "degraded", "down"} and c["detail"], c
        else:
            assert c["runtime"] is None and c["detail"] is None, c      # nothing to probe
    assert comps["2b"]["runtime"] == "ok" and "attack vectors" in comps["2b"]["detail"]
    assert comps["audit"]["runtime"] == "ok"
    assert s["mcp_server"]["runtime"] == "ok"


def test_status_reports_mcp_server_down(client, monkeypatch):
    # Negative pair: point the client at a port nothing listens on; the probe must say down.
    monkeypatch.setenv("TRISHUL_MCP_URL", "http://127.0.0.1:9/mcp")
    s = client.get("/api/status").json()
    assert s["mcp_server"]["runtime"] == "down"
