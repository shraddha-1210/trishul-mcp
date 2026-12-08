"""Routes added for the final build: /api/stats, /api/audit filters + detail + verify,
/api/config, CORS. Real app over TestClient, real SQLite, real mock MCP server (the
fixtures from test_routes). The attacks fired here block before Layer 4, so no judge
call is made, but the app lifespan still warms the real judge panel."""
from __future__ import annotations

import sqlite3

from backend.tests.test_routes import client, db_file, mcp_server  # noqa: F401  (fixtures)


def test_stats_excludes_seeded_history(client):
    s = client.get("/api/stats").json()
    assert s["seeded_rows_excluded"] == 25
    assert s["requests"] == 0 and s["latency_ms"]["p50"] is None


def test_stats_counts_real_simulation(client):
    sim = client.post("/api/simulate", json={"attack_id": "unicode_tag_credential_exfil"}).json()
    s = client.get("/api/stats").json()
    assert (s["requests"], s["blocks"], s["allows"], s["attacks"]) == (1, 1, 0, 1)
    assert s["per_layer"]["1.5"]["catches"] == 1
    assert s["latency_ms"]["p50"] == round(sim["total_latency_ms"], 3)
    assert set(s["capability"]) == {"tokens_issued", "denied_at_tool", "expired",
                                    "containment_catches"}


def test_stats_window_param_validated(client):
    assert client.get("/api/stats?window_minutes=0").status_code == 422
    assert client.get("/api/stats?window_minutes=60").json()["window_minutes"] == 60


def test_audit_verify_ok_then_detects_tamper(client, db_file):
    client.post("/api/simulate", json={"attack_id": "homoglyph_injection"})
    v = client.get("/api/audit/verify").json()
    assert v["ok"] is True and v["checked"] == 26 and v["legacy_unchained"] == 0
    with sqlite3.connect(db_file) as c:
        c.execute("UPDATE verdicts SET decision = 'ALLOW' WHERE id = 3")
    v = client.get("/api/audit/verify").json()
    assert v["ok"] is False and v["first_bad_id"] == 3


def test_audit_filters_and_detail(client):
    sim = client.post("/api/simulate", json={"attack_id": "unicode_tag_credential_exfil"}).json()
    real = client.get("/api/audit?include_seeded=false").json()
    assert real["total"] == 1 and real["items"][0]["chained"] is True
    assert client.get("/api/audit?decision=ALLOW&include_seeded=false").json()["total"] == 0
    assert client.get("/api/audit?decision=MAYBE").status_code == 422
    # The seeded history holds 3 rows of this attack (it cycles the original attacks).
    by_attack = client.get("/api/audit?attack_id=unicode_tag_credential_exfil").json()
    assert by_attack["total"] == 4
    assert sum(not i["seeded"] for i in by_attack["items"]) == 1
    assert client.get("/api/audit?attack_id=unicode_tag_credential_exfil"
                      "&include_seeded=false").json()["total"] == 1
    assert "unicode_tag_credential_exfil" in client.get("/api/audit/attack-ids").json()
    d = client.get(f"/api/audit/{sim['audit_id']}").json()
    assert [l["layer"] for l in d["trace"]] == [l["layer"] for l in sim["trace"]]
    assert len(d["row_hmac"]) == 64
    assert client.get("/api/audit/999999").status_code == 404


def test_config_reports_live_values(client):
    c = client.get("/api/config").json()
    assert c["layer2a"]["pattern_count"] == 110
    assert c["layer4"]["judges"] == {"A": "llama3.1:8b", "B": "qwen2.5:3b"}
    assert c["layer4"]["timeout_s"] == 15.0
    assert c["layer2b"]["block_threshold"] == 0.75 and c["layer2b"]["index_vectors"] > 0
    assert c["capability"]["alg"] == "EdDSA" and len(c["audit"]["hmac_key_id"]) == 12


def test_cors_allows_dev_server_only(client):
    ok = client.get("/api/stats", headers={"Origin": "http://localhost:5173"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:5173"
    bad = client.get("/api/stats", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in bad.headers
