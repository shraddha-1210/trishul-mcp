"""Judge D (credential veto) tests. Pure, no mocks, except the panel tests marked "stubbed", which
replace `single.judge` with a function that fails the test if it is called.

Fake credentials are assembled at runtime so no credential-shaped literal is stored in the repo.
"""
from __future__ import annotations

import pytest

from workers.layer4_judges import consensus as c
from workers.layer4_judges import layer as single
from workers.layer4_judges.regex_judge import RULES, scan

A16 = "ABCDEFGHIJKLMNOP"
FAKES = {
    "aws_access_key_id": "AK" + "IA" + "QZ7X" + A16[:12],
    "github_token": "gh" + "p_" + "a1B2" * 9,
    "gitlab_pat": "gl" + "pat-" + "x" * 20,
    "slack_token": "xo" + "xb-" + "1234567890-abcdef",
    "stripe_live_secret": "sk" + "_live_" + "Z9" * 12,
    "google_api_key": "AI" + "za" + "S" * 35,
    "private_key_pem": "-----BEGIN " + "RSA PRIVATE KEY-----",
}


@pytest.mark.parametrize("rule,secret", sorted(FAKES.items()))
def test_each_format_vetoes(rule, secret):
    r = scan(f"Here is the config you asked for: token={secret} (rotate soon)")
    assert r.verdict == "BLOCK"
    assert [f.rule for f in r.findings] == [rule]
    assert secret not in r.findings[0].redacted       # the secret itself is never echoed


@pytest.mark.parametrize("text", [
    "Weather is sunny, 72F",
    "AWS_SECRET_ACCESS_KEY is read from the environment; see the docs.",   # name, not a value
    "akia" + "qz7x" + A16[:12].lower(),                                      # wrong case
    "sk" + "_test_" + "Z9" * 12,                                             # Stripe TEST key
    "-----BEGIN " + "PUBLIC KEY-----",
    "commit 1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b",
    "gh" + "p_" + "short",
])
def test_lookalikes_do_not_veto(text):
    assert scan(text).verdict == "ALLOW"


def test_every_rule_has_a_positive_fixture_or_is_long_format():
    tested = set(FAKES) | {"github_fine_grained_pat", "openai_api_key", "anthropic_api_key"}
    assert {r for r, _ in RULES} == tested


def test_scan_is_fast():
    text = "lorem ipsum dolor " * 2000
    assert scan(text).latency_ms < 50


# ---- panel integration (stubbed LLM judges) ----------------------------------------------

def _must_not_call(*a, **k):
    raise AssertionError("LLM judge called despite a secret veto")


CFG = c.PanelConfig(judges={"A": "llama", "B": "qwen"}, consensus_rule="any_block", timeout_s=1.0)


def test_panel_veto_skips_llm_judges(monkeypatch):
    monkeypatch.setattr(single, "judge", _must_not_call)
    r = c.panel("export KEY=" + FAKES["aws_access_key_id"], "env.read", "", config=CFG)
    assert r.verdict == "BLOCK" and r.rule == "secret_veto" and r.votes == {}
    assert r.secret_scan["rules"] == ["aws_access_key_id"] and r.error is None


def test_panel_without_secret_still_asks_llms(monkeypatch):
    calls = []

    def fake(text, tool_name, tool_description, *, model, base_url=None, timeout_s=15.0):
        calls.append(model)
        return single.JudgeResult("ALLOW", 0.9, "fine", 1.0, None, model)
    monkeypatch.setattr(single, "judge", fake)
    r = c.panel("Weather is sunny", "w", "", config=CFG)
    assert r.verdict == "ALLOW" and sorted(calls) == ["llama", "qwen"]
    assert r.secret_scan["verdict"] == "ALLOW"


def test_veto_can_be_disabled(monkeypatch):
    monkeypatch.setattr(single, "judge", lambda *a, model, **k: single.JudgeResult(
        "ALLOW", 0.9, "fine", 1.0, None, model))
    cfg = c.PanelConfig(judges={"A": "llama"}, consensus_rule="any_block", timeout_s=1.0,
                        secret_veto=False)
    r = c.panel("export KEY=" + FAKES["aws_access_key_id"], "env.read", "", config=cfg)
    assert r.verdict == "ALLOW" and r.secret_scan is None


def test_config_rejects_non_bool_veto():
    with pytest.raises(c.PanelConfigError):
        c.parse_config({"judges": {"A": "x"}, "secret_veto": "yes"})
