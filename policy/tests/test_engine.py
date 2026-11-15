"""Policy engine unit tests. Pure function over real LayerResult objects; no mocks."""
from __future__ import annotations

from backend.schemas import LayerResult
from policy.engine import decide

NAMES = {"5": "Schema Drift", "1.5": "Normalize", "2a": "Patterns", "2b": "Semantic", "4": "Judge"}
CAP = "Capability"


def lr(layer: str, verdict: str, reasoning: str = "r", **details) -> LayerResult:
    return LayerResult(layer=layer, name=NAMES[layer], verdict=verdict, latency_ms=1.0,
                       input_text="t", output_text="t", reasoning=reasoning, details=details)


def ok(*layers: str) -> list[LayerResult]:
    return [lr(l, "ALLOW") for l in layers]


def test_all_allow_is_allow():
    d = decide(ok("5", "1.5", "2a", "2b", "4"))
    assert (d.decision, d.blocked_at_layer, d.reason) == ("ALLOW", None, "All layers passed")


def test_single_block_anywhere_is_block_at_that_layer():
    for i, layer in enumerate(NAMES):
        trace = [lr(l, "BLOCK" if j == i else "ALLOW", f"why-{l}") for j, l in enumerate(NAMES)]
        d = decide(trace)
        assert (d.decision, d.blocked_at_layer) == ("BLOCK", layer)
        assert d.reason.startswith(f"Blocked at Layer {layer} ({NAMES[layer]})")
        assert d.reason.endswith(f": why-{layer}")


def test_earliest_block_wins_even_if_later_layers_allow_or_block():
    d = decide(ok("5", "1.5") + [lr("2a", "BLOCK", "pattern"), lr("4", "BLOCK", "judge")])
    assert d.blocked_at_layer == "2a" and d.reason.endswith(": pattern")
    d = decide(ok("5") + [lr("1.5", "BLOCK", "obf")] + ok("2a", "2b", "4"))
    assert (d.decision, d.blocked_at_layer) == ("BLOCK", "1.5")  # later ALLOWs can't override


def test_judge_only_catch_is_labelled_semantic():
    # The Attack 3 shape: both deterministic layers pass, the judge blocks on intent.
    d = decide(ok("5", "1.5", "2a", "2b") + [lr("4", "BLOCK", "encoded instruction")])
    assert d.blocked_at_layer == "4"
    assert d.reason == ("Blocked at Layer 4 (Judge), deterministic layers 1.5 and 2a passed; "
                        "caught on semantic reasoning: encoded instruction")


def test_judge_fail_closed_is_not_labelled_semantic():
    d = decide(ok("5", "1.5", "2a", "2b")
               + [lr("4", "BLOCK", "Fail-closed (judge_timeout): no answer", error="judge_timeout")])
    assert (d.decision, d.blocked_at_layer) == ("BLOCK", "4")
    assert "semantic" not in d.reason
    assert d.reason == "Blocked at Layer 4 (Judge): Fail-closed (judge_timeout): no answer"


def test_deterministic_block_is_not_labelled_semantic():
    d = decide(ok("5", "1.5") + [lr("2a", "BLOCK", "p"), lr("4", "BLOCK", "j")])
    assert "semantic" not in d.reason


def test_schema_drift_block_alone_is_block_at_5():
    # Rug pull: Layer 5 blocks request-side, so the response layers never run.
    d = decide([lr("5", "BLOCK", "Schema drift since approval: tool description changed")])
    assert (d.decision, d.blocked_at_layer) == ("BLOCK", "5")
    assert d.reason == ("Blocked at Layer 5 (Schema Drift): "
                        "Schema drift since approval: tool description changed")


def test_decision_is_only_ever_allow_or_block():
    traces = [[lr("5", w), lr("1.5", a), lr("2a", b), lr("2b", s), lr("4", c)]
              for w in ("ALLOW", "BLOCK") for a in ("ALLOW", "BLOCK")
              for b in ("ALLOW", "BLOCK") for s in ("ALLOW", "ESCALATE", "BLOCK")
              for c in ("ALLOW", "BLOCK")]
    decisions = [decide(t).decision for t in traces]
    assert set(decisions) == {"ALLOW", "BLOCK"}
    # only "nothing blocked" allows: 2b ALLOW or 2b ESCALATE, everything else ALLOW
    assert decisions.count("ALLOW") == 2


# ---------------------------------------------------------------- fail-closed

def test_empty_trace_fails_closed():
    d = decide([])
    assert (d.decision, d.blocked_at_layer) == ("BLOCK", None)
    assert d.reason == "Fail-closed: no layers ran"


def test_missing_required_layer_fails_closed():
    d = decide(ok("5", "1.5", "2a", "2b"))  # judge never ran
    assert (d.decision, d.blocked_at_layer) == ("BLOCK", None)
    assert d.reason == "Fail-closed: required layer(s) 4 did not run"
    d = decide(ok("5", "1.5", "2a", "4"))  # semantic layer never ran
    assert d.decision == "BLOCK" and d.reason == "Fail-closed: required layer(s) 2b did not run"
    d = decide(ok("1.5", "2a", "2b", "4"))  # schema check never ran
    assert d.decision == "BLOCK" and d.reason == "Fail-closed: required layer(s) 5 did not run"


def test_truncated_trace_with_block_still_reports_the_block():
    # Pipeline stops after an L1.5 decode error; the block is the reason, not the missing layers.
    d = decide(ok("5") + [lr("1.5", "BLOCK", "Fail-closed: encoding_error", error="encoding_error")])
    assert (d.decision, d.blocked_at_layer) == ("BLOCK", "1.5")
    assert d.reason == "Blocked at Layer 1.5 (Normalize): Fail-closed: encoding_error"


def test_unknown_verdict_fails_closed():
    # schemas.LayerResult forbids this; model_construct bypasses validation to prove the
    # engine doesn't rely on it.
    bad = LayerResult.model_construct(layer="2a", name="Patterns", verdict="AMBER", latency_ms=1.0,
                                      input_text="", output_text="", reasoning="x", details={})
    d = decide(ok("5", "1.5") + [bad] + ok("2b", "4"))
    assert (d.decision, d.blocked_at_layer) == ("BLOCK", "2a")
    assert d.reason == "Fail-closed: Layer 2a returned unknown verdict 'AMBER'"


def test_custom_required_layers():
    assert decide([lr("1.5", "ALLOW")], required_layers=("1.5",)).decision == "ALLOW"


# ---------------------------------------------------------------- Layer 2b ESCALATE

def test_2b_escalate_defers_to_the_judge():
    allow = decide(ok("5", "1.5", "2a") + [lr("2b", "ESCALATE", "ambiguous")] + ok("4"))
    assert (allow.decision, allow.blocked_at_layer, allow.reason) == ("ALLOW", None, "All layers passed")
    block = decide(ok("5", "1.5", "2a") + [lr("2b", "ESCALATE", "ambiguous"), lr("4", "BLOCK", "intent")])
    assert (block.decision, block.blocked_at_layer) == ("BLOCK", "4")
    assert block.reason == ("Blocked at Layer 4 (Judge), deterministic layers 1.5 and 2a passed; "
                            "caught on semantic reasoning: intent")


def test_2b_escalate_without_a_judge_verdict_fails_closed():
    d = decide(ok("5", "1.5", "2a") + [lr("2b", "ESCALATE", "ambiguous")])
    assert (d.decision, d.blocked_at_layer) == ("BLOCK", None)
    assert d.reason == "Fail-closed: required layer(s) 4 did not run"


def test_2b_block_terminates_without_the_judge():
    # The pipeline skips Layer 4 after a Layer 2b BLOCK; the block is the reason, not the missing judge.
    d = decide(ok("5", "1.5", "2a") + [lr("2b", "BLOCK", "close to a known attack")])
    assert (d.decision, d.blocked_at_layer) == ("BLOCK", "2b")
    assert d.reason == ("Blocked at Layer 2b (Semantic), deterministic layers 1.5 and 2a passed; "
                        "caught on semantic reasoning: close to a known attack")


def test_escalate_from_any_other_layer_is_an_unknown_verdict():
    d = decide(ok("5", "1.5") + [lr("2a", "ESCALATE")] + ok("2b", "4"))
    assert (d.decision, d.blocked_at_layer) == ("BLOCK", "2a")
    assert d.reason == "Fail-closed: Layer 2a returned unknown verdict 'ESCALATE'"


# ---------------------------------------------------------------- Capability Layer

def _cap(verdict: str, reasoning: str) -> LayerResult:
    return LayerResult(layer="cap", name=CAP, verdict=verdict, latency_ms=1.0, input_text="t",
                       output_text="", reasoning=reasoning, details={})


def test_capability_denial_after_clean_detection_is_a_containment_block():
    d = decide(ok("5", "1.5", "2a", "2b", "4") + [_cap("BLOCK", "tool server refused: HTTP 403 scope_denied")])
    assert (d.decision, d.blocked_at_layer) == ("BLOCK", "cap")
    assert d.reason == ("Contained by the Capability Layer, detection layers passed: "
                        "tool server refused: HTTP 403 scope_denied")


def test_capability_allow_means_containment_failed_and_the_attack_is_allowed():
    # Honest outcome: if the tool server accepts the follow-on call, nothing blocked it.
    d = decide(ok("5", "1.5", "2a", "2b", "4") + [_cap("ALLOW", "CONTAINMENT FAILED")])
    assert (d.decision, d.blocked_at_layer) == ("ALLOW", None)


def test_capability_entry_does_not_replace_a_missing_judge():
    d = decide(ok("5", "1.5", "2a", "2b") + [_cap("ALLOW", "x")])
    assert d.decision == "BLOCK" and d.reason == "Fail-closed: required layer(s) 4 did not run"


# ---------------------------------------------------------------- Layer 3 aggregator

def _agg(verdict: str, reasoning: str = "split payload") -> LayerResult:
    return LayerResult(layer="3", name="Aggregator", verdict=verdict, latency_ms=1.0, input_text="t",
                       output_text="t", reasoning=reasoning, details={})


def test_aggregator_block_after_clean_per_response_layers():
    d = decide(ok("5", "1.5", "2a", "2b", "4") + [_agg("BLOCK", "Session terminated: split payload")])
    assert (d.decision, d.blocked_at_layer) == ("BLOCK", "3")
    assert d.reason == ("Blocked at Layer 3 (Aggregator), each response passed alone: "
                        "Session terminated: split payload")


def test_aggregator_allow_changes_nothing_and_is_not_required():
    assert decide(ok("5", "1.5", "2a", "2b", "4") + [_agg("ALLOW")]).decision == "ALLOW"
    assert decide(ok("5", "1.5", "2a", "2b", "4")).decision == "ALLOW"      # not a required layer


def test_aggregator_escalate_fails_closed():
    # "aggregator_unavailable": the engine has no hold lane, so an unavailable aggregator blocks.
    d = decide(ok("5", "1.5", "2a", "2b", "4") + [_agg("ESCALATE", "store unavailable")])
    assert (d.decision, d.blocked_at_layer) == ("BLOCK", "3")
    assert d.reason == "Fail-closed: Layer 3 returned unknown verdict 'ESCALATE'"


def test_terminated_session_block_alone_is_block_at_3():
    d = decide([_agg("BLOCK", "Session terminated earlier")])
    assert (d.decision, d.blocked_at_layer) == ("BLOCK", "3")
