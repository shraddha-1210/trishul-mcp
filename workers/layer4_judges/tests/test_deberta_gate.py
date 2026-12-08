"""Judge C load gate (workers/layer4_judges/deberta.py): a model is used only if its meta.json
records a passed held-out shortcut probe. Real files in a temp dir; no model weights are needed,
because the gate is checked before any weights load (that ordering is part of what is tested)."""
from __future__ import annotations

import json

import pytest

from workers.layer4_judges import deberta


@pytest.mark.parametrize("meta", [{"threshold": 0.5},                               # never probed (v1)
                                  {"threshold": 0.5, "probe_gate_passed": False},   # probed, failed
                                  {"threshold": 0.5, "probe_gate_passed": "yes"}])  # not a real pass
def test_model_without_a_passed_probe_is_refused(tmp_path, meta):
    (tmp_path / "meta.json").write_text(json.dumps(meta))
    with pytest.raises(deberta.JudgeCUnavailable, match="shortcut probe"):
        deberta.JudgeC(tmp_path)


def test_missing_model_is_refused(tmp_path):
    with pytest.raises(deberta.JudgeCUnavailable, match="missing"):
        deberta.JudgeC(tmp_path)


def test_passed_probe_goes_on_to_load_the_weights(tmp_path):
    # Negative pair: with a recorded pass the gate lets it through, and loading then fails only
    # because this temp dir holds no weights (a different error than the gate's).
    (tmp_path / "meta.json").write_text(json.dumps({"threshold": 0.5, "probe_gate_passed": True}))
    with pytest.raises(deberta.JudgeCUnavailable, match="cannot load"):
        deberta.JudgeC(tmp_path)
