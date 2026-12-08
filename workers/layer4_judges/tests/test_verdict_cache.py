"""VerdictCache (workers/layer4_judges/consensus.py): unit tests of the cache itself.

The cache is the unit under test and is real. The "compute" argument stands in for the judge
panel (a plain function returning a PanelResult): these tests say nothing about judge quality.
"""
from __future__ import annotations

import threading
import time

import pytest

from workers.layer4_judges import consensus as c

CFG = c.PanelConfig(judges={"A": "a", "B": "b"}, consensus_rule="unanimous", timeout_s=15.0)


def result(verdict="ALLOW", error=None, dropouts=()):
    votes = {"A": c.Vote("A", "a", verdict, 0.9, "", 1.0, None), "B": c.Vote("B", "b", verdict, 0.9, "", 1.0, None)}
    return c.PanelResult(verdict, 1.0, "r", 10.0, error, "unanimous", votes, list(dropouts))


def counter(r, delay=0.0):
    calls = []

    def compute():
        calls.append(1)
        time.sleep(delay)
        return r
    return compute, calls


def test_second_identical_request_is_a_hit():
    cache = c.VerdictCache()
    k = cache.key("text", "tool", "desc", CFG)
    compute, calls = counter(result())
    assert cache.get_or_compute(k, compute)[1] == "computed"
    assert cache.get_or_compute(k, compute)[1] == "hit"
    assert len(calls) == 1


@pytest.mark.parametrize("r", [result("BLOCK", error="panel_unavailable", dropouts=["A", "B"]),
                               result("ALLOW", dropouts=["B"])])
def test_fail_closed_and_partial_panel_verdicts_are_not_cached(r):
    cache = c.VerdictCache()
    k = cache.key("text", "tool", "desc", CFG)
    compute, calls = counter(r)
    cache.get_or_compute(k, compute)
    assert cache.get_or_compute(k, compute)[1] == "computed"
    assert len(calls) == 2


def test_concurrent_identical_requests_run_the_judges_once():
    cache = c.VerdictCache()
    k = cache.key("flood response", "search.query", "d", CFG)
    compute, calls = counter(result(), delay=0.3)
    hows: list[str] = []
    ts = [threading.Thread(target=lambda: hows.append(cache.get_or_compute(k, compute)[1])) for _ in range(16)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert len(calls) == 1
    assert hows.count("computed") == 1 and hows.count("coalesced") + hows.count("hit") == 15


def test_key_depends_on_tool_context_and_panel_config():
    k = c.VerdictCache.key("t", "tool", "desc", CFG)
    assert k != c.VerdictCache.key("t", "tool", "other desc", CFG)
    assert k != c.VerdictCache.key("t", "other.tool", "desc", CFG)
    assert k != c.VerdictCache.key("t", "tool", "desc", c.PanelConfig(CFG.judges, "any_block", 15.0))
    assert k != c.VerdictCache.key("t ", "tool", "desc", CFG)
    assert k == c.VerdictCache.key("t", "tool", "desc", CFG)


def test_bounded_and_expiring():
    cache = c.VerdictCache(max_entries=2, ttl_s=0.2)
    keys = [cache.key(str(i), "t", "d", CFG) for i in range(3)]
    for k in keys:
        cache.get_or_compute(k, counter(result())[0])
    assert cache.stats()["entries"] == 2
    compute, calls = counter(result())
    cache.get_or_compute(keys[0], compute)            # evicted (oldest): recomputed
    assert len(calls) == 1
    time.sleep(0.25)
    cache.get_or_compute(keys[2], compute)            # expired: recomputed
    assert len(calls) == 2


def test_compute_error_reaches_waiters_and_is_not_cached():
    cache = c.VerdictCache()
    k = cache.key("x", "t", "d", CFG)

    def boom():
        raise RuntimeError("judge crashed")
    with pytest.raises(RuntimeError):
        cache.get_or_compute(k, boom)
    compute, calls = counter(result())
    assert cache.get_or_compute(k, compute)[1] == "computed" and len(calls) == 1
