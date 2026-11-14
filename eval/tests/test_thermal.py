"""Thermal guard tests.

DECLARED FAKES: the guard-logic tests inject a scripted temperature reader and a no-op sleep
(the guard's own `read` / `sleep` parameters). That is the only way to exercise 80 C and 90 C
without heating the machine. The guard's decisions are the thing under test and are not mocked.
test_real_sensor_reading is a SMOKE test of the real Windows sensor.
"""
from __future__ import annotations

import sys

import pytest

from eval import thermal


def _guard(temps, **kw):
    it = iter(temps)
    log: list[str] = []
    slept: list[float] = []
    g = thermal.ThermalGuard(interval_s=0, read=lambda: next(it), sleep=slept.append, log=log.append, **kw)
    return g, log, slept


def test_cool_cpu_passes_without_pausing():
    g, log, slept = _guard([55.0, 61.5, 79.9])
    assert [g.check(), g.check(), g.check()] == [55.0, 61.5, 79.9]
    assert slept == [] and log == [] and g.pauses == 0 and g.max_seen == 79.9


def test_hot_cpu_pauses_until_it_is_back_under_the_resume_temperature():
    g, log, slept = _guard([82.0, 75.0, 66.0, 64.0])      # 82 -> pause; 75, 66 still >= 65; 64 resumes
    assert g.check() == 64.0
    assert slept == [30, 30, 30] and g.pauses == 1
    assert "pausing" in log[0] and "resuming" in log[1]


def test_stop_temperature_raises_immediately():
    g, _, slept = _guard([90.0])
    with pytest.raises(thermal.ThermalStop, match="stop threshold 90"):
        g.check()
    assert slept == []


def test_stop_temperature_reached_during_a_pause_raises():
    g, _, _ = _guard([81.0, 91.0])
    with pytest.raises(thermal.ThermalStop, match="91.0 C"):
        g.check()


def test_cpu_that_does_not_cool_down_raises():
    g, _, slept = _guard([85.0] * 50, max_pause_s=90)
    with pytest.raises(thermal.ThermalStop, match="still at 85.0 C after 90 s"):
        g.check()
    assert slept == [30, 30, 30]


def test_too_many_pauses_raises():
    g, _, _ = _guard([81.0, 60.0, 81.0, 60.0, 81.0], max_pauses=2)
    g.check()
    g.check()
    with pytest.raises(thermal.ThermalStop, match="after 2 cool-down pauses"):
        g.check()


def test_missing_sensor_disables_the_guard_and_says_so_once():
    log: list[str] = []
    g = thermal.ThermalGuard(interval_s=0, read=lambda: None, log=log.append)
    assert g.check() is None and g.check() is None
    assert log == ["[thermal] no readable sensor: thermal guard is inactive"]


def test_check_is_rate_limited_between_polls():
    calls = []
    g = thermal.ThermalGuard(interval_s=3600, read=lambda: calls.append(1) or 50.0, log=lambda m: None)
    g.check()
    g.check()
    g.check()
    assert len(calls) == 1                     # second and third calls were inside the interval
    assert g.check(force=True) == 50.0 and len(calls) == 2


@pytest.mark.skipif(sys.platform != "win32", reason="reads the Windows thermal-zone performance counter")
def test_real_sensor_reading_is_a_plausible_temperature():
    """SMOKE: the real sensor answers with a number in a sane range. No fake."""
    t = thermal.temperature()
    assert t is not None and 15.0 < t < 110.0
