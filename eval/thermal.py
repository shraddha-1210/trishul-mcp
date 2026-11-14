"""CPU thermal guard for long local runs (owner request, 2026-11-14: "stop when cpu gets heated up").

Reads the ACPI thermal zone through the Windows performance counter
Win32_PerfFormattedData_Counters_ThermalZoneInformation (readable without admin rights).
This is the board's thermal zone, not a per-core sensor, so it reads lower than core temps.

    guard = ThermalGuard()
    for row in rows:
        guard.check()      # cheap: polls the sensor at most every `interval_s`
        ...

Policy: at >= pause_c the run sleeps until the zone is back under resume_c (at most
max_pause_s). ThermalStop is raised if the zone reaches stop_c, if it does not cool down in
time, or if more than max_pauses pauses were needed. On a machine with no readable sensor
(Linux, Docker) temperature() returns None and the guard does nothing; it says so once.
"""
from __future__ import annotations

import subprocess
import sys
import time

PAUSE_C, RESUME_C, STOP_C = 80.0, 65.0, 90.0
_CMD = ["powershell", "-NoProfile", "-Command",
        "(Get-CimInstance Win32_PerfFormattedData_Counters_ThermalZoneInformation | "
        "Measure-Object HighPrecisionTemperature -Maximum).Maximum"]


class ThermalStop(RuntimeError):
    """The CPU is too hot to continue. Callers must stop the run, not retry."""


def temperature() -> float | None:
    """Hottest thermal zone in deg C, or None when no sensor can be read."""
    if sys.platform != "win32":
        return None
    try:
        out = subprocess.run(_CMD, capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return None
    try:
        return float(out) / 10.0 - 273.15   # tenths of a kelvin
    except ValueError:
        return None


class ThermalGuard:
    def __init__(self, interval_s: float = 20.0, pause_c: float = PAUSE_C, resume_c: float = RESUME_C,
                 stop_c: float = STOP_C, max_pause_s: float = 600.0, max_pauses: int = 5,
                 read=temperature, sleep=time.sleep, log=print):
        self.interval_s, self.pause_c, self.resume_c, self.stop_c = interval_s, pause_c, resume_c, stop_c
        self.max_pause_s, self.max_pauses = max_pause_s, max_pauses
        self._read, self._sleep, self._log = read, sleep, log
        self._last = 0.0
        self.pauses = 0
        self.max_seen: float | None = None
        self._warned = False

    def check(self, force: bool = False) -> float | None:
        now = time.monotonic()
        if not force and now - self._last < self.interval_s:
            return None
        self._last = now
        t = self._read()
        if t is None:
            if not self._warned:
                self._log("[thermal] no readable sensor: thermal guard is inactive")
                self._warned = True
            return None
        self.max_seen = t if self.max_seen is None else max(self.max_seen, t)
        if t >= self.stop_c:
            raise ThermalStop(f"thermal zone at {t:.1f} C (stop threshold {self.stop_c:.0f} C)")
        if t >= self.pause_c:
            self.pauses += 1
            if self.pauses > self.max_pauses:
                raise ThermalStop(f"thermal zone at {t:.1f} C after {self.max_pauses} cool-down pauses")
            self._log(f"[thermal] {t:.1f} C >= {self.pause_c:.0f} C: pausing to cool down "
                      f"(pause {self.pauses}/{self.max_pauses})")
            waited = 0.0
            while t >= self.resume_c:
                if waited >= self.max_pause_s:
                    raise ThermalStop(f"thermal zone still at {t:.1f} C after {waited:.0f} s of cooling")
                self._sleep(30)
                waited += 30
                t = self._read()
                if t is None:
                    raise ThermalStop("thermal sensor stopped responding during a cool-down pause")
                if t >= self.stop_c:
                    raise ThermalStop(f"thermal zone at {t:.1f} C (stop threshold {self.stop_c:.0f} C)")
            self._log(f"[thermal] back to {t:.1f} C after {waited:.0f} s: resuming")
            self._last = time.monotonic()
        return t


if __name__ == "__main__":
    print(temperature())
