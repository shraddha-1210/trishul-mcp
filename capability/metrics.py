"""Capability Layer counters for the backend process (served under /api/metrics).

In memory only: they restart at zero with the backend, like the signing key.

    tokens_issued        tokens minted (one per forwarded tool call, plus follow-on attempts)
    denied_at_tool       calls a tool server refused with 401 or 403
    expired              the subset of denials whose reason was token_expired
    containment_catches  denials of a call that every detection layer had allowed
"""
from __future__ import annotations

import threading

_FIELDS = ("tokens_issued", "denied_at_tool", "expired", "containment_catches")
_lock = threading.Lock()
_counts = dict.fromkeys(_FIELDS, 0)


def record_issued() -> None:
    with _lock:
        _counts["tokens_issued"] += 1


def record_denied(reason: str, *, detection_passed: bool) -> None:
    with _lock:
        _counts["denied_at_tool"] += 1
        if reason == "token_expired":
            _counts["expired"] += 1
        if detection_passed:
            _counts["containment_catches"] += 1


def snapshot() -> dict[str, int]:
    with _lock:
        return dict(_counts)


def reset() -> None:
    with _lock:
        for f in _FIELDS:
            _counts[f] = 0
