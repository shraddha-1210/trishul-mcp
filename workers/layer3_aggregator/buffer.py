"""Layer 3 session buffer: recent tool responses per session, encrypted at rest with AES-GCM.

The buffer holds attacker-controlled text, so nothing is kept in plaintext:

- every session gets its own random 256-bit key, created with the session and destroyed when
  the session is terminated or expires (per-session key rotation: no key outlives its session
  and no two sessions share one);
- every entry is sealed with AES-256-GCM under a fresh 96-bit nonce, with the session id and
  the response id as associated data, so an entry cannot be moved to another session or
  re-labelled without failing authentication;
- a failed authentication on read raises BufferIntegrityError (callers must BLOCK).

Eviction (implementation.md §3.5): entries older than ttl_seconds, entries beyond
max_buffer_bytes_per_session (oldest first), and only the last window_size are reassembled.
In-memory store (the specification's "personal" profile); no Redis.
"""
from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class BufferIntegrityError(RuntimeError):
    """A buffered entry failed AES-GCM authentication. Callers must treat this as BLOCK."""


class SessionTerminated(RuntimeError):
    """The session was terminated by the aggregator; nothing more may be buffered."""


@dataclass
class _Entry:
    response_id: str
    nonce: bytes
    ciphertext: bytes
    stored_at: float
    size: int


@dataclass
class _Session:
    key: bytes | None                      # None once terminated: the key is destroyed
    entries: list[_Entry] = field(default_factory=list)
    terminated_reason: str | None = None
    terminated_at_call: int | None = None
    calls: int = 0
    last_seen: float = 0.0


class SessionStore:
    def __init__(self, window_size: int = 8, ttl_seconds: float = 300.0,
                 max_buffer_bytes_per_session: int = 1_000_000):
        if window_size < 1 or ttl_seconds <= 0 or max_buffer_bytes_per_session < 1:
            raise ValueError("window_size, ttl_seconds and max_buffer_bytes_per_session must be positive")
        self.window_size, self.ttl_seconds = window_size, ttl_seconds
        self.max_bytes = max_buffer_bytes_per_session
        self._sessions: dict[str, _Session] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _aad(session_id: str, response_id: str) -> bytes:
        return f"{session_id}\x00{response_id}".encode("utf-8")

    def _evict(self, s: _Session, now: float) -> None:
        s.entries = [e for e in s.entries if now - e.stored_at < self.ttl_seconds]
        while s.entries and sum(e.size for e in s.entries) > self.max_bytes:
            s.entries.pop(0)

    def append(self, session_id: str, response_id: str, text: str, *, now: float | None = None) -> int:
        """Seal `text` into the session buffer. Returns the session's call count (1-based)."""
        now = time.time() if now is None else now
        data = text.encode("utf-8")
        with self._lock:
            s = self._sessions.get(session_id)
            if s is not None and s.terminated_reason is None and s.entries == [] and \
                    now - s.last_seen >= self.ttl_seconds:
                s = None                                    # fully expired: start over with a new key
            if s is None:
                s = self._sessions[session_id] = _Session(key=AESGCM.generate_key(bit_length=256))
            if s.terminated_reason is not None:
                raise SessionTerminated(s.terminated_reason)
            nonce = os.urandom(12)
            sealed = AESGCM(s.key).encrypt(nonce, data, self._aad(session_id, response_id))
            s.entries.append(_Entry(response_id, nonce, sealed, now, len(data)))
            s.calls += 1
            s.last_seen = now
            self._evict(s, now)
            return s.calls

    def window(self, session_id: str, *, now: float | None = None) -> list[tuple[str, str]]:
        """Decrypt and return the last window_size live entries as (response_id, text), oldest first."""
        now = time.time() if now is None else now
        with self._lock:
            s = self._sessions.get(session_id)
            if s is None or s.key is None:
                return []
            self._evict(s, now)
            out = []
            for e in s.entries[-self.window_size:]:
                try:
                    plain = AESGCM(s.key).decrypt(e.nonce, e.ciphertext, self._aad(session_id, e.response_id))
                except InvalidTag as err:
                    raise BufferIntegrityError(
                        f"entry {e.response_id!r} of session {session_id!r} failed authentication") from err
                out.append((e.response_id, plain.decode("utf-8")))
            return out

    def terminate(self, session_id: str, reason: str) -> None:
        """End the session: destroy its key and entries; later appends raise SessionTerminated."""
        with self._lock:
            s = self._sessions.setdefault(session_id, _Session(key=None))
            s.terminated_reason = reason
            s.terminated_at_call = s.calls
            s.key = None
            s.entries = []

    def terminated(self, session_id: str) -> tuple[str, int | None] | None:
        """(reason, call number at which it was terminated) or None if the session is live."""
        with self._lock:
            s = self._sessions.get(session_id)
            if s is None or s.terminated_reason is None:
                return None
            return s.terminated_reason, s.terminated_at_call

    def stats(self, session_id: str) -> dict:
        with self._lock:
            s = self._sessions.get(session_id)
            if s is None:
                return {"calls": 0, "buffered": 0, "bytes": 0}
            return {"calls": s.calls, "buffered": len(s.entries), "bytes": sum(e.size for e in s.entries)}

    def raw_entries(self, session_id: str) -> list[_Entry]:
        """The sealed entries themselves (tests use this to prove nothing is stored in plaintext
        and to tamper with ciphertext)."""
        with self._lock:
            s = self._sessions.get(session_id)
            return list(s.entries) if s else []
