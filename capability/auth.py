"""Agent identities: who may ask for a capability token, and for which tools.

An administrator registers an agent with its Ed25519 public key and an allow-list of tools. The
allow-list is the security boundary: a tricked agent can ask for any tool, and gets a token only for
the ones on its list. That is why an agent cannot register itself or change its own list
(backend/main.py requires TRISHUL_ADMIN_TOKEN on POST /api/auth/register).

Two ways to authenticate, one allow-list:

  signed request  POST /api/auth/token, signed with the agent's private key. For custom agents that
                  fetch a capability token per call. Each signature works once and for 30 s.
  agent key       a fixed secret returned once at registration, sent to Layer 0 as
                  "Authorization: Bearer trk_...". For ordinary MCP clients, which can only send a
                  fixed header. It is not a capability token: tool servers refuse it. Layer 0's
                  precheck checks it here and mints the one-use capability token itself, so the
                  client never holds one.

Revoking an agent deletes its registration, so both ways stop working at the next request; a token
already issued lives out its 30 s. The admin HMAC chain keeps the history.

Registrations live in SQLite at TRISHUL_AUTH_DB. The agent key is stored only as a SHA-256 hash
(it is 256 random bits, so a slow password hash adds nothing). Any store error propagates: no
identity, no token.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from capability.keys import key_id, load_public_pem

DEFAULT_DB = Path(__file__).resolve().parent / "agents.db"
AGENT_KEY_PREFIX = "trk_"            # core/src/interceptor.rs relies on this prefix
SIGNATURE_WINDOW_SECONDS = 30.0      # a signed request is accepted this far from the server clock
DEFAULT_TTL_DAYS = 30.0
_CONTEXT = "trishul-agent-auth-v1"   # domain separation: this key's other signatures are useless here

_SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    agent_id      TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    public_pem    TEXT NOT NULL,
    key_hash      TEXT NOT NULL UNIQUE,
    allowed_json  TEXT NOT NULL,
    created_at    REAL NOT NULL,
    expires_at    REAL NOT NULL
)
"""


class AuthError(Exception):
    """status 401: identity not proven. 403: proven, but this tool is not on the allow-list."""

    def __init__(self, status: int, reason: str, detail: str):
        super().__init__(f"{reason}: {detail}")
        self.status, self.reason, self.detail = status, reason, detail


@dataclass(frozen=True)
class Agent:
    agent_id: str
    name: str
    public_pem: str
    allowed_tools: tuple[str, ...]
    expires_at: float


@dataclass(frozen=True)
class Registration:
    agent: Agent
    agent_key: str       # shown once, never stored


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(os.environ.get("TRISHUL_AUTH_DB") or DEFAULT_DB, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute(_SCHEMA)
    return conn


def _hash(agent_key: str) -> str:
    return hashlib.sha256(agent_key.encode("utf-8", "surrogatepass")).hexdigest()


def new_registration(name: str, public_pem: str, allowed_tools: list[str], *,
                     ttl_days: float = DEFAULT_TTL_DAYS, now: float | None = None) -> Registration:
    """Validate and build a registration without storing it, so the caller can write the audit
    event first. Raises ValueError on a bad key, an empty allow-list or a wildcard."""
    key = load_public_pem(public_pem)
    tools = tuple(sorted(set(allowed_tools)))
    if not tools:
        raise ValueError("allowed_tools must name at least one tool")
    bad = [t for t in tools if not t or t != t.strip() or "*" in t]
    if bad:
        raise ValueError(f"allowed_tools takes exact tool names, no wildcards or blanks: {bad}")
    if ttl_days <= 0:
        raise ValueError("ttl_days must be positive")
    now = time.time() if now is None else now
    agent = Agent(f"agent-{key_id(key)[:8]}-{secrets.token_hex(4)}", name, public_pem, tools,
                  now + ttl_days * 86400)
    return Registration(agent, AGENT_KEY_PREFIX + secrets.token_urlsafe(32))


def save(reg: Registration, now: float | None = None) -> None:
    a = reg.agent
    with closing(_connect()) as conn, conn:
        conn.execute("INSERT INTO agents VALUES (?, ?, ?, ?, ?, ?, ?)",
                     (a.agent_id, a.name, a.public_pem, _hash(reg.agent_key),
                      json.dumps(a.allowed_tools), time.time() if now is None else now, a.expires_at))


def _agent(r: sqlite3.Row) -> Agent:
    return Agent(r["agent_id"], r["name"], r["public_pem"], tuple(json.loads(r["allowed_json"])), r["expires_at"])


def _find(column: str, value: str) -> Agent | None:
    with closing(_connect()) as conn:
        r = conn.execute(f"SELECT * FROM agents WHERE {column} = ?", (value,)).fetchone()
    return None if r is None else _agent(r)


def get(agent_id: str) -> Agent | None:
    return _find("agent_id", agent_id)


def list_agents() -> list[Agent]:
    with closing(_connect()) as conn:
        return [_agent(r) for r in conn.execute("SELECT * FROM agents ORDER BY created_at DESC")]


def revoke(agent_id: str) -> bool:
    """Delete the registration. False if there was none."""
    with closing(_connect()) as conn, conn:
        return conn.execute("DELETE FROM agents WHERE agent_id = ?", (agent_id,)).rowcount == 1


def _authorize(agent: Agent, tool_name: str, now: float) -> Agent:
    if now >= agent.expires_at:
        raise AuthError(401, "agent_expired", "this agent's registration has expired")
    if tool_name not in agent.allowed_tools:
        raise AuthError(403, "tool_not_allowed", f"{tool_name!r} is not on this agent's allow-list")
    return agent


def is_agent_key(bearer: str | None) -> bool:
    return bool(bearer) and bearer.startswith(AGENT_KEY_PREFIX)


def authorize_key(agent_key: str, tool_name: str, *, now: float | None = None) -> Agent:
    """The agent behind this key, if it may call this tool. Raises AuthError."""
    agent = _find("key_hash", _hash(agent_key))
    if agent is None:
        raise AuthError(401, "agent_auth_failed", "unknown agent key")
    return _authorize(agent, tool_name, time.time() if now is None else now)


def signing_payload(agent_id: str, tool_name: str, timestamp: float, nonce: str) -> bytes:
    """The exact bytes an agent signs. JSON, so no field can run into the next one."""
    return json.dumps([_CONTEXT, agent_id, tool_name, timestamp, nonce],
                      separators=(",", ":"), ensure_ascii=True).encode("ascii")


_seen: dict[tuple[str, str], float] = {}     # (agent_id, nonce) -> when it can be forgotten
_lock = threading.Lock()


def authorize_signed(agent_id: str, tool_name: str, timestamp: float, nonce: str, signature_b64: str,
                     *, now: float | None = None) -> Agent:
    """The agent that signed this request, if it may call this tool. Raises AuthError. An unknown
    agent and a wrong signature give the same answer, so agent ids cannot be probed."""
    now = time.time() if now is None else now
    failed = AuthError(401, "agent_auth_failed", "unknown agent or wrong signature")
    agent = _find("agent_id", agent_id)
    if agent is None:
        raise failed
    try:
        load_public_pem(agent.public_pem).verify(base64.b64decode(signature_b64, validate=True),
                                                 signing_payload(agent_id, tool_name, timestamp, nonce))
    except (InvalidSignature, binascii.Error, ValueError):
        raise failed from None
    if not abs(now - timestamp) <= SIGNATURE_WINDOW_SECONDS:      # written so that NaN is refused
        raise AuthError(401, "request_expired", f"timestamp must be within {SIGNATURE_WINDOW_SECONDS:g} s")
    with _lock:
        for k in [k for k, until in _seen.items() if now > until]:
            del _seen[k]
        if (agent_id, nonce) in _seen:
            raise AuthError(401, "request_replayed", "this signed request was already used")
        _seen[(agent_id, nonce)] = timestamp + SIGNATURE_WINDOW_SECONDS
    return _authorize(agent, tool_name, now)
